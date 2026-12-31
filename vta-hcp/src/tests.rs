//! The A2 acceptance tests (docs/05-design-notes/hcp-tasks.md): the
//! per-request check and its refusals, the wire mapping, tokens, the stub and
//! its fixtures, and the audit trail. Every refusal test asserts the wire
//! code, the typed error and the audit row.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::{StandardCode, TrustTaskCode};
use vta_audit::SharedAuditSink;
use vti_common::error::AppError;
use vti_common::store::{KeyspaceHandle, Store};

use crate::check::{Demand, verify_grant};
use crate::ctx::{HcpCtx, HcpKeys, ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{
    HcpError, INVALID_TOKEN_MESSAGE, InvalidTokenCause, NotPermittedCause, OutsideGrantCause,
    PERMISSION_DENIED_MESSAGE, RefusalCode,
};
use crate::events::{self, EventOutcome, HcpEventKind};
use crate::model::{EntryId, GrantId};
use crate::policy::HcpPolicy;
use crate::provider::{GrantRequest, GrantRequestOutcome, HcpProvider, IssuedGrant};
use crate::store::HcpStores;
use crate::stub::{StubHcp, fixtures};
use crate::token::AccessToken;
use crate::wire::{
    audit_read, disclosures_summary, entries_create, entries_query, grants_request, grants_revoke,
    grants_revoked,
};

pub(crate) const AGENT: &str = "did:webvh:QmAgent:agent.example";
pub(crate) const OTHER: &str = "did:key:z6MkOther";
pub(crate) const ADMIN: &str = "did:key:z6MkAdmin";
pub(crate) const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
const OTHER_PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/personalisation/1";

/// Test keys: a keyed hash under a fixed secret. vta-service's real
/// implementation goes through key custody.
pub(crate) struct TestKeys;

#[async_trait]
impl HcpKeys for TestKeys {
    async fn pairwise_subject_id(&self, client: &Vid) -> Result<String, HcpError> {
        Ok(format!(
            "urn:vti:hcp:subject:{}",
            hex::encode(Sha256::digest(format!("s\0{client}")))
        ))
    }
    async fn disclosure_ref(&self, grant: &GrantId, entry: &EntryId) -> Result<String, HcpError> {
        Ok(hex::encode(Sha256::digest(format!("r\0{grant}\0{entry}"))))
    }
}

/// An audit sink that refuses every row.
pub(crate) struct DeadSink;

#[async_trait]
impl vta_audit::AuditSink for DeadSink {
    async fn record(
        &self,
        _: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), AppError> {
        Err(AppError::Internal("sink down".into()))
    }
}

/// A sender whose access does not change.
struct Stands;

#[async_trait]
impl crate::Standing for Stands {
    async fn recheck(&self, _: Option<&crate::ManagementAuthority>) -> Result<(), HcpError> {
        Ok(())
    }
}

pub(crate) struct Harness {
    _dir: tempfile::TempDir,
    _store: Store,
    pub(crate) stores: HcpStores,
    audit_ks: KeyspaceHandle,
    pub(crate) audit: SharedAuditSink,
    pub(crate) policy: HcpPolicy,
}

impl Harness {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut names: Vec<&str> = vta_keyspaces::HCP.to_vec();
        names.extend([vta_keyspaces::AUDIT, vta_keyspaces::AUDIT_KEY]);
        let store = vti_common::store::test_fixture::open_with_keyspaces(dir.path(), &names)
            .unwrap()
            // The declared key layouts: in debug builds every key written
            // and every scan prefix is checked against them (the census).
            .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let stores = HcpStores::open(&store).unwrap();
        let audit_ks = store.keyspace(vta_keyspaces::AUDIT).unwrap();
        let audit = vta_audit::shared_chained_sink(
            audit_ks.clone(),
            store.keyspace(vta_keyspaces::AUDIT_KEY).unwrap(),
        );
        Self {
            _dir: dir,
            _store: store,
            stores,
            audit_ks,
            audit,
            policy: HcpPolicy::default(),
        }
    }

    pub(crate) fn ctx<'a>(&'a self, origin: &'a RequestOrigin, now: SystemTime) -> HcpCtx<'a> {
        HcpCtx::new(
            &self.stores,
            &self.audit,
            &TestKeys,
            &self.policy,
            origin,
            now,
        )
        .with_standing(Stands)
    }

    pub(crate) async fn index(&self) -> Vec<events::IndexRow> {
        events::index_rows(&self.stores).await.unwrap()
    }
}

pub(crate) fn agent_origin(thread: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(AGENT),
        Some(Vid::new(AGENT)),
        Transport::Tsp,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        Some(thread.to_owned()),
    )
}

pub(crate) fn admin_origin() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        "urn:uuid:00000000-0000-4000-8000-0000000000aa",
        None,
    )
}

pub(crate) fn request_payload() -> grants_request::Payload {
    serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read", "write"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    }))
    .unwrap()
}

/// Ask the stub for a grant on `thread`, as the agent.
pub(crate) async fn issue(h: &Harness, thread: &str, now: SystemTime) -> IssuedGrant {
    let origin = agent_origin(thread);
    let payload = request_payload();
    let out = StubHcp
        .request_grant(
            &h.ctx(&origin, now),
            GrantRequest {
                payload: &payload,
                payload_digest: "digest-1",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap();
    match out {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("the stub approves at once, got {other:?}"),
    }
}

/// A refusal, with the audit row its caller recorded.
#[derive(Debug)]
struct Refused {
    err: HcpError,
    row: Box<events::IndexRow>,
}

/// Run the check as the spine would and, on a refusal, record it the way
/// every caller must (`events::record` with `check::denied_event`), returning
/// the error with its audit row.
async fn check_as(
    h: &Harness,
    origin: &RequestOrigin,
    token: &AccessToken,
    demand: &Demand,
    now: SystemTime,
) -> Result<crate::VerifiedGrant, Refused> {
    let ctx = h.ctx(origin, now);
    match verify_grant(&ctx, token, demand).await {
        Ok(g) => Ok(g),
        Err(err) => {
            let ev = crate::check::denied_event(&ctx, HcpEventKind::ContextRead, token, &err).await;
            events::record(&ctx, &ev).await.unwrap();
            let row = h
                .index()
                .await
                .into_iter()
                .find(|r| r.event.event_id == ev.event_id)
                .expect("a refusal leaves an audit row");
            assert_eq!(row.event.outcome, EventOutcome::Denied);
            Err(Refused {
                err,
                row: Box::new(row),
            })
        }
    }
}

fn query_uri() -> &'static str {
    <entries_query::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn assert_invalid_token(err: &HcpError) {
    let r = err.refusal(query_uri());
    let RefusalCode::Declared(code) = r.code() else {
        panic!("hcp:invalidToken is a declared code, got {:?}", r.code());
    };
    assert_eq!(code.code, "hcp:invalidToken");
    assert!(!code.retryable, "CONVENTIONS.md §1: retryable false");
    assert_eq!(r.message(), INVALID_TOKEN_MESSAGE);
}

pub(crate) fn assert_permission_denied(err: &HcpError) {
    let r = err.refusal(query_uri());
    assert_eq!(
        r.code(),
        RefusalCode::Standard(StandardCode::PermissionDenied)
    );
    assert_eq!(r.message(), PERMISSION_DENIED_MESSAGE);
}

pub(crate) fn read_preferences() -> Demand {
    Demand::read(Some(vec!["preferences".into()]), PURPOSE)
}

// ---- tokens --------------------------------------------------------------

#[test]
fn hcp_4_2_a_token_is_256_bits_and_its_debug_is_redacted() {
    let t = AccessToken::mint();
    assert_eq!(t.expose().len(), 43, "32 bytes, base64url without padding");
    let shown = format!("{t:?}");
    assert!(!shown.contains(t.expose()));
    assert!(shown.contains("redacted"));
    assert_ne!(t.hash(), AccessToken::mint().hash());
    assert_eq!(t.hash(), AccessToken::presented(t.expose()).hash());
    let issued = IssuedGrant {
        grant: fixtures::grant(
            &GrantId::mint(),
            &crate::model::ClientRegistration {
                client: Vid::new(AGENT),
                name: "a".into(),
                operator: fixtures::operator(&HcpPolicy::default()).unwrap(),
                notice_vid: Vid::new(AGENT),
                registered_at: crate::clock::now(),
            },
            "urn:x:s",
            &request_payload().access,
            &HcpPolicy::default(),
            crate::clock::now(),
            crate::clock::now(),
        )
        .unwrap(),
        token: t,
        token_expires_at: crate::clock::now(),
        election: None,
    };
    let shown = format!("{issued:?}");
    assert!(!shown.contains(issued.token.expose()));
}

// ---- the per-request check ------------------------------------------------

#[tokio::test]
async fn hcp_6_2_2_an_unknown_token_is_invalid_token() {
    let h = Harness::new();
    let now = crate::clock::now();
    let Refused { err, row: err_row } = check_as(
        &h,
        &agent_origin("t"),
        &AccessToken::mint(),
        &read_preferences(),
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Unknown)
    ));
    assert_invalid_token(&err);
    assert!(err_row.event.refusal.unwrap().contains("Unknown"));
}

#[tokio::test]
async fn hcp_6_2_2_a_revoked_grants_tokens_are_invalid_token() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-rev", now).await;
    let grant_id = issued.grant.grant_id.to_string();
    let origin = agent_origin("t-rev");
    assert!(
        check_as(&h, &origin, &issued.token, &read_preferences(), now)
            .await
            .is_ok()
    );

    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let revoke: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": grant_id })).unwrap();
    let out = StubHcp
        .revoke_grant(&h.ctx(&admin, now), &by, &revoke)
        .await
        .unwrap();
    assert!(out.revoked_now);

    let Refused { err, row: err_row } =
        check_as(&h, &origin, &issued.token, &read_preferences(), now)
            .await
            .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Revoked)
    ));
    assert_invalid_token(&err);
    assert!(err_row.event.refusal.unwrap().contains("Revoked"));

    // A repeat revoke succeeds with no second event (hcp/grants/revoke,
    // "Repeated requests").
    let again = StubHcp
        .revoke_grant(&h.ctx(&admin, now), &by, &revoke)
        .await
        .unwrap();
    assert!(!again.revoked_now);
    let revoked_rows = h
        .index()
        .await
        .iter()
        .filter(|r| r.event.kind == HcpEventKind::GrantRevoked)
        .count();
    assert_eq!(revoked_rows, 1);
}

#[tokio::test]
async fn hcp_6_1_3_an_expired_grants_token_is_invalid_token() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-exp", now).await;
    let later = issued.token_expires_at + Duration::from_secs(1);
    let Refused { err, row: err_row } = check_as(
        &h,
        &agent_origin("t-exp"),
        &issued.token,
        &read_preferences(),
        later,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Expired)
    ));
    assert_invalid_token(&err);
    assert!(err_row.event.refusal.unwrap().contains("Expired"));
}

#[tokio::test]
async fn hcp_5_5_outside_the_grant_is_permission_denied_with_one_message() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-scope", now).await;
    let origin = agent_origin("t-scope");

    let wrong_category = Demand::read(Some(vec!["health_context".into()]), PURPOSE);
    let Refused { err, row: err_row } = check_as(&h, &origin, &issued.token, &wrong_category, now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::Category)
    ));
    assert_permission_denied(&err);
    assert!(err_row.event.refusal.unwrap().contains("Category"));

    let wrong_purpose = Demand::read(Some(vec!["preferences".into()]), OTHER_PURPOSE);
    let Refused {
        err: err2,
        row: err2_row,
    } = check_as(&h, &origin, &issued.token, &wrong_purpose, now)
        .await
        .unwrap_err();
    assert!(matches!(
        err2,
        HcpError::OutsideGrant(OutsideGrantCause::Purpose)
    ));
    assert_permission_denied(&err2);
    assert!(err2_row.event.refusal.unwrap().contains("Purpose"));

    // One message whatever the reason.
    assert_eq!(
        err.refusal(query_uri()).message(),
        err2.refusal(query_uri()).message()
    );

    // The covered request passes, and a query naming no categories gets the
    // grant's.
    let g = check_as(
        &h,
        &origin,
        &issued.token,
        &Demand::read(None, PURPOSE),
        now,
    )
    .await
    .unwrap();
    assert_eq!(g.categories(), ["preferences".to_string()]);
    assert_eq!(g.client(), &Vid::new(AGENT));
}

#[tokio::test]
async fn hcp_question_49_a_wrong_vid_token_is_permission_denied_and_a_security_alert() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-vid", now).await;

    for origin in [
        // Another VID sends and proves.
        RequestOrigin::new(
            Vid::new(OTHER),
            Some(Vid::new(OTHER)),
            Transport::Tsp,
            "urn:uuid:00000000-0000-4000-8000-0000000000b1",
            None,
        ),
        // The client's VID in the proof, another on the transport.
        RequestOrigin::new(
            Vid::new(OTHER),
            Some(Vid::new(AGENT)),
            Transport::Tsp,
            "urn:uuid:00000000-0000-4000-8000-0000000000b2",
            None,
        ),
    ] {
        let Refused { err, row: err_row } =
            check_as(&h, &origin, &issued.token, &read_preferences(), now)
                .await
                .unwrap_err();
        assert!(matches!(err, HcpError::WrongClient));
        assert_permission_denied(&err);
        let r = err.refusal(query_uri());
        assert!(r.security_alert());
        // Reveals nothing else: the same message as any other denial.
        assert_eq!(
            r.message(),
            HcpError::OutsideGrant(OutsideGrantCause::Purpose)
                .refusal(query_uri())
                .message()
        );
        let row = err_row;
        assert!(row.event.security_alert, "a wrong-VID refusal is an alert");
        // Review I1: the row names the grant whose token leaked; the refusal,
        // built from the error alone, does not.
        assert_eq!(
            row.event.grant_id.as_ref().map(|g| g.as_str()),
            Some(issued.grant.grant_id.to_string().as_str())
        );
        assert_eq!(r, HcpError::WrongClient.refusal(query_uri()));
    }
}

#[tokio::test]
async fn hcp_question_53_a_token_without_a_proof_is_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-proof", now).await;
    let unsigned = RequestOrigin::new(
        Vid::new(AGENT),
        None,
        Transport::Tsp,
        "urn:uuid:00000000-0000-4000-8000-0000000000c1",
        None,
    );
    let Refused { err, row: err_row } =
        check_as(&h, &unsigned, &issued.token, &read_preferences(), now)
            .await
            .unwrap_err();
    assert!(matches!(err, HcpError::ProofRequired));
    assert_eq!(
        err.refusal(query_uri()).code(),
        RefusalCode::Standard(StandardCode::ProofRequired)
    );
    assert!(err_row.event.refusal.unwrap().contains("ProofRequired"));
}

// ---- grants and tokens -----------------------------------------------------

#[tokio::test]
async fn hcp_decision_21_token_expires_at_equals_the_grants_expires_at() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-life", now).await;
    let expires = issued
        .grant
        .expires_at
        .clone()
        .expect("temporary")
        .system_time();
    assert_eq!(issued.token_expires_at, expires);
    assert_eq!(
        expires
            .duration_since(issued.grant.issued_at.0.system_time())
            .unwrap(),
        Duration::from_hours(4)
    );
    let token = issued.token.expose().to_owned();
    let response = issued.into_response().unwrap();
    assert_eq!(response.token_expires_at.0.system_time(), expires);
    assert_eq!(response.access_token.as_str(), token);
    // The stored grant keeps no token.
    let rows = h.stores.grants().await.unwrap();
    assert!(!serde_json::to_string(&rows).unwrap().contains(&token));
}

#[tokio::test]
async fn hcp_5_2_a_resubmissions_second_token_works_and_both_die_on_revoke() {
    let h = Harness::new();
    let now = crate::clock::now();
    let first = issue(&h, "t-two", now).await;
    let second = issue(&h, "t-two", now + Duration::from_mins(10)).await;
    assert_eq!(first.grant.grant_id, second.grant.grant_id, "same grantId");
    assert_ne!(first.token.hash(), second.token.hash(), "a new token");
    let issued_rows = h
        .index()
        .await
        .iter()
        .filter(|r| r.event.kind == HcpEventKind::GrantIssued)
        .count();
    assert_eq!(issued_rows, 1, "no second grant.issued");

    let origin = agent_origin("t-two");
    let at = now + Duration::from_mins(11);
    for t in [&first.token, &second.token] {
        assert!(
            check_as(&h, &origin, t, &read_preferences(), at)
                .await
                .is_ok()
        );
    }

    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let revoke: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": first.grant.grant_id.to_string() })).unwrap();
    StubHcp
        .revoke_grant(&h.ctx(&admin, at), &by, &revoke)
        .await
        .unwrap();
    for t in [&first.token, &second.token] {
        let Refused { err, row } = check_as(&h, &origin, t, &read_preferences(), at)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HcpError::InvalidToken(InvalidTokenCause::Revoked)
        ));
        assert_invalid_token(&err);
        assert!(row.event.refusal.unwrap().contains("Revoked"));
    }

    // And the thread is over: a further resubmission is refused.
    let payload = request_payload();
    let err = StubHcp
        .request_grant(
            &h.ctx(&origin, at),
            GrantRequest {
                payload: &payload,
                payload_digest: "digest-1",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ThreadEnded)
    ));
    assert_permission_denied(&err);
}

#[tokio::test]
async fn vti_aud_003_a_grant_is_not_issued_when_its_audit_row_cannot_be_written() {
    let mut h = Harness::new();
    h.audit = Arc::new(DeadSink);
    let origin = agent_origin("t-dead");
    let payload = request_payload();
    let err = StubHcp
        .request_grant(
            &h.ctx(&origin, crate::clock::now()),
            GrantRequest {
                payload: &payload,
                payload_digest: "d",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::AuditUnavailable));
    assert_eq!(
        err.refusal(<grants_request::Payload as trust_tasks_rs::Payload>::TYPE_URI)
            .code(),
        RefusalCode::Standard(StandardCode::Unavailable)
    );
    assert!(h.stores.grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_6_2_1_a_revoke_is_never_refused_for_want_of_an_audit_row() {
    let mut h = Harness::new();
    let issued = issue(&h, "t-dead-revoke", crate::clock::now()).await;
    h.audit = Arc::new(DeadSink);
    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let revoke: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": issued.grant.grant_id.to_string() })).unwrap();
    let out = StubHcp
        .revoke_grant(&h.ctx(&admin, crate::clock::now()), &by, &revoke)
        .await
        .unwrap();
    assert!(out.revoked_now);
}

#[tokio::test]
async fn hcp_4_4_management_authority_is_the_enrolled_admin_only() {
    let admin = Vid::new(ADMIN);
    assert!(ManagementAuthority::from_enrolled_admin(&admin_origin(), &admin).is_ok());
    let other = agent_origin("x");
    let err = ManagementAuthority::from_enrolled_admin(&other, &admin).unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::NotManagementClient)
    ));
    assert_permission_denied(&err);
    let unsigned = RequestOrigin::new(admin.clone(), None, Transport::Didcomm, "id", None);
    assert!(matches!(
        ManagementAuthority::from_enrolled_admin(&unsigned, &admin),
        Err(HcpError::ProofRequired)
    ));
}

#[tokio::test]
async fn hcp_grants_revoke_an_unknown_grant_or_a_token_is_permission_denied() {
    let h = Harness::new();
    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let uri = <grants_revoke::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    for body in [
        json!({ "grantId": GrantId::mint().as_str() }),
        json!({ "grantId": GrantId::mint().as_str(), "accessToken": "abc" }),
    ] {
        let p: grants_revoke::Payload = serde_json::from_value(body).unwrap();
        let err = StubHcp
            .revoke_grant(&h.ctx(&admin, crate::clock::now()), &by, &p)
            .await
            .unwrap_err();
        assert!(matches!(err, HcpError::NotPermitted(_)));
        assert_eq!(err.refusal(uri).message(), PERMISSION_DENIED_MESSAGE);
        let rows = h.index().await;
        let row = rows.last().unwrap();
        assert_eq!(row.event.kind, HcpEventKind::GrantRevoked);
        assert_eq!(row.event.outcome, EventOutcome::Denied);
    }
}

// ---- the wire mapping -------------------------------------------------------

const TASKS: [&str; 7] = [
    <grants_request::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <grants_revoke::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <grants_revoked::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <entries_query::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <entries_create::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <audit_read::Payload as trust_tasks_rs::Payload>::TYPE_URI,
    <disclosures_summary::Payload as trust_tasks_rs::Payload>::TYPE_URI,
];

fn every_error() -> Vec<HcpError> {
    vec![
        HcpError::InvalidToken(InvalidTokenCause::Unknown),
        HcpError::InvalidToken(InvalidTokenCause::Revoked),
        HcpError::InvalidToken(InvalidTokenCause::Expired),
        HcpError::InvalidToken(InvalidTokenCause::GrantMissing),
        HcpError::OutsideGrant(OutsideGrantCause::Category),
        HcpError::OutsideGrant(OutsideGrantCause::Purpose),
        HcpError::OutsideGrant(OutsideGrantCause::Action),
        HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry),
        HcpError::OutsideGrant(OutsideGrantCause::Subject),
        HcpError::WrongClient,
        HcpError::ProofRequired,
        HcpError::NotPermitted(NotPermittedCause::Declined),
        HcpError::NotPermitted(NotPermittedCause::HoldExpired),
        HcpError::NotPermitted(NotPermittedCause::ThreadEnded),
        HcpError::NotPermitted(NotPermittedCause::ForeignIssuerOnThread),
        HcpError::NotPermitted(NotPermittedCause::UnknownGrant),
        HcpError::NotPermitted(NotPermittedCause::NotManagementClient),
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance),
        HcpError::NotPermitted(NotPermittedCause::UnboundTransport),
        HcpError::Malformed("a resubmission carries the held request's payload unchanged"),
        HcpError::CredentialInvalid("proof"),
        HcpError::IdConflict,
        HcpError::AuditUnavailable,
        HcpError::SubjectUnavailable,
        HcpError::Internal("secret internal detail".into()),
    ]
}

/// hcp.md §4.2, §11 decision 20: only declared codes, never HCP's HTTP names,
/// and no message carries internal state (SPEC §8.2.1).
#[test]
fn hcp_decision_20_only_declared_codes_and_never_scope_denied_or_invalid_token() {
    for uri in TASKS {
        let declared = vti_specs_hcp::schema_index::error_codes_for(uri).unwrap_or(&[]);
        for err in every_error() {
            let r = err.refusal(uri);
            let wire = match r.trust_task_code() {
                TrustTaskCode::Standard(c) => format!("{c:?}"),
                TrustTaskCode::Extended { slug, local } => format!("{slug}:{local}"),
            };
            for forbidden in ["scope-denied", "invalid-token", "invalidRequest"] {
                assert!(!wire.contains(forbidden), "{uri}: {err:?} sent {wire}");
            }
            if let RefusalCode::Declared(d) = r.code() {
                assert!(
                    declared.iter().any(|x| x.code == d.code),
                    "{uri} does not declare {}",
                    d.code
                );
            }
            assert!(!r.message().contains("secret internal detail"));
        }
    }
    // `hcp/grants/request` declares no code: a token error there falls back.
    let r = HcpError::InvalidToken(InvalidTokenCause::Unknown).refusal(TASKS[0]);
    assert_eq!(
        r.code(),
        RefusalCode::Standard(StandardCode::PermissionDenied)
    );
    // HCP "invalid request" is `malformedRequest`.
    assert_eq!(
        HcpError::Malformed("x").refusal(TASKS[3]).code(),
        RefusalCode::Standard(StandardCode::MalformedRequest)
    );
}

// ---- the stub's fixtures ------------------------------------------------------

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let uri = R::TYPE_URI;
    let schema =
        vti_specs_hcp::schema_index::schema_for(uri).unwrap_or_else(|| panic!("{uri} is pinned"));
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
}

#[tokio::test]
async fn stub_fixtures_validate_against_their_pinned_schemas() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-fix", now).await;
    let origin = agent_origin("t-fix");
    let ctx = h.ctx(&origin, now);

    let grant = verify_grant(&ctx, &issued.token, &read_preferences())
        .await
        .unwrap();
    let query: entries_query::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(),
        "purpose": PURPOSE,
        "query": "seat",
    }))
    .unwrap();
    let q = StubHcp.query_entries(&ctx, &grant, &query).await.unwrap();
    assert_valid(&q);

    let create: entries_create::Payload = serde_json::from_value(json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": fixtures::TEXT_PROFILE, "value": "Vegetarian" },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
    }))
    .unwrap_or_else(|e| panic!("create payload: {e}"));
    let admin = admin_origin();
    let actx = h.ctx(&admin, now);
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let c = StubHcp
        .create_entry(&actx, crate::provider::EntryAuthor::Person(by), create)
        .await
        .unwrap();
    assert_valid(&c);
    let stored = h.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].write.access_token.is_none());

    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let a = StubHcp
        .read_audit(&actx, &by, &serde_json::from_value(json!({})).unwrap())
        .await
        .unwrap();
    assert_valid(&a);
    let s = StubHcp
        .disclosures_summary(&actx, &by, &serde_json::from_value(json!({})).unwrap())
        .await
        .unwrap();
    assert_valid(&s);
    assert_valid(&issued.into_response().unwrap());
    assert_valid(
        &grants_revoke::Response::builder()
            .try_into()
            .map(|r: grants_revoke::Response| r)
            .unwrap(),
    );
}

// ---- events and the index ----------------------------------------------------

#[test]
fn hcp_8_1_every_event_is_an_hcp_dotted_action() {
    for k in HcpEventKind::ALL {
        assert_eq!(k.action(), format!("hcp.{}", k.hcp_name()));
        assert_eq!(HcpEventKind::from_action(k.action()), Some(k));
    }
    assert_eq!(HcpEventKind::from_action("consent.granted"), None);
}

#[tokio::test]
async fn hcp_7_the_index_is_rebuilt_from_the_chain() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-idx", now).await;
    let _ = check_as(
        &h,
        &agent_origin("t-idx"),
        &issued.token,
        &Demand::read(None, OTHER_PURPOSE),
        now,
    )
    .await;
    let before: Vec<String> = h
        .index()
        .await
        .iter()
        .map(|r| r.event.event_id.clone())
        .collect();
    assert_eq!(before.len(), 2);
    for key in h.stores.audit_index().prefix_keys("ev:").await.unwrap() {
        h.stores.audit_index().remove(key).await.unwrap();
    }
    assert!(h.index().await.is_empty());
    let n = events::rebuild_index(&h.audit_ks, &h.stores).await.unwrap();
    assert_eq!(n, 2);
    let after: Vec<String> = h
        .index()
        .await
        .iter()
        .map(|r| r.event.event_id.clone())
        .collect();
    assert_eq!(before, after);
}

/// Questions 22 and 49, trust-tasks-tf #1427: the binding is checked before
/// the token's status and expiry, so a token presented from another VID
/// answers `permissionDenied` whether it is live, revoked or expired. The
/// presenter learns nothing about whether a token it should not hold is worth
/// using; the owner still gets `hcp:invalidToken` for a dead one.
#[tokio::test]
async fn hcp_question_49_a_dead_token_from_another_vid_is_permission_denied_too() {
    let h = Harness::new();
    let now = crate::clock::now();
    let other = RequestOrigin::new(
        Vid::new(OTHER),
        Some(Vid::new(OTHER)),
        Transport::Tsp,
        "urn:uuid:00000000-0000-4000-8000-0000000000c1",
        None,
    );

    // Expired: from another VID, permissionDenied; from the owner, invalidToken.
    let expiring = issue(&h, "t-dead-exp", now).await;
    let later = expiring.token_expires_at + Duration::from_secs(1);
    let Refused { err, .. } = check_as(&h, &other, &expiring.token, &read_preferences(), later)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::WrongClient), "{err:?}");
    assert_permission_denied(&err);
    let Refused { err, .. } = check_as(
        &h,
        &agent_origin("t-dead-exp"),
        &expiring.token,
        &read_preferences(),
        later,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Expired)
    ));

    // Revoked: the same.
    let revoked = issue(&h, "t-dead-rev", now).await;
    let admin = admin_origin();
    let by = ManagementAuthority::from_enrolled_admin(&admin, &Vid::new(ADMIN)).unwrap();
    let revoke: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": revoked.grant.grant_id.to_string() })).unwrap();
    StubHcp
        .revoke_grant(&h.ctx(&admin, now), &by, &revoke)
        .await
        .unwrap();
    let Refused { err, .. } = check_as(&h, &other, &revoked.token, &read_preferences(), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::WrongClient), "{err:?}");
    assert_permission_denied(&err);
    let Refused { err, .. } = check_as(
        &h,
        &agent_origin("t-dead-rev"),
        &revoked.token,
        &read_preferences(),
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Revoked)
    ));
}
