//! The H1 acceptance tests for `hcp/grants/{read-own,relinquish}` and
//! `hcp/shares/report`, on the harness in `tests.rs`.

use serde_json::{Value, json};
use std::time::SystemTime;

use crate::VtaHcp;
use crate::check::{Demand, verify_grant};
use crate::entry_ops_tests::{assert_valid, disclose, person_creates};
use crate::error::{HcpError, InvalidTokenCause, NotPermittedCause};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::provider::{GrantRequest, GrantRequestOutcome, HcpProvider, IssuedGrant};
use crate::stub::StubHcp;
use crate::tests::{Harness, PURPOSE, agent_origin, assert_permission_denied, issue};
use crate::wire::{grants_relinquish, grants_request, shares_report};

async fn rows(h: &Harness, kind: HcpEventKind, outcome: EventOutcome) -> Vec<IndexRow> {
    h.index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == kind && r.event.outcome == outcome)
        .collect()
}

/// A grant on `thread` for `access`, as the agent.
async fn issue_with(h: &Harness, thread: &str, access: Value, now: SystemTime) -> IssuedGrant {
    let origin = agent_origin(thread);
    let payload: grants_request::Payload =
        serde_json::from_value(json!({ "access": access })).unwrap();
    match StubHcp
        .request_grant(
            &h.ctx(&origin, now),
            GrantRequest {
                payload: &payload,
                payload_digest: "digest-share",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap()
    {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("the stub approves at once, got {other:?}"),
    }
}

async fn read_own(h: &Harness, issued: &IssuedGrant, now: SystemTime) -> Result<Value, HcpError> {
    let origin = agent_origin("t-o");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::grant_only()).await?;
    let r = VtaHcp.read_own_grant(&ctx, &grant).await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

async fn relinquish(
    h: &Harness,
    issued: &IssuedGrant,
    grant_id: &str,
    now: SystemTime,
) -> Result<(), HcpError> {
    let origin = agent_origin("t-x");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::grant_only()).await?;
    let p: grants_relinquish::Payload = serde_json::from_value(json!({
        "grantId": grant_id, "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp.relinquish_grant(&ctx, &grant, &p).await?;
    assert_valid(&r);
    Ok(())
}

async fn report(
    h: &Harness,
    issued: &IssuedGrant,
    refs: &[String],
    domain: &str,
    now: SystemTime,
) -> Result<(), HcpError> {
    let origin = agent_origin("t-s");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::grant_only()).await?;
    let p: shares_report::Payload = serde_json::from_value(json!({
        "recipient": { "domain": domain, "name": "Example Bistro" },
        "refs": refs,
        "purpose": PURPOSE,
        "sharedAt": "2026-11-25T13:10:00Z",
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp.report_share(&ctx, &grant, &p).await?;
    assert_valid(&r);
    Ok(())
}

// ---- read-own --------------------------------------------------------------

#[tokio::test]
async fn hcp_5_2_6_a_client_reads_its_own_grant_with_its_directives() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-1", now).await;
    let r = read_own(&h, &issued, now).await.unwrap();
    assert_eq!(r["grant"]["grantId"], issued.grant.grant_id.to_string());
    assert_eq!(
        r["directives"],
        json!([]),
        "a list, empty when none applies"
    );
}

// ---- relinquish ------------------------------------------------------------

#[tokio::test]
async fn hcp_5_2_7_a_client_relinquishes_its_own_grant_and_its_token_ends() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-1", now).await;
    let own = issued.grant.grant_id.to_string();
    relinquish(&h, &issued, &own, now).await.unwrap();
    let revoked = rows(&h, HcpEventKind::GrantRevoked, EventOutcome::Success).await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(
        revoked[0].event.client.as_ref().map(|c| c.as_str()),
        Some(crate::tests::AGENT)
    );
    // The grant has ended: a new document presents a token that is no longer
    // valid (question 2).
    let err = relinquish(&h, &issued, &own, now).await.unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Revoked)
    ));
    assert!(
        h.stores.notices().await.unwrap().is_empty(),
        "no notice to the client that relinquished"
    );
}

#[tokio::test]
async fn hcp_5_2_7_another_grant_id_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-1", now).await;
    let other = issue(&h, "t-2", now).await;
    let err = relinquish(&h, &issued, &other.grant.grant_id.to_string(), now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::OtherGrant)
    ));
    assert_permission_denied(&err);
    let denied = rows(&h, HcpEventKind::GrantRevoked, EventOutcome::Denied).await;
    assert!(
        denied
            .last()
            .unwrap()
            .event
            .refusal
            .as_deref()
            .unwrap()
            .contains("OtherGrant")
    );
    // Neither grant ended.
    read_own(&h, &issued, now).await.unwrap();
    read_own(&h, &other, now).await.unwrap();
}

// ---- shares/report ---------------------------------------------------------

fn sharing_access(domains: Value) -> Value {
    json!([{
        "type": "https://hcp.example/spec/authorization/context-access",
        "actions": ["read"],
        "categories": ["preferences"],
        "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        "onwardSharing": { "domains": domains },
    }])
}

#[tokio::test]
async fn hcp_5_2_8_an_allowed_share_is_recorded_and_answered() {
    let h = Harness::new();
    let now = crate::clock::now();
    let entry = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let issued = issue_with(
        &h,
        "t-1",
        sharing_access(json!(["restaurants.example"])),
        now,
    )
    .await;
    let refs = disclose(&h, &issued, "seat", now).await;
    report(&h, &issued, &refs, "bistro.restaurants.example", now)
        .await
        .unwrap();
    let shared = rows(&h, HcpEventKind::ContextShared, EventOutcome::Success).await;
    assert_eq!(shared.len(), 1);
    let share = shared[0].event.share.as_ref().unwrap();
    assert!(share.permitted);
    assert_eq!(share.domain, "bistro.restaurants.example");
    assert_eq!(shared[0].event.refs, refs);
    assert_eq!(share.entries, vec![entry.clone()]);

    // HCP 8.2: the person's log names the entries shared by `id`, and the
    // purpose, in `data`.
    let origin = crate::tests::admin_origin();
    let by = crate::ManagementAuthority::from_enrolled_admin(
        &origin,
        &crate::Vid::new(crate::tests::ADMIN),
    )
    .unwrap();
    let ev = crate::audit::event_json(&h.ctx(&origin, now), &by, &shared[0])
        .await
        .unwrap();
    assert_eq!(ev["data"]["entries"], json!([{ "id": entry.as_str() }]));
    assert_eq!(ev["data"]["purpose"], PURPOSE);
}

#[tokio::test]
async fn hcp_5_2_8_a_share_the_grant_did_not_allow_is_recorded_then_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    // No onward sharing at all.
    let plain = issue(&h, "t-1", now).await;
    let refs = disclose(&h, &plain, "seat", now).await;
    let err = report(&h, &plain, &refs, "restaurants.example", now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ShareNotAllowed)
    ));
    assert_permission_denied(&err);
    // A domain outside `domains`.
    let issued = issue_with(
        &h,
        "t-2",
        sharing_access(json!(["restaurants.example"])),
        now,
    )
    .await;
    let refs = disclose(&h, &issued, "seat", now).await;
    let err = report(&h, &issued, &refs, "hotels.example", now)
        .await
        .unwrap_err();
    assert_permission_denied(&err);
    // A ref never disclosed under the grant.
    let err = report(
        &h,
        &issued,
        &["hcp-ref-unknown".to_owned()],
        "restaurants.example",
        now,
    )
    .await
    .unwrap_err();
    assert_permission_denied(&err);

    // Every one recorded, as the person's log shows it: `permitted: false`.
    let shared = rows(&h, HcpEventKind::ContextShared, EventOutcome::Success).await;
    assert_eq!(shared.len(), 3);
    assert!(
        shared
            .iter()
            .all(|r| !r.event.share.as_ref().unwrap().permitted)
    );
}
