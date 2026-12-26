//! HCP 324c4ee (trust-tasks-tf #1492): `hcp/entries/create/0.2`,
//! `hcp/entries/revise/0.3`, `hcp/entries/withdraw/0.3` and `hcp/import/0.2`.
//! A required `purpose`, checked against a client's grant (HCP 6.1.5.2) and
//! recorded for the Management Client (the suite's question 70); the
//! completion-only result (HCP 5.6), including a re-delivered copy at or after
//! its disclosure's `useUntil` (question 71); and the earlier versions,
//! unchanged.

#![allow(deprecated)] // the superseded versions are exercised to show they are unchanged.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Vid};
use crate::entry_ops_tests::{assert_valid, disclose, person_creates};
use crate::error::{HcpError, OutsideGrantCause};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::GrantId;
use crate::provider::{
    ConsentStatus, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, IssuedGrant,
};
use crate::tests::{
    ADMIN, Harness, PURPOSE, admin_origin, agent_origin, assert_permission_denied, issue,
};
use crate::wire::{
    entries_create, entries_create_0_2, entries_revise_0_3, entries_withdraw_0_3, grants_request,
    grants_revoke, import, import_0_2,
};
use crate::{StubHcp, VtaHcp};

/// A purpose no test grant approves.
const OFF_GRANT: &str = "https://registry.trustoverip.org/dtg/purpose/marketing/1";

fn completion() -> Value {
    json!({ "completion": { "outcome": "committed", "representation": "not-included" } })
}

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

fn write(value: &str, purpose: &str) -> Value {
    json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
        "purpose": purpose,
    })
}

async fn rows(h: &Harness, kind: HcpEventKind) -> Vec<IndexRow> {
    h.index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Success)
        .collect()
}

/// A grant whose access is `actions` on `preferences` under [`PURPOSE`].
async fn issue_with(h: &Harness, thread: &str, actions: &[&str], now: SystemTime) -> IssuedGrant {
    let origin = agent_origin(thread);
    let payload: grants_request::Payload = serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": actions,
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    }))
    .unwrap();
    match StubHcp
        .request_grant(
            &h.ctx(&origin, now),
            GrantRequest {
                payload: &payload,
                payload_digest: "digest-w",
                consent: ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap()
    {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("the stub approves at once, got {other:?}"),
    }
}

async fn revoke(h: &Harness, issued: &IssuedGrant, now: SystemTime) {
    let admin = admin_origin();
    let p: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": issued.grant.grant_id.to_string() })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&admin, now), &by(&admin), &p)
        .await
        .unwrap();
}

/// The agent's create 0.2 under `issued`, as the spine runs it: the grant
/// checked for `write` on `preferences` under `purpose`, then the provider.
async fn agent_creates(
    h: &Harness,
    origin: &RequestOrigin,
    issued: &IssuedGrant,
    value: &str,
    checked_at: SystemTime,
    now: SystemTime,
) -> Result<entries_create_0_2::Response, HcpError> {
    let grant = verify_grant(
        &h.ctx(origin, checked_at),
        &issued.token,
        &Demand::write_for("preferences", PURPOSE),
    )
    .await?;
    let mut body = write(value, PURPOSE);
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    VtaHcp
        .create_entry_0_2(
            &h.ctx(origin, now),
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(body).unwrap(),
        )
        .await
}

// ---- purpose ----------------------------------------------------------------

#[test]
fn hcp_6_1_5_2_purpose_is_required_by_every_new_write_version() {
    let mut body = write("x", PURPOSE);
    body.as_object_mut().unwrap().remove("purpose");
    assert!(serde_json::from_value::<entries_create_0_2::Payload>(body).is_err());
    let revise = json!({
        "entryId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "y" },
        "reason": "r",
    });
    assert!(serde_json::from_value::<entries_revise_0_3::Payload>(revise).is_err());
    let withdraw = json!({
        "entryId": "urn:uuid:00000000-0000-4000-8000-000000000001", "reason": "r",
    });
    assert!(serde_json::from_value::<entries_withdraw_0_3::Payload>(withdraw).is_err());
}

#[tokio::test]
async fn hcp_6_1_5_2_a_client_write_under_a_purpose_its_grant_lacks_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-p", now).await;
    let origin = agent_origin("t-p");
    let ctx = h.ctx(&origin, now);
    for demand in [
        Demand::write_for("preferences", OFF_GRANT),
        Demand::write_any_for(OFF_GRANT),
    ] {
        let err = verify_grant(&ctx, &issued.token, &demand)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HcpError::OutsideGrant(OutsideGrantCause::Purpose)
        ));
        assert_permission_denied(&err);
    }
    // Under the grant's own purpose, it is covered.
    verify_grant(
        &ctx,
        &issued.token,
        &Demand::write_for("preferences", PURPOSE),
    )
    .await
    .unwrap();
    verify_grant(&ctx, &issued.token, &Demand::write_any_for(PURPOSE))
        .await
        .unwrap();
}

#[tokio::test]
async fn hcp_5_2_3_a_client_create_0_2_records_its_purpose_and_answers_a_disclosure() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-c", now).await;
    let origin = agent_origin("t-c");
    let r = agent_creates(&h, &origin, &issued, "Vegetarian", now, now)
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert!(v["entry"]["ref"].is_string(), "the ordinary result: {v}");
    assert!(v.get("completion").is_none());
    let row = &rows(&h, HcpEventKind::ContextCreated).await[0];
    assert_eq!(row.event.purpose.as_deref(), Some(PURPOSE));
}

#[tokio::test]
async fn question_70_the_management_clients_purpose_is_recorded_not_checked() {
    let h = Harness::new();
    let now = crate::clock::now();
    let origin = admin_origin();
    let ctx = h.ctx(&origin, now);
    // A purpose no grant approves: the Management Client holds no grant.
    let r = VtaHcp
        .create_entry_0_2(
            &ctx,
            EntryAuthor::Person(by(&origin)),
            serde_json::from_value(write("Window seat", OFF_GRANT)).unwrap(),
        )
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    let id = v["entry"]["id"]
        .as_str()
        .expect("the person's entry")
        .to_owned();
    let created = rows(&h, HcpEventKind::ContextCreated).await;
    assert_eq!(created[0].event.purpose.as_deref(), Some(OFF_GRANT));

    let revise: entries_revise_0_3::Payload = serde_json::from_value(json!({
        "entryId": id, "expectedVersion": 1,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Aisle seat" },
        "reason": "The person changed their mind.", "purpose": OFF_GRANT,
    }))
    .unwrap();
    let r = VtaHcp
        .revise_entry_managed_0_3(&ctx, &by(&origin), &revise)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(
        serde_json::to_value(&r).unwrap()["entry"]["record"]["version"],
        2
    );
    let revised = rows(&h, HcpEventKind::ContextRevised).await;
    assert_eq!(revised[0].event.purpose.as_deref(), Some(OFF_GRANT));

    let withdraw: entries_withdraw_0_3::Payload = serde_json::from_value(json!({
        "entryId": id, "reason": "Forget it.", "purpose": OFF_GRANT,
    }))
    .unwrap();
    let r = VtaHcp
        .withdraw_entry_managed_0_3(&ctx, &by(&origin), &withdraw)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(serde_json::to_value(&r).unwrap()["status"], "deleted");
    let withdrawn = rows(&h, HcpEventKind::ContextWithdrawn).await;
    assert_eq!(withdrawn[0].event.purpose.as_deref(), Some(OFF_GRANT));
}

#[tokio::test]
async fn hcp_6_1_5_2_a_client_revise_and_withdraw_0_3_record_their_purpose() {
    let h = Harness::new();
    let now = crate::clock::now();
    person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let issued = issue(&h, "t-1", now).await;
    let r#ref = disclose(&h, &issued, "seat", now).await.remove(0);
    let origin = agent_origin("t-rw");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any_for(PURPOSE))
        .await
        .unwrap();

    let revise: entries_revise_0_3::Payload = serde_json::from_value(json!({
        "ref": r#ref, "expectedVersion": 1,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Aisle" },
        "reason": "The person added a detail.", "purpose": PURPOSE,
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp
        .revise_entry_0_3(&ctx, &grant, &revise)
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["ref"], r#ref.as_str());
    assert_eq!(v["entry"]["content"]["value"], "Aisle");
    let revised = rows(&h, HcpEventKind::ContextRevised).await;
    assert_eq!(revised[0].event.purpose.as_deref(), Some(PURPOSE));

    let withdraw: entries_withdraw_0_3::Payload = serde_json::from_value(json!({
        "ref": r#ref, "reason": "Forget it.", "purpose": PURPOSE,
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp
        .withdraw_entry_0_3(&ctx, &grant, &withdraw)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(serde_json::to_value(&r).unwrap()["status"], "deleted");
    let withdrawn = rows(&h, HcpEventKind::ContextWithdrawn).await;
    assert_eq!(withdrawn[0].event.purpose.as_deref(), Some(PURPOSE));
}

// ---- the completion-only result (HCP 5.6) -------------------------------------

#[tokio::test]
async fn hcp_5_6_a_write_only_client_is_answered_completion_only() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue_with(&h, "t-wo", &["write"], now).await;
    let origin = agent_origin("t-wo");
    let r = agent_creates(&h, &origin, &issued, "Vegetarian", now, now)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(serde_json::to_value(&r).unwrap(), completion());
    // It committed: the entry is held and its write audited, with its purpose.
    assert_eq!(h.stores.entries().await.unwrap().len(), 1);
    let row = &rows(&h, HcpEventKind::ContextCreated).await[0];
    assert_eq!(row.event.purpose.as_deref(), Some(PURPOSE));
}

#[tokio::test]
async fn question_71_a_redelivered_create_at_or_after_use_until_is_completion_only() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-q71", now).await;
    let origin = agent_origin("t-q71");
    let first = agent_creates(&h, &origin, &issued, "Vegetarian", now, now)
        .await
        .unwrap();
    let first = serde_json::to_value(&first).unwrap();
    let until: SystemTime =
        crate::clock::parse(first["entry"]["useUntil"].as_str().unwrap()).unwrap();

    // Before `useUntil`, the copy is the original answer.
    let before = agent_creates(
        &h,
        &origin,
        &issued,
        "Vegetarian",
        now,
        now + Duration::from_secs(30),
    )
    .await
    .unwrap();
    assert_eq!(serde_json::to_value(&before).unwrap(), first);

    // At `useUntil`, and after, it is completion only; still one entry, one event.
    for at in [until, until + Duration::from_mins(5)] {
        let again = agent_creates(&h, &origin, &issued, "Vegetarian", now, at)
            .await
            .unwrap();
        assert_valid(&again);
        assert_eq!(serde_json::to_value(&again).unwrap(), completion());
    }
    assert_eq!(h.stores.entries().await.unwrap().len(), 1);
    assert_eq!(rows(&h, HcpEventKind::ContextCreated).await.len(), 1);
}

#[tokio::test]
async fn hcp_5_6_a_redelivered_create_after_revocation_is_completion_only() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-rv", now).await;
    let origin = agent_origin("t-rv");
    let first = agent_creates(&h, &origin, &issued, "Vegetarian", now, now)
        .await
        .unwrap();
    assert!(serde_json::to_value(&first).unwrap()["entry"]["ref"].is_string());
    // The copy is checked before the revocation lands (the spine's check and
    // the provider's commit race it); it is told only that the write committed.
    let grant = verify_grant(
        &h.ctx(&origin, now),
        &issued.token,
        &Demand::write_for("preferences", PURPOSE),
    )
    .await
    .unwrap();
    revoke(&h, &issued, now).await;
    let mut body = write("Vegetarian", PURPOSE);
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    let again = VtaHcp
        .create_entry_0_2(
            &h.ctx(&origin, now),
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(body).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(serde_json::to_value(&again).unwrap(), completion());
    assert_eq!(h.stores.entries().await.unwrap().len(), 1);
}

#[tokio::test]
async fn hcp_5_6_a_revision_or_withdrawal_committed_as_the_grant_ends_is_completion_only() {
    let h = Harness::new();
    let now = crate::clock::now();
    person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let issued = issue(&h, "t-1", now).await;
    let r#ref = disclose(&h, &issued, "seat", now).await.remove(0);
    let origin = agent_origin("t-end");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any_for(PURPOSE))
        .await
        .unwrap();
    revoke(&h, &issued, now).await;

    let revise: entries_revise_0_3::Payload = serde_json::from_value(json!({
        "ref": r#ref, "expectedVersion": 1,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Aisle" },
        "reason": "The person added a detail.", "purpose": PURPOSE,
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp
        .revise_entry_0_3(&ctx, &grant, &revise)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(serde_json::to_value(&r).unwrap(), completion());

    let withdraw: entries_withdraw_0_3::Payload = serde_json::from_value(json!({
        "ref": r#ref, "reason": "Forget it.", "purpose": PURPOSE,
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp
        .withdraw_entry_0_3(&ctx, &grant, &withdraw)
        .await
        .unwrap();
    assert_valid(&r);
    assert_eq!(serde_json::to_value(&r).unwrap(), completion());
}

#[test]
fn hcp_5_6_the_completion_only_result_is_valid_for_every_new_version() {
    let c = completion();
    assert_valid(&serde_json::from_value::<entries_create_0_2::Response>(c.clone()).unwrap());
    assert_valid(&serde_json::from_value::<entries_revise_0_3::Response>(c.clone()).unwrap());
    assert_valid(&serde_json::from_value::<entries_withdraw_0_3::Response>(c.clone()).unwrap());
    assert_valid(&serde_json::from_value::<import_0_2::Response>(c).unwrap());
}

// ---- earlier versions, unchanged --------------------------------------------------

#[tokio::test]
async fn the_superseded_create_0_1_is_unchanged_no_purpose_and_never_completion() {
    let h = Harness::new();
    let now = crate::clock::now();
    // Write-only: 0.2 would answer completion only; 0.1 answers as it always did.
    let issued = issue_with(&h, "t-01", &["write"], now).await;
    let origin = agent_origin("t-01");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let mut body = write("Vegetarian", PURPOSE);
    body.as_object_mut().unwrap().remove("purpose");
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    let p: entries_create::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp
        .create_entry(&ctx, EntryAuthor::Grant(Box::new(grant)), p)
        .await
        .unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert!(v["entry"]["ref"].is_string(), "0.1 has no completion: {v}");
    let row = &rows(&h, HcpEventKind::ContextCreated).await[0];
    assert!(row.event.purpose.is_none(), "0.1 states no purpose");
    let grant_id = GrantId::new(issued.grant.grant_id.to_string());
    assert_eq!(row.event.grant_id.as_ref(), Some(&grant_id));
}

#[test]
fn hcp_import_0_2_reads_as_0_1_both_ways() {
    // A 0.2 request is 0.1's members; a 0.1 result is a 0.2 result.
    let request = json!({ "export": { "entries": [] }, "dryRun": true });
    let earlier: Result<import::Payload, _> = serde_json::from_value(request.clone());
    let later: Result<import_0_2::Payload, _> = serde_json::from_value(request);
    assert_eq!(earlier.is_ok(), later.is_ok());
    let result = json!({ "outcomes": [], "dryRun": true });
    let r: import::Response = serde_json::from_value(result.clone()).unwrap();
    assert_valid(&r);
    let r: import_0_2::Response = serde_json::from_value(result).unwrap();
    assert_valid(&r);
}
