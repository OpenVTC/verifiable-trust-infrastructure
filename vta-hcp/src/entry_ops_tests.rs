//! The H1 acceptance tests for `hcp/entries/{get,revise,withdraw}` and an
//! entry's version history, on the harness in `tests.rs`. Every refusal test
//! asserts the wire code, the typed error and the audit row; every response is
//! validated against its pinned schema.

#![allow(deprecated)] // 0.1 is superseded by 0.2 and still served (a Context Client's token path).

use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::StandardCode;

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entry_ops::NAME_ONE;
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::{EntryId, EntryStatus, GrantId};
use crate::provider::{EntryAuthor, HcpProvider, IssuedGrant};
use crate::tests::{ADMIN, Harness, PURPOSE, agent_origin, assert_permission_denied, issue};
use crate::wire::{entries_create, entries_get, entries_query, entries_revise, entries_withdraw};
use crate::{HcpKeys, VtaHcp};

pub(crate) fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let uri = R::TYPE_URI;
    let schema = vti_specs_hcp::schema_index::schema_for(uri).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
}

fn admin_doc() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

/// The person writes `value` in `categories`; returns the entry id.
pub(crate) async fn person_creates(
    h: &Harness,
    value: &str,
    categories: &[&str],
    now: SystemTime,
) -> EntryId {
    let origin = admin_doc();
    let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();
    let body: entries_create::Payload = serde_json::from_value(json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": categories },
        "record": { "provenance": { "source": "person-input" } },
    }))
    .unwrap();
    let r = VtaHcp
        .create_entry(&h.ctx(&origin, now), EntryAuthor::Person(by), body)
        .await
        .unwrap();
    let v = serde_json::to_value(r).unwrap();
    EntryId::new(v["entry"]["id"].as_str().unwrap())
}

/// The agent queries, so the entries are disclosed to it; returns the refs.
pub(crate) async fn disclose(
    h: &Harness,
    issued: &IssuedGrant,
    text: &str,
    now: SystemTime,
) -> Vec<String> {
    let origin = agent_origin("t-q");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let body: entries_query::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(), "purpose": PURPOSE, "query": text,
    }))
    .unwrap();
    let r = VtaHcp.query_entries(&ctx, &grant, &body).await.unwrap();
    serde_json::to_value(r).unwrap()["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["ref"].as_str().unwrap().to_owned())
        .collect()
}

async fn get(
    h: &Harness,
    issued: &IssuedGrant,
    body: Value,
    now: SystemTime,
) -> Result<Value, HcpError> {
    let origin = agent_origin("t-g");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE)).await?;
    let mut body = body;
    body["accessToken"] = json!(issued.token.expose());
    body["purpose"] = json!(PURPOSE);
    let p: entries_get::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp.get_entry(&ctx, &grant, &p).await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

async fn revise(
    h: &Harness,
    issued: &IssuedGrant,
    body: Value,
    now: SystemTime,
) -> Result<Value, HcpError> {
    let origin = agent_origin("t-r");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any()).await?;
    let mut body = body;
    body["accessToken"] = json!(issued.token.expose());
    let p: entries_revise::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp.revise_entry(&ctx, &grant, &p).await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

async fn withdraw(
    h: &Harness,
    issued: &IssuedGrant,
    r#ref: &str,
    now: SystemTime,
) -> Result<Value, HcpError> {
    let origin = agent_origin("t-w");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write_any()).await?;
    let p: entries_withdraw::Payload = serde_json::from_value(json!({
        "ref": r#ref, "reason": "The person asked to forget it.",
        "accessToken": issued.token.expose(),
    }))
    .unwrap();
    let r = VtaHcp.withdraw_entry(&ctx, &grant, &p).await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

fn revision(r#ref: &str, expected: u64, value: &str) -> Value {
    json!({
        "ref": r#ref,
        "expectedVersion": expected,
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "reason": "The person added a detail.",
    })
}

async fn rows(h: &Harness, kind: HcpEventKind, outcome: EventOutcome) -> Vec<IndexRow> {
    h.index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == kind && r.event.outcome == outcome)
        .collect()
}

async fn last_denied(h: &Harness, kind: HcpEventKind) -> IndexRow {
    rows(h, kind, EventOutcome::Denied)
        .await
        .pop()
        .expect("a refusal leaves a row")
}

/// An entry created by the person, disclosed to a fresh grant's client.
async fn disclosed_entry(h: &Harness, now: SystemTime) -> (IssuedGrant, EntryId, String) {
    let id = person_creates(h, "Prefers a window seat", &["preferences"], now).await;
    let issued = issue(h, "t-1", now).await;
    let refs = disclose(h, &issued, "seat", now).await;
    assert_eq!(refs.len(), 1);
    (issued, id, refs[0].clone())
}

// ---- get -------------------------------------------------------------------

#[tokio::test]
async fn hcp_5_2_2_a_client_gets_an_entry_it_was_disclosed_by_its_ref() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, id, r#ref) = disclosed_entry(&h, now).await;
    let r = get(&h, &issued, json!({ "ref": r#ref }), now)
        .await
        .unwrap();
    assert_eq!(r["entry"]["ref"], r#ref.as_str());
    assert_eq!(r["entry"]["content"]["value"], "Prefers a window seat");
    assert!(r["entry"].get("id").is_none(), "a disclosure has no id");
    assert_eq!(r["minimization"]["method"], "none");
    assert_eq!(r["directives"], json!([]), "a Context Client gets a list");

    // The get's own `context.read`: the query's was recorded at the same
    // instant, so it is found by its `retrievalId`, not by order.
    let read = rows(&h, HcpEventKind::ContextRead, EventOutcome::Success).await;
    let ev = &read
        .iter()
        .find(|row| row.event.retrieval_id.as_deref() == r["retrievalId"].as_str())
        .expect("the get's context.read")
        .event;
    assert_eq!(ev.refs, vec![r#ref]);
    assert_eq!(ev.disclosed[0].entry_id, id);
}

#[tokio::test]
async fn question_6_a_context_client_naming_an_entry_id_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, id, r#ref) = disclosed_entry(&h, now).await;
    let err = get(&h, &issued, json!({ "entryId": id.as_str() }), now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::EntryIdFromContextClient)
    ));
    assert_permission_denied(&err);
    let row = last_denied(&h, HcpEventKind::ContextRead).await;
    assert!(
        row.event
            .refusal
            .unwrap()
            .contains("EntryIdFromContextClient")
    );

    // Both, or neither, is malformed.
    for body in [json!({ "ref": r#ref, "entryId": id.as_str() }), json!({})] {
        let err = get(&h, &issued, body, now).await.unwrap_err();
        assert!(matches!(err, HcpError::Malformed(m) if m == NAME_ONE));
        let uri = <entries_get::Payload as trust_tasks_rs::Payload>::TYPE_URI;
        assert_eq!(
            err.refusal(uri).code(),
            RefusalCode::Standard(StandardCode::MalformedRequest)
        );
    }
}

#[tokio::test]
async fn hcp_5_2_2_a_ref_never_disclosed_under_the_grant_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Prefers a window seat", &["preferences"], now).await;
    let issued = issue(&h, "t-1", now).await;
    // The ref the grant would see, but never given: nothing was queried.
    let grant_id = GrantId::new(issued.grant.grant_id.to_string());
    let r#ref = crate::tests::TestKeys
        .disclosure_ref(&grant_id, &id)
        .await
        .unwrap();
    let err = get(&h, &issued, json!({ "ref": r#ref }), now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::UndisclosedRef)
    ));
    assert_permission_denied(&err);
    // A ref given to another grant reads the same.
    let other = issue(&h, "t-2", now).await;
    let other_ref = disclose(&h, &other, "seat", now).await.pop().unwrap();
    let err = get(&h, &issued, json!({ "ref": other_ref }), now)
        .await
        .unwrap_err();
    assert_permission_denied(&err);
}

#[tokio::test]
async fn hcp_5_2_2_a_version_the_entry_does_not_have_reads_as_not_authorized() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, _, r#ref) = disclosed_entry(&h, now).await;
    let err = get(&h, &issued, json!({ "ref": r#ref, "version": 7 }), now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::UnknownVersion)
    ));
    assert_permission_denied(&err);
}

// ---- revise and version history -------------------------------------------

#[tokio::test]
async fn hcp_5_2_4_a_revision_writes_the_next_version_and_keeps_the_prior_one() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, id, r#ref) = disclosed_entry(&h, now).await;
    let r = revise(
        &h,
        &issued,
        revision(&r#ref, 1, "Prefers an aisle seat"),
        now,
    )
    .await
    .unwrap();
    assert_eq!(r["entry"]["ref"], r#ref.as_str(), "the ref is unchanged");
    assert_eq!(r["entry"]["version"], 2);
    assert_eq!(r["entry"]["content"]["value"], "Prefers an aisle seat");

    // The current version, and the one it replaced, both readable.
    let cur = get(&h, &issued, json!({ "ref": r#ref }), now)
        .await
        .unwrap();
    assert_eq!(cur["entry"]["version"], 2);
    let old = get(&h, &issued, json!({ "ref": r#ref, "version": 1 }), now)
        .await
        .unwrap();
    assert_eq!(old["entry"]["content"]["value"], "Prefers a window seat");
    let kept = h.stores.entry_versions(&id).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].version.get(), 1);
    // Schema, subject and classification never change.
    let stored = h.stores.entry(&id).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(&stored.write.classification).unwrap(),
        serde_json::to_value(&kept[0].write.classification).unwrap()
    );

    // `context.revised`, with the new version and the reason.
    let revised = rows(&h, HcpEventKind::ContextRevised, EventOutcome::Success).await;
    assert_eq!(revised.len(), 1);
    assert_eq!(revised[0].event.version, Some(2));
    assert_eq!(
        revised[0].event.reason.as_deref(),
        Some("The person added a detail.")
    );
    assert_eq!(revised[0].event.entry_id.as_ref(), Some(&id));
}

#[tokio::test]
async fn hcp_5_2_4_a_stale_expected_version_is_a_version_conflict_and_changes_nothing() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, id, r#ref) = disclosed_entry(&h, now).await;
    revise(
        &h,
        &issued,
        revision(&r#ref, 1, "Prefers an aisle seat"),
        now,
    )
    .await
    .unwrap();
    let err = revise(&h, &issued, revision(&r#ref, 1, "Prefers the front"), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::VersionConflict));
    let uri = <entries_revise::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let RefusalCode::Declared(code) = err.refusal(uri).code() else {
        panic!("hcp:versionConflict is declared by hcp/entries/revise");
    };
    assert_eq!(code.code, "hcp:versionConflict");
    assert!(!code.retryable);
    assert_eq!(h.stores.entry(&id).await.unwrap().unwrap().version.get(), 2);
    let row = last_denied(&h, HcpEventKind::ContextRevised).await;
    assert!(row.event.refusal.unwrap().contains("VersionConflict"));
}

#[tokio::test]
async fn hcp_5_2_4_a_grant_without_write_cannot_revise() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, _, r#ref) = disclosed_entry(&h, now).await;
    // An entry in a category the grant does not write: the person's, in
    // `preferences` and `travel`; the grant covers `preferences` only.
    let both = person_creates(
        &h,
        "Seat preferences while travelling",
        &["preferences", "travel"],
        now,
    )
    .await;
    let refs = disclose(&h, &issued, "travelling", now).await;
    let grant_id = GrantId::new(issued.grant.grant_id.to_string());
    let both_ref = crate::tests::TestKeys
        .disclosure_ref(&grant_id, &both)
        .await
        .unwrap();
    assert!(refs.contains(&both_ref));
    let err = revise(&h, &issued, revision(&both_ref, 1, "x"), now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::EntryCategory)
    ));
    assert_permission_denied(&err);
    // The single-category entry is revisable.
    revise(&h, &issued, revision(&r#ref, 1, "y"), now)
        .await
        .unwrap();
}

#[tokio::test]
async fn hcp_15_1_a_revision_to_model_inferred_is_refused() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, _, r#ref) = disclosed_entry(&h, now).await;
    let mut body = revision(&r#ref, 1, "Probably prefers aisle seats");
    body["assertion"] = json!({ "declarationType": "model-inferred", "confidence": "medium" });
    let err = revise(&h, &issued, body, now).await.unwrap_err();
    assert!(matches!(err, HcpError::Malformed(_)));
}

// ---- withdraw --------------------------------------------------------------

#[tokio::test]
async fn hcp_5_2_5_a_withdrawn_entry_is_never_disclosed_again() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, id, r#ref) = disclosed_entry(&h, now).await;
    let r = withdraw(&h, &issued, &r#ref, now).await.unwrap();
    assert_eq!(r["ref"], r#ref.as_str());
    assert_eq!(r["status"], "deleted");
    assert_eq!(r["hardDeleted"], false);
    assert!(
        r.get("entryId").is_none(),
        "the entry as the caller named it"
    );
    assert_eq!(
        h.stores.entry(&id).await.unwrap().unwrap().status,
        EntryStatus::Deleted
    );
    assert!(disclose(&h, &issued, "seat", now).await.is_empty());
    let err = get(&h, &issued, json!({ "ref": r#ref }), now)
        .await
        .unwrap_err();
    assert_permission_denied(&err);
    let err = revise(&h, &issued, revision(&r#ref, 1, "z"), now)
        .await
        .unwrap_err();
    assert_permission_denied(&err);

    // Question 10: withdrawing again succeeds, and is audited again.
    withdraw(&h, &issued, &r#ref, now).await.unwrap();
    let withdrawn = rows(&h, HcpEventKind::ContextWithdrawn, EventOutcome::Success).await;
    assert_eq!(withdrawn.len(), 2);
    assert_eq!(
        withdrawn[0].event.reason.as_deref(),
        Some("The person asked to forget it.")
    );
}
