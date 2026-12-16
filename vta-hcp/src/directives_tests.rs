//! The A7 acceptance tests (docs/05-design-notes/hcp-tasks.md):
//! `hcp/directives/set` and the directives a query result carries, on the
//! harness in `tests.rs`. Every response is validated against its pinned
//! schema; every refusal asserts the wire code, the typed error and the row.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::VtaHcp;
use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::directives::SET_BY_CONTEXT_SUBJECT;
use crate::error::{HcpError, NotPermittedCause};
use crate::events::{EventOutcome, HcpEventKind};
use crate::provider::{EntryAuthor, HcpProvider, IssuedGrant};
use crate::tests::{ADMIN, Harness, PURPOSE, agent_origin, assert_permission_denied, issue};
use crate::wire::{
    directives_list, directives_remove, directives_set, entries_create, entries_query,
};

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let uri = R::TYPE_URI;
    let schema = vti_specs_hcp::schema_index::schema_for(uri).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
}

fn admin() -> (RequestOrigin, ManagementAuthority) {
    let origin = RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let by = ManagementAuthority::from_enrolled_admin(&origin, &Vid::new(ADMIN)).unwrap();
    (origin, by)
}

fn set_payload(v: Value) -> directives_set::Payload {
    serde_json::from_value(v).unwrap()
}

async fn set(h: &Harness, body: Value, now: SystemTime) -> Result<Value, HcpError> {
    let (origin, by) = admin();
    let r = VtaHcp
        .set_directive(&h.ctx(&origin, now), &by, &set_payload(body))
        .await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

async fn create(h: &Harness, value: &str, categories: &[&str], now: SystemTime) {
    let (origin, by) = admin();
    let write: entries_create::Payload = serde_json::from_value(json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": categories },
        "record": { "provenance": { "source": "person-input" } },
    }))
    .unwrap();
    VtaHcp
        .create_entry(&h.ctx(&origin, now), EntryAuthor::Person(by), write)
        .await
        .unwrap();
}

async fn query(h: &Harness, issued: &IssuedGrant, text: &str, now: SystemTime) -> Value {
    let origin = agent_origin("urn:uuid:thread-a7");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let payload: entries_query::Payload = serde_json::from_value(
        json!({ "accessToken": issued.token.expose(), "purpose": PURPOSE, "query": text }),
    )
    .unwrap();
    let r = VtaHcp.query_entries(&ctx, &grant, &payload).await.unwrap();
    assert_valid(&r);
    serde_json::to_value(r).unwrap()
}

fn texts(r: &Value) -> Vec<String> {
    r["directives"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["text"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn hcp_6_4_set_answers_the_directive_as_held_with_the_providers_members() {
    let h = Harness::new();
    let now = crate::clock::now();
    let r = set(
        &h,
        json!({
            "action": "share",
            "effect": "deny",
            "text": "Never pass my preferences to another agent.",
            "categories": ["preferences"],
        }),
        now,
    )
    .await
    .unwrap();
    let d = &r["directive"];
    assert!(d["directiveId"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(d["setBy"], SET_BY_CONTEXT_SUBJECT);
    assert_eq!(d["effect"], "deny");
    assert_eq!(d["categories"], json!(["preferences"]));
    // Absent stays absent: every operator, never `[]`.
    assert!(d.get("operators").is_none(), "{d:#}");

    let held = h.stores.all_directives().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].set_by_client.as_str(), ADMIN);
}

#[tokio::test]
async fn hcp_8_1_directive_set_is_recorded_without_its_text() {
    let h = Harness::new();
    let now = crate::clock::now();
    let r = set(
        &h,
        json!({
            "action": "sign",
            "effect": "ask-first",
            "text": "Ask me before you sign anything.",
            "operators": ["operator.example"],
        }),
        now,
    )
    .await
    .unwrap();
    let rows = h.index().await;
    let row = rows
        .iter()
        .find(|r| r.event.kind == HcpEventKind::DirectiveSet)
        .expect("a directive.set row");
    assert_eq!(row.event.outcome, EventOutcome::Success);
    let facts = row.event.directive.as_ref().unwrap();
    assert_eq!(
        facts.directive_id.as_str(),
        r["directive"]["directiveId"].as_str().unwrap()
    );
    assert_eq!(facts.action, "sign");
    assert_eq!(facts.effect, "ask-first");
    assert_eq!(facts.operators, vec!["operator.example".to_owned()]);
    assert_eq!(facts.set_by, SET_BY_CONTEXT_SUBJECT);
    let raw = serde_json::to_string(&row.event).unwrap();
    assert!(!raw.contains("sign anything"), "the text is never audited");
}

#[tokio::test]
async fn hcp_6_1_9_a_context_clients_token_never_sets_a_directive() {
    let h = Harness::new();
    let now = crate::clock::now();
    let err = set(
        &h,
        json!({
            "action": "share",
            "effect": "deny",
            "text": "x",
            "accessToken": "hcp_at_lifted",
        }),
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert_permission_denied(&err);
    assert!(h.stores.all_directives().await.unwrap().is_empty());
    let rows = h.index().await;
    assert!(
        rows.iter()
            .any(|r| r.event.kind == HcpEventKind::DirectiveSet
                && r.event.outcome == EventOutcome::Denied)
    );
}

#[tokio::test]
async fn hcp_6_4_a_second_identical_document_sets_a_second_directive() {
    let h = Harness::new();
    let now = crate::clock::now();
    let body = json!({ "action": "transact", "effect": "deny", "text": "No purchases." });
    let a = set(&h, body.clone(), now).await.unwrap();
    let b = set(&h, body, now).await.unwrap();
    assert_ne!(a["directive"]["directiveId"], b["directive"]["directiveId"]);
    assert_eq!(h.stores.all_directives().await.unwrap().len(), 2);
}

#[tokio::test]
async fn hcp_6_4_a_query_carries_every_directive_that_applies_and_no_other() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "urn:uuid:thread-a7", now).await;
    create(&h, "Prefers a window seat", &["preferences"], now).await;

    // Before any directive: an empty list, never null, for a Context Client.
    let r = query(&h, &issued, "seat", now).await;
    assert_eq!(r["directives"], json!([]));

    for (text, extra) in [
        ("every category, every operator", json!({})),
        ("preferences only", json!({ "categories": ["preferences"] })),
        ("health only", json!({ "categories": ["health_context"] })),
        (
            "our operator by domain",
            json!({ "operators": ["operator.example"] }),
        ),
        (
            "our operator by id",
            json!({ "operators": ["https://operator.example"] }),
        ),
        (
            "another operator",
            json!({ "operators": ["other.example"] }),
        ),
    ] {
        let mut body = json!({ "action": "share", "effect": "deny", "text": text });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        set(&h, body, now).await.unwrap();
    }

    // Set in one second, so compared as a set: directives set in the same
    // second have no order between them.
    let r = query(&h, &issued, "seat", now).await;
    let mut got = texts(&r);
    got.sort();
    assert_eq!(
        got,
        vec![
            "every category, every operator",
            "our operator by domain",
            "our operator by id",
            "preferences only",
        ]
    );
}

#[tokio::test]
async fn hcp_6_4_a_result_disclosing_nothing_carries_only_uncategorised_directives() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "urn:uuid:thread-a7", now).await;
    set(
        &h,
        json!({ "action": "share", "effect": "deny", "text": "everywhere" }),
        now,
    )
    .await
    .unwrap();
    set(
        &h,
        json!({ "action": "share", "effect": "deny", "text": "prefs", "categories": ["preferences"] }),
        now,
    )
    .await
    .unwrap();
    let r = query(&h, &issued, "anything", now).await;
    assert!(r["entries"].as_array().unwrap().is_empty());
    assert_eq!(texts(&r), vec!["everywhere"]);
}

async fn list_directives(h: &Harness, now: SystemTime) -> Value {
    let (origin, by) = admin();
    let p: directives_list::Payload = serde_json::from_value(json!({})).unwrap();
    let r = VtaHcp
        .list_directives(&h.ctx(&origin, now), &by, &p)
        .await
        .unwrap();
    assert_valid(&r);
    serde_json::to_value(r).unwrap()
}

async fn remove(h: &Harness, body: Value, now: SystemTime) -> Result<(), HcpError> {
    let (origin, by) = admin();
    let p: directives_remove::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp
        .remove_directive(&h.ctx(&origin, now), &by, &p)
        .await?;
    assert_valid(&r);
    Ok(())
}

#[tokio::test]
async fn hcp_9_4_15_the_list_carries_every_directive_held_oldest_first() {
    let h = Harness::new();
    let now = crate::clock::now();
    assert!(texts(&list_directives(&h, now).await).is_empty());
    set(
        &h,
        json!({ "action": "share", "effect": "deny", "text": "first" }),
        now,
    )
    .await
    .unwrap();
    set(
        &h,
        json!({ "action": "sign", "effect": "ask-first", "text": "second" }),
        now + Duration::from_secs(1),
    )
    .await
    .unwrap();
    let r = list_directives(&h, now).await;
    assert_eq!(texts(&r), vec!["first".to_owned(), "second".to_owned()]);
    // A read: no event.
    assert!(
        h.index()
            .await
            .iter()
            .all(|row| row.event.kind == HcpEventKind::DirectiveSet)
    );
}

#[tokio::test]
async fn hcp_6_4_a_removed_directive_is_recorded_then_no_longer_held_or_delivered() {
    let h = Harness::new();
    let now = crate::clock::now();
    let set_r = set(
        &h,
        json!({
            "action": "share",
            "effect": "deny",
            "text": "Never share my preferences.",
            "categories": ["preferences"],
            "operators": ["operator.example"],
        }),
        now,
    )
    .await
    .unwrap();
    let id = set_r["directive"]["directiveId"]
        .as_str()
        .unwrap()
        .to_owned();

    remove(&h, json!({ "directiveId": id }), now).await.unwrap();

    assert!(texts(&list_directives(&h, now).await).is_empty());
    let rows = h.index().await;
    let row = rows
        .iter()
        .find(|r| r.event.kind == HcpEventKind::DirectiveRemoved)
        .expect("a directive.removed row");
    assert_eq!(row.event.outcome, EventOutcome::Success);
    let facts = row.event.directive.as_ref().unwrap();
    assert_eq!(facts.directive_id.as_str(), id);
    assert_eq!(facts.action, "share");
    assert_eq!(facts.effect, "deny");
    assert_eq!(facts.operators, vec!["operator.example".to_owned()]);
    assert_eq!(facts.set_by, SET_BY_CONTEXT_SUBJECT);
    let raw = serde_json::to_string(&row.event).unwrap();
    assert!(!raw.contains("Never share"), "the text is never audited");
}

#[tokio::test]
async fn hcp_question_27_an_unknown_or_removed_directive_is_permission_denied() {
    let h = Harness::new();
    let now = crate::clock::now();
    let set_r = set(
        &h,
        json!({ "action": "share", "effect": "deny", "text": "x" }),
        now,
    )
    .await
    .unwrap();
    let id = set_r["directive"]["directiveId"]
        .as_str()
        .unwrap()
        .to_owned();
    remove(&h, json!({ "directiveId": id }), now).await.unwrap();

    for named in [id.as_str(), "urn:uuid:00000000-0000-4000-8000-000000000000"] {
        let err = remove(&h, json!({ "directiveId": named }), now)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HcpError::NotPermitted(NotPermittedCause::UnknownDirective)
        ));
        assert_permission_denied(&err);
    }
    let removed = h
        .index()
        .await
        .iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::DirectiveRemoved
                && r.event.outcome == EventOutcome::Success
        })
        .count();
    assert_eq!(removed, 1, "one removal recorded");
}

#[tokio::test]
async fn hcp_6_1_9_a_context_clients_token_never_removes_a_directive() {
    let h = Harness::new();
    let now = crate::clock::now();
    let set_r = set(
        &h,
        json!({ "action": "share", "effect": "deny", "text": "x" }),
        now,
    )
    .await
    .unwrap();
    let id = set_r["directive"]["directiveId"]
        .as_str()
        .unwrap()
        .to_owned();
    let err = remove(
        &h,
        json!({ "directiveId": id, "accessToken": "hcp_at_lifted" }),
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert_eq!(texts(&list_directives(&h, now).await).len(), 1);
}
