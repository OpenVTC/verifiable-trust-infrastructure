//! The A4 acceptance tests (docs/05-design-notes/hcp-tasks.md):
//! `hcp/entries/create` and the lexical `hcp/entries/query`, on the harness in
//! `tests.rs`. Every refusal test asserts the wire code, the typed error and
//! the audit row; every response is validated against its pinned schema.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::StandardCode;

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entries::{MODEL_INFERRED_REFUSED, use_until};
use crate::error::{HcpError, OutsideGrantCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::{EntryId, GrantId};
use crate::provider::{EntryAuthor, HcpProvider, IssuedGrant};
use crate::tests::{
    ADMIN, AGENT, DeadSink, Harness, PURPOSE, TestKeys, agent_origin, assert_permission_denied,
    issue,
};
use crate::wire::{entries_create, entries_query};
use crate::{HcpKeys, VtaHcp};

fn create_uri() -> &'static str {
    <entries_create::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) {
    let uri = R::TYPE_URI;
    let schema = vti_specs_hcp::schema_index::schema_for(uri).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
}

/// The admin DID, with a fresh document id (a create is keyed by its document).
fn admin_doc() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn write(value: &str, categories: &[&str]) -> Value {
    json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": categories },
        "record": { "provenance": { "source": "person-input" } },
    })
}

fn payload(v: Value) -> entries_create::Payload {
    serde_json::from_value(v).unwrap()
}

/// The person writes `value` through the Management Client.
async fn person_creates(
    h: &Harness,
    origin: &RequestOrigin,
    body: Value,
    now: DateTime<Utc>,
) -> Result<entries_create::Response, HcpError> {
    let by = ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap();
    VtaHcp
        .create_entry(&h.ctx(origin, now), EntryAuthor::Person(by), payload(body))
        .await
}

async fn create(h: &Harness, value: &str, categories: &[&str], now: DateTime<Utc>) -> Value {
    let r = person_creates(h, &admin_doc(), write(value, categories), now)
        .await
        .unwrap();
    assert_valid(&r);
    serde_json::to_value(r).unwrap()
}

fn query_body(token: &IssuedGrant, text: &str, max: Option<u64>) -> entries_query::Payload {
    let mut v = json!({ "accessToken": token.token.expose(), "purpose": PURPOSE, "query": text });
    if let Some(m) = max {
        v["maxEntries"] = json!(m);
    }
    serde_json::from_value(v).unwrap()
}

async fn query(
    h: &Harness,
    thread: &str,
    issued: &IssuedGrant,
    text: &str,
    max: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Value, HcpError> {
    let origin = agent_origin(thread);
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE)).await?;
    let r = VtaHcp
        .query_entries(&ctx, &grant, &query_body(issued, text, max))
        .await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

fn values(r: &Value) -> Vec<String> {
    r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["content"]["value"].as_str().unwrap().to_owned())
        .collect()
}

async fn rows(h: &Harness, kind: HcpEventKind, outcome: EventOutcome) -> Vec<IndexRow> {
    h.index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == kind && r.event.outcome == outcome)
        .collect()
}

/// The refusal of a create: the wire code, and the one denied row it left.
async fn assert_create_refused(h: &Harness, err: &HcpError, code: StandardCode, cause: &str) {
    assert_eq!(
        err.refusal(create_uri()).code(),
        RefusalCode::Standard(code)
    );
    let denied = rows(h, HcpEventKind::ContextCreated, EventOutcome::Denied).await;
    let row = denied.last().expect("a refusal leaves a row");
    assert!(
        row.event.refusal.as_deref().unwrap().contains(cause),
        "{:?}",
        row.event.refusal
    );
}

// ---- create ----------------------------------------------------------------

#[tokio::test]
async fn hcp_5_2_3_a_person_declared_entry_appears_in_the_next_query() {
    let h = Harness::new();
    let now = Utc::now();
    let created = create(&h, "Prefers a window seat", &["preferences"], now).await;
    // The Management Client gets the whole entry (HCP 5.2.3).
    let entry = &created["entry"];
    let id = EntryId::new(entry["id"].as_str().unwrap());
    assert_eq!(entry["record"]["version"], 1);
    assert_eq!(
        entry["record"]["provenance"]["submittedByClient"]["id"],
        ADMIN
    );
    // Stored with no token, and recorded as `context.created` by entry id.
    let stored = h.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(stored[0].write.access_token.is_none());
    let created_rows = rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success).await;
    assert_eq!(created_rows.len(), 1);
    assert_eq!(created_rows[0].event.entry_id.as_ref(), Some(&id));

    let issued = issue(&h, "t-q", now).await;
    let r = query(&h, "t-q", &issued, "seat", None, now).await.unwrap();
    assert_eq!(values(&r), ["Prefers a window seat"]);
    let d = &r["entries"][0];
    let grant_id = GrantId::new(issued.grant.grant_id.to_string());
    let expected_ref = TestKeys.disclosure_ref(&grant_id, &id).await.unwrap();
    assert_eq!(d["ref"], expected_ref.as_str());
    for withheld in ["id", "subject", "record", "schema"] {
        assert!(
            d.get(withheld).is_none(),
            "a disclosure withholds {withheld}"
        );
    }
    assert_eq!(r["minimization"]["method"], "lexical");
    assert_eq!(r["directives"], json!([]), "a Context Client gets a list");
    assert_eq!(r["categoriesSearched"], json!(["preferences"]));

    // `context.read`, recorded with the ref, the entry id and the useUntil.
    let read = rows(&h, HcpEventKind::ContextRead, EventOutcome::Success).await;
    assert_eq!(read.len(), 1);
    let ev = &read[0].event;
    assert_eq!(ev.refs, vec![expected_ref]);
    assert_eq!(ev.disclosed.len(), 1);
    assert_eq!(ev.disclosed[0].entry_id, id);
    assert_eq!(
        ev.use_until,
        Some(use_until(
            now,
            issued
                .grant
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
        ))
    );
    assert_eq!(ev.retrieval_id.as_deref(), r["retrievalId"].as_str());
    assert_eq!(ev.grant_id.as_ref(), Some(&grant_id));
}

#[tokio::test]
async fn hcp_15_1_a_model_inferred_create_is_refused_malformed_request() {
    let h = Harness::new();
    let mut body = write("Prefers a window table", &["preferences"]);
    body["assertion"] = json!({ "declarationType": "model-inferred", "confidence": "medium" });
    let err = person_creates(&h, &admin_doc(), body, Utc::now())
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::Malformed(m) if m == MODEL_INFERRED_REFUSED));
    assert!(
        err.refusal(create_uri())
            .message()
            .contains("does not accept model-inferred")
    );
    assert_create_refused(&h, &err, StandardCode::MalformedRequest, "model-inferred").await;
    assert!(h.stores.entries().await.unwrap().is_empty());
    assert!(
        rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn hcp_5_2_3_a_write_breaking_a_create_rule_is_malformed_request() {
    let h = Harness::new();
    let cases: Vec<(Value, &str)> = vec![
        (
            json!({ "declarationType": "issuer-attested" }),
            crate::vc_evidence::ISSUER_ATTESTED_NEEDS_CREDENTIAL,
        ),
        (
            json!({ "declarationType": "person-declared", "confidence": "high" }),
            "confidence is null",
        ),
    ];
    for (assertion, why) in cases {
        let mut body = write("x", &["preferences"]);
        body["assertion"] = assertion;
        let err = person_creates(&h, &admin_doc(), body, Utc::now())
            .await
            .unwrap_err();
        assert!(
            matches!(&err, HcpError::Malformed(m) if m.contains(why)),
            "{err:?}"
        );
        assert_create_refused(&h, &err, StandardCode::MalformedRequest, why).await;
    }
    assert!(h.stores.entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_5_2_3_a_client_writes_under_its_grant_and_gets_a_disclosure() {
    let h = Harness::new();
    let now = Utc::now();
    let issued = issue(&h, "t-w", now).await;
    let origin = agent_origin("t-w");
    let ctx = h.ctx(&origin, now);
    let mut body = write("Vegetarian", &["preferences"]);
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let r = VtaHcp
        .create_entry(&ctx, EntryAuthor::Grant(Box::new(grant)), payload(body))
        .await
        .unwrap();
    assert_valid(&r);
    let r = serde_json::to_value(r).unwrap();
    assert!(
        r["entry"].get("id").is_none(),
        "a Context Client sees a ref"
    );
    let stored = h.stores.entries().await.unwrap();
    assert!(stored[0].write.access_token.is_none(), "no token is stored");
    let grant_id = GrantId::new(issued.grant.grant_id.to_string());
    let r#ref = TestKeys
        .disclosure_ref(&grant_id, &stored[0].id)
        .await
        .unwrap();
    assert_eq!(r["entry"]["ref"], r#ref.as_str());
    let row = &rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success).await[0];
    assert_eq!(row.event.grant_id.as_ref(), Some(&grant_id));
    assert_eq!(row.event.client.as_ref(), Some(&Vid::new(AGENT)));
    assert_eq!(row.event.refs, vec![r#ref]);
}

#[tokio::test]
async fn hcp_5_2_3_a_client_write_about_another_subject_is_permission_denied() {
    let h = Harness::new();
    let now = Utc::now();
    let issued = issue(&h, "t-s", now).await;
    let origin = agent_origin("t-s");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    let err = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            payload(write("x", &["preferences"])),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::Subject)
    ));
    assert_permission_denied(&err);
    assert_create_refused(&h, &err, StandardCode::PermissionDenied, "Subject").await;
    assert!(h.stores.entries().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_9_6_a_redelivered_create_gets_the_original_answer_and_no_second_event() {
    let h = Harness::new();
    let now = Utc::now();
    let origin = admin_doc();
    let first = person_creates(&h, &origin, write("Vegetarian", &["preferences"]), now)
        .await
        .unwrap();
    let again = person_creates(
        &h,
        &origin,
        write("Vegetarian", &["preferences"]),
        now + Duration::seconds(30),
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&again).unwrap()
    );
    assert_eq!(h.stores.entries().await.unwrap().len(), 1);
    assert_eq!(
        rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success)
            .await
            .len(),
        1
    );

    // The same document id with other content is `idConflict`.
    let err = person_creates(&h, &origin, write("Vegan", &["preferences"]), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::IdConflict));
    assert_create_refused(&h, &err, StandardCode::IdConflict, "IdConflict").await;
    assert_eq!(h.stores.entries().await.unwrap().len(), 1);
}

// ---- the person's own subject id ----------------------------------------------

/// The person's own id, as the Management Client (the enrolled admin DID)
/// sees it: the pairwise construction every client gets.
async fn person_id() -> String {
    TestKeys
        .pairwise_subject_id(&Vid::new(ADMIN))
        .await
        .unwrap()
}

/// HCP 3.4: a tokenless create is stored under the person's own id whatever
/// `subject.id` it carried; the answered `Entry` shows that id as `subject.id`,
/// `assertedBy` and the Management Client's operator, never the admin DID; two
/// creates carry the same id; and the `context.created` row (and the audit
/// event the person reads) names the person by it.
#[tokio::test]
async fn hcp_3_4_the_persons_create_is_stored_under_the_persons_own_id() {
    let h = Harness::new();
    let now = Utc::now();
    let person = person_id().await;

    let mut junk = write("Vegetarian", &["preferences"]);
    junk["subject"]["id"] = json!("urn:x:junk-the-provider-ignores");
    let first = person_creates(&h, &admin_doc(), junk, now).await.unwrap();
    assert_valid(&first);
    let first = serde_json::to_value(first).unwrap();
    let e = &first["entry"];
    assert_eq!(e["subject"]["id"], person.as_str(), "{e:#}");
    let prov = &e["record"]["provenance"];
    assert_eq!(prov["assertedBy"]["id"], person.as_str());
    assert_eq!(prov["submittedByClient"]["operator"]["id"], person.as_str());
    assert_eq!(
        prov["submittedByClient"]["id"], ADMIN,
        "the client is the admin DID"
    );
    assert!(
        !e["subject"].to_string().contains(ADMIN),
        "the person is never the admin DID"
    );

    // A second create, carrying the id the first answered, gets the same id.
    let mut learned = write("Window seat", &["preferences"]);
    learned["subject"]["id"] = e["subject"]["id"].clone();
    let second = person_creates(&h, &admin_doc(), learned, now)
        .await
        .unwrap();
    let second = serde_json::to_value(second).unwrap();
    assert_eq!(second["entry"]["subject"]["id"], person.as_str());

    let stored = h.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 2);
    for entry in &stored {
        assert_eq!(entry.write.subject.id.as_str(), person.as_str());
    }

    let created = rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success).await;
    assert_eq!(created.len(), 2);
    let o = admin_doc();
    let by = ManagementAuthority::from_enrolled_admin(&o, &Vid::new(ADMIN)).unwrap();
    for row in &created {
        assert_eq!(row.event.subject.as_deref(), Some(person.as_str()));
        assert_eq!(row.actor, ADMIN, "the admin DID is the actor only");
        let ev = crate::audit::event_json(&h.ctx(&o, now), &by, row)
            .await
            .unwrap();
        assert_eq!(
            ev["participants"]["authorizingPrincipal"]["id"],
            person.as_str()
        );
    }
}

/// HCP 3.4: the person's id joins no client: it differs from every client's
/// pairwise id for the same person, and a client's create under its grant is
/// still checked against, and stored under, its grant's subject.
#[tokio::test]
async fn hcp_3_4_the_persons_id_is_no_clients_and_a_client_is_still_checked() {
    let h = Harness::new();
    let now = Utc::now();
    let person = person_id().await;
    let issued = issue(&h, "t-p", now).await;
    assert_ne!(person, issued.grant.subject.id.as_str());
    for client in [AGENT, crate::tests::OTHER] {
        let theirs = TestKeys
            .pairwise_subject_id(&Vid::new(client))
            .await
            .unwrap();
        assert_ne!(person, theirs, "{client}");
    }

    let origin = agent_origin("t-p");
    let ctx = h.ctx(&origin, now);
    let grant = || async {
        verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
            .await
            .unwrap()
    };
    // The person's id is not the client's pseudonym: refused as before.
    let mut body = write("x", &["preferences"]);
    body["subject"]["id"] = json!(person);
    let err = VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant().await)),
            payload(body),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::Subject)
    ));
    assert_create_refused(&h, &err, StandardCode::PermissionDenied, "Subject").await;

    // Under its own pseudonym it writes, and the entry keeps that pseudonym.
    let mut body = write("y", &["preferences"]);
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant().await)),
            payload(body),
        )
        .await
        .unwrap();
    let stored = h.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].write.subject.id.as_str(),
        issued.grant.subject.id.as_str()
    );
    let row = &rows(&h, HcpEventKind::ContextCreated, EventOutcome::Success).await[0];
    assert!(
        row.event.subject.is_none(),
        "a client's row names no person"
    );
}

/// The answer path keeps the JSON it built: the `Entry` the Management Client
/// is answered is exactly the provider's JSON for the stored entry, with
/// nothing dropped by the generated type it is carried in (trust-tasks-tf
/// #1421: an `anyOf` response member could lose a whole `Entry` when *read*;
/// the provider never reads one, it only writes one).
#[tokio::test]
async fn hcp_5_2_3_the_answered_entry_is_the_providers_json_whole() {
    let h = Harness::new();
    let now = Utc::now();
    let origin = admin_doc();
    let r = person_creates(&h, &origin, write("Vegetarian", &["preferences"]), now)
        .await
        .unwrap();
    let stored = h.stores.entries().await.unwrap();
    let built = crate::entries::entry_json(&h.ctx(&origin, now), &stored[0])
        .await
        .unwrap();
    assert_eq!(serde_json::to_value(r).unwrap()["entry"], built);
}

#[tokio::test]
async fn vti_aud_003_a_create_or_query_is_refused_when_its_audit_row_cannot_be_written() {
    let mut h = Harness::new();
    let now = Utc::now();
    let issued = issue(&h, "t-dead", now).await;
    create(&h, "Prefers a window seat", &["preferences"], now).await;
    h.audit = Arc::new(DeadSink);
    let err = person_creates(&h, &admin_doc(), write("x", &["preferences"]), now)
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::AuditUnavailable));
    assert_eq!(
        err.refusal(create_uri()).code(),
        RefusalCode::Standard(StandardCode::Unavailable)
    );
    assert_eq!(h.stores.entries().await.unwrap().len(), 1, "nothing stored");

    let err = query(&h, "t-dead", &issued, "seat", None, now)
        .await
        .unwrap_err();
    assert!(
        matches!(err, HcpError::AuditUnavailable),
        "nothing disclosed"
    );
}

// ---- query -------------------------------------------------------------------

#[tokio::test]
async fn hcp_7_2_a_query_returns_at_most_the_lesser_of_max_entries_and_20_never_padded() {
    let h = Harness::new();
    let now = Utc::now();
    let issued = issue(&h, "t-cap", now).await;
    let r = query(&h, "t-cap", &issued, "seat", Some(10), now)
        .await
        .unwrap();
    assert!(values(&r).is_empty(), "an empty answer is a success");
    for i in 0..2 {
        create(&h, &format!("note {i}"), &["preferences"], now).await;
    }
    let r = query(&h, "t-cap", &issued, "seat", Some(10), now)
        .await
        .unwrap();
    assert_eq!(values(&r).len(), 2, "never padded");
    for i in 2..25 {
        create(&h, &format!("note {i}"), &["preferences"], now).await;
    }
    let r = query(&h, "t-cap", &issued, "seat", None, now)
        .await
        .unwrap();
    assert_eq!(values(&r).len(), 5, "the default is 5");
    let r = query(&h, "t-cap", &issued, "seat", Some(20), now)
        .await
        .unwrap();
    assert_eq!(values(&r).len(), 20);
    // The schema caps `maxEntries` at 20; the provider's own cap holds too.
    assert_eq!(crate::policy::MAX_ENTRIES_CAP, 20);
}

#[tokio::test]
async fn hcp_7_3_lexical_relevance_orders_with_recency_breaking_ties_and_never_filters() {
    let h = Harness::new();
    let t0 = Utc::now();
    create(&h, "Window seat on long flights", &["preferences"], t0).await;
    create(
        &h,
        "Vegetarian meals",
        &["preferences"],
        t0 + Duration::seconds(1),
    )
    .await;
    create(
        &h,
        "Aisle seating on a short flight",
        &["preferences"],
        t0 + Duration::seconds(2),
    )
    .await;
    let now = t0 + Duration::seconds(3);
    let issued = issue(&h, "t-rel", now).await;
    let r = query(&h, "t-rel", &issued, "a seat on a flight", None, now)
        .await
        .unwrap();
    assert_eq!(
        values(&r),
        [
            // Three matches each ("seat", "on", "flight"); the newer first.
            "Aisle seating on a short flight",
            "Window seat on long flights",
            // No match: last, not dropped.
            "Vegetarian meals",
        ]
    );
    let r = query(&h, "t-rel", &issued, "vegetarian", Some(1), now)
        .await
        .unwrap();
    assert_eq!(values(&r), ["Vegetarian meals"]);
}

#[tokio::test]
async fn hcp_5_2_1_a_query_reads_only_the_grants_categories_and_purpose() {
    let h = Harness::new();
    let now = Utc::now();
    create(&h, "Peanut allergy", &["health_context"], now).await;
    let mut limited = write("Only for personalisation", &["preferences"]);
    limited["assertion"]["permittedPurposes"] =
        json!(["https://registry.trustoverip.org/dtg/purpose/personalisation/1"]);
    person_creates(&h, &admin_doc(), limited, now)
        .await
        .unwrap();
    create(&h, "Window seat", &["preferences", "health_context"], now).await;
    let issued = issue(&h, "t-cat", now).await;
    let r = query(&h, "t-cat", &issued, "seat allergy", None, now)
        .await
        .unwrap();
    assert_eq!(values(&r), ["Window seat"]);
    assert_eq!(
        r["entries"][0]["classification"]["categories"],
        json!(["preferences"]),
        "disclosed only under the categories the grant reads"
    );
}

#[tokio::test]
async fn hcp_7_4_a_ref_differs_per_grant_and_is_stable_within_one() {
    let h = Harness::new();
    let now = Utc::now();
    create(&h, "Window seat", &["preferences"], now).await;
    let a = issue(&h, "t-a", now).await;
    let b = issue(&h, "t-b", now).await;
    let ra = query(&h, "t-a", &a, "seat", None, now).await.unwrap();
    let ra2 = query(&h, "t-a", &a, "seat", None, now).await.unwrap();
    let rb = query(&h, "t-b", &b, "seat", None, now).await.unwrap();
    assert_eq!(ra["entries"][0]["ref"], ra2["entries"][0]["ref"]);
    assert_ne!(ra["entries"][0]["ref"], rb["entries"][0]["ref"]);
    assert_ne!(ra["retrievalId"], ra2["retrievalId"]);
}

#[tokio::test]
async fn hcp_7_6_use_until_is_at_most_an_hour_and_never_past_the_grant() {
    let h = Harness::new();
    let now = Utc::now();
    create(&h, "Window seat", &["preferences"], now).await;
    let issued = issue(&h, "t-u", now).await;
    let expires = chrono::DateTime::<chrono::Utc>::from(
        (issued.grant.expires_at.clone().unwrap()).system_time(),
    );

    let r = query(&h, "t-u", &issued, "seat", None, now).await.unwrap();
    let got: DateTime<Utc> = r["entries"][0]["useUntil"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(got <= now + Duration::hours(1));
    assert!(got > now + Duration::minutes(59));

    let late = expires - Duration::minutes(10);
    let r = query(&h, "t-u", &issued, "seat", None, late).await.unwrap();
    let got: DateTime<Utc> = r["entries"][0]["useUntil"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(got, expires, "never past the grant's expiresAt");
}
