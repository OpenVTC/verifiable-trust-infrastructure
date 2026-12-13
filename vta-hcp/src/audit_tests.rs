//! The A6 acceptance tests (docs/05-design-notes/hcp-tasks.md):
//! `hcp/audit/read` and `hcp/disclosures/summary` over the HCP index, their
//! filters and cursors, and the summary's notice state. Every response is
//! validated against its pinned schema; every refusal asserts the wire code
//! and the typed error (the spine records the row, `hcp_tests.rs`).

#![allow(deprecated)] // the superseded versions are still served and still tested.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::StandardCode;

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::cursor::{CURSOR_LIFETIME, CURSOR_REFUSED};
use crate::error::{HcpError, RefusalCode};
use crate::events::{self, HcpEvent, HcpEventKind};
use crate::model::NoticeId;
use crate::provider::{
    EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider, IssuedGrant, NoticeAnswer,
};
use crate::tests::{ADMIN, AGENT, Harness, PURPOSE};
use crate::wire::{audit_read, disclosures_summary, entries_create, entries_query, grants_revoke};
use crate::{StubHcp, VtaHcp};

fn assert_valid<R: serde::Serialize + trust_tasks_rs::Payload>(value: &R) -> Value {
    let uri = R::TYPE_URI;
    let schema = vti_specs_hcp::schema_index::schema_for(uri).unwrap();
    let json = serde_json::to_value(value).unwrap();
    if let Err(e) = trust_tasks_rs::validate::against_schema(schema, &json) {
        panic!("{uri}: {:?}\n{json:#}", e.messages());
    }
    json
}

fn audit_uri() -> &'static str {
    <audit_read::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn admin() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

fn as_client(vid: &str, thread: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(vid),
        Some(Vid::new(vid)),
        Transport::Tsp,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        Some(thread.to_owned()),
    )
}

async fn write(h: &Harness, value: &str, category: &str, now: DateTime<Utc>) {
    let o = admin();
    let p: entries_create::Payload = serde_json::from_value(json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": [category] },
        "record": { "provenance": { "source": "person-input" } },
    }))
    .unwrap();
    VtaHcp
        .create_entry(&h.ctx(&o, now), EntryAuthor::Person(by(&o)), p)
        .await
        .unwrap();
}

/// A grant for `client` (the stub approves at once, with a real token).
async fn grant_for(h: &Harness, client: &str, now: DateTime<Utc>) -> IssuedGrant {
    grant_over(h, client, &["preferences", "health_context"], now).await
}

/// A grant for `client` reading `categories`.
async fn grant_over(
    h: &Harness,
    client: &str,
    categories: &[&str],
    now: DateTime<Utc>,
) -> IssuedGrant {
    let origin = as_client(client, &format!("t-{client}"));
    let payload: crate::wire::grants_request::Payload = serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": categories,
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    }))
    .unwrap();
    match StubHcp
        .request_grant(
            &h.ctx(&origin, now),
            GrantRequest {
                payload: &payload,
                payload_digest: "d",
                consent: crate::provider::ConsentStatus::NotRaised,
            },
        )
        .await
        .unwrap()
    {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("{other:?}"),
    }
}

async fn query(h: &Harness, client: &str, issued: &IssuedGrant, text: &str, now: DateTime<Utc>) {
    let origin = as_client(client, &format!("t-{client}"));
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let q: entries_query::Payload = serde_json::from_value(
        json!({ "accessToken": issued.token.expose(), "purpose": PURPOSE, "query": text }),
    )
    .unwrap();
    VtaHcp.query_entries(&ctx, &grant, &q).await.unwrap();
}

async fn revoke(h: &Harness, issued: &IssuedGrant, now: DateTime<Utc>) -> Option<NoticeId> {
    let o = admin();
    let p: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": issued.grant.grant_id.to_string() })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap()
        .notice
        .map(|n| n.notice_id)
}

async fn read(h: &Harness, body: Value, now: DateTime<Utc>) -> Result<Value, HcpError> {
    let o = admin();
    let p: audit_read::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp.read_audit(&h.ctx(&o, now), &by(&o), &p).await?;
    Ok(assert_valid(&r))
}

async fn summary(h: &Harness, body: Value, now: DateTime<Utc>) -> Result<Value, HcpError> {
    let o = admin();
    let p: disclosures_summary::Payload = serde_json::from_value(body).unwrap();
    let r = VtaHcp
        .disclosures_summary(&h.ctx(&o, now), &by(&o), &p)
        .await?;
    Ok(assert_valid(&r))
}

fn types(page: &Value) -> Vec<String> {
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap().to_owned())
        .collect()
}

fn assert_cursor_refused(err: &HcpError) {
    assert!(
        matches!(err, HcpError::Malformed(m) if *m == CURSOR_REFUSED),
        "{err:?}"
    );
    assert_eq!(
        err.refusal(audit_uri()).code(),
        RefusalCode::Standard(StandardCode::MalformedRequest)
    );
}

// ---- hcp/audit/read -------------------------------------------------------------

/// HCP 8.2, 8.3, VTI-AUD-005: each event in the spec's shape, oldest first,
/// entries by id, references only; a refusal (an act that did not happen) is
/// not an event of the person's log.
#[tokio::test]
async fn hcp_8_2_the_audit_log_is_each_event_oldest_first_by_reference_only() {
    let h = Harness::new();
    let t0 = Utc::now();
    write(&h, "Prefers a window seat", "preferences", t0).await;
    let g = grant_for(&h, AGENT, t0 + Duration::seconds(1)).await;
    query(
        &h,
        AGENT,
        &g,
        "window seat please",
        t0 + Duration::seconds(2),
    )
    .await;
    // A refusal is in the chain, not in the person's log.
    let origin = as_client(AGENT, "t-x");
    events::record(
        &h.ctx(&origin, t0 + Duration::seconds(3)),
        &HcpEvent::denied(HcpEventKind::ContextRead, &HcpError::WrongClient),
    )
    .await
    .unwrap();
    revoke(&h, &g, t0 + Duration::seconds(4)).await;

    let page = read(&h, json!({}), t0 + Duration::seconds(5))
        .await
        .unwrap();
    assert_eq!(
        types(&page),
        [
            "context.created",
            "grant.issued",
            "context.read",
            "grant.revoked"
        ]
    );
    assert!(page.get("nextCursor").is_none(), "one page: no cursor");
    let text = page.to_string();
    for personal in ["Prefers a window seat", "window seat please", "Book travel"] {
        assert!(!text.contains(personal), "no personal data: {personal}");
    }
    let ev = &page["events"];
    let entry_id = ev[0]["entryId"].as_str().unwrap().to_owned();
    assert_eq!(
        ev[0]["participants"]["initiator"]["role"],
        "management-client"
    );
    let read_ev = &ev[2];
    assert_eq!(
        read_ev["participants"]["initiator"]["role"],
        "context-client"
    );
    assert_eq!(read_ev["participants"]["initiator"]["id"], AGENT);
    assert!(read_ev["participants"]["retrievalId"].is_string());
    assert_eq!(read_ev["disclosed"][0]["entryId"], entry_id.as_str());
    assert_eq!(read_ev["entryId"], Value::Null);
    assert_eq!(read_ev["purpose"], PURPOSE);
    assert_eq!(read_ev["purposeDescription"], Value::Null);
    assert_eq!(read_ev["grantId"], g.grant.grant_id.to_string().as_str());
    assert!(
        !read_ev.to_string().contains("\"ref\""),
        "the log names entries by id, never a client's ref"
    );
    assert_eq!(ev[1]["data"]["modality"], crate::stub::STUB_MODALITY);
}

/// HCP 8.3, questions 29 and 30: `client`, `category`, `eventType` and an
/// inclusive `from`/`to` narrow the log.
#[tokio::test]
async fn hcp_8_3_the_audit_log_filters_by_client_category_type_and_time() {
    let h = Harness::new();
    let t0 = Utc::now();
    let other = "did:key:z6MkSecondAgent";
    write(&h, "Window seat", "preferences", t0).await;
    let a = grant_for(&h, AGENT, t0 + Duration::seconds(1)).await;
    let b = grant_for(&h, other, t0 + Duration::seconds(2)).await;
    query(&h, AGENT, &a, "seat", t0 + Duration::seconds(3)).await;
    query(&h, other, &b, "seat", t0 + Duration::seconds(4)).await;
    let now = t0 + Duration::seconds(5);

    let only = read(&h, json!({ "eventType": "context.read" }), now)
        .await
        .unwrap();
    assert_eq!(types(&only), ["context.read", "context.read"]);
    let mine = read(&h, json!({ "client": other }), now).await.unwrap();
    assert_eq!(types(&mine), ["grant.issued", "context.read"]);
    let cat = read(&h, json!({ "category": "preferences" }), now)
        .await
        .unwrap();
    assert_eq!(
        types(&cat),
        ["context.created", "context.read", "context.read"]
    );
    let at3 = (t0 + Duration::seconds(3)).to_rfc3339();
    let window = read(&h, json!({ "from": at3, "to": at3 }), now)
        .await
        .unwrap();
    assert_eq!(types(&window).len(), 1, "both bounds inclusive");
    let none = read(&h, json!({ "eventType": "directive.set" }), now)
        .await
        .unwrap();
    assert!(types(&none).is_empty(), "nothing matching is an empty page");
}

/// HCP 9.5, question 3: pages of `limit`, an opaque `nextCursor` absent on the
/// last page; a cursor not issued, lapsed, or sent with other filters is
/// `malformedRequest`.
#[tokio::test]
async fn hcp_9_5_the_audit_log_pages_by_an_opaque_cursor_absent_on_the_last_page() {
    let h = Harness::new();
    let t0 = Utc::now();
    for i in 0..5 {
        write(
            &h,
            &format!("note {i}"),
            "preferences",
            t0 + Duration::seconds(i),
        )
        .await;
    }
    let now = t0 + Duration::seconds(10);
    let p1 = read(&h, json!({ "limit": 2 }), now).await.unwrap();
    let c1 = p1["nextCursor"].as_str().unwrap().to_owned();
    assert_eq!(c1.len(), 32, "an opaque handle, not an offset");
    let p2 = read(&h, json!({ "limit": 2, "cursor": c1 }), now)
        .await
        .unwrap();
    let c2 = p2["nextCursor"].as_str().unwrap().to_owned();
    let p3 = read(&h, json!({ "limit": 2, "cursor": c2 }), now)
        .await
        .unwrap();
    assert!(
        p3.get("nextCursor").is_none(),
        "absent, never null, on the last page"
    );
    let ids: Vec<Value> = [&p1, &p2, &p3]
        .iter()
        .flat_map(|p| p["events"].as_array().unwrap().clone())
        .map(|e| e["eventId"].clone())
        .collect();
    assert_eq!(ids.len(), 5);
    let all = read(&h, json!({}), now).await.unwrap();
    let every: Vec<Value> = all["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventId"].clone())
        .collect();
    assert_eq!(ids, every, "the pages are the log, in order");

    let other_filters = read(
        &h,
        json!({ "limit": 2, "cursor": c1, "eventType": "context.created" }),
        now,
    )
    .await
    .unwrap_err();
    assert_cursor_refused(&other_filters);
    let unknown = read(&h, json!({ "cursor": "0".repeat(32) }), now)
        .await
        .unwrap_err();
    assert_cursor_refused(&unknown);
    let forged = read(&h, json!({ "cursor": "ev:00000000000000000001" }), now)
        .await
        .unwrap_err();
    assert_cursor_refused(&forged);
    let lapsed = read(
        &h,
        json!({ "limit": 2, "cursor": c1 }),
        now + CURSOR_LIFETIME + Duration::seconds(1),
    )
    .await
    .unwrap_err();
    assert_cursor_refused(&lapsed);
    assert!(CURSOR_LIFETIME >= Duration::seconds(300), "HCP 9.5");
    // The summary does not honour the audit read's cursor.
    let crossed = summary(&h, json!({ "cursor": c1 }), now).await.unwrap_err();
    assert!(matches!(crossed, HcpError::Malformed(m) if m == CURSOR_REFUSED));
}

// ---- hcp/disclosures/summary ------------------------------------------------------

/// HCP 8.6: one summary per client that received context, computed from the
/// log: grants with status, categories, purposes, distinct entries,
/// retrievals, the period and `usableUntil`.
#[tokio::test]
async fn hcp_8_6_the_summary_is_per_client_and_computed_from_the_log() {
    let h = Harness::new();
    let t0 = Utc::now();
    let other = "did:key:z6MkSecondAgent";
    let never = "did:key:z6MkNeverQueried";
    write(&h, "Window seat", "preferences", t0).await;
    write(&h, "Peanut allergy", "health_context", t0).await;
    let a = grant_for(&h, AGENT, t0).await;
    let b = grant_over(&h, other, &["preferences"], t0).await;
    let _c = grant_for(&h, never, t0).await;
    let q1 = t0 + Duration::seconds(10);
    let q2 = t0 + Duration::seconds(20);
    query(&h, AGENT, &a, "seat", q1).await;
    query(&h, AGENT, &a, "allergy", q2).await;
    query(&h, other, &b, "seat", q2).await;
    revoke(&h, &b, q2 + Duration::seconds(1)).await;
    let now = q2 + Duration::seconds(2);

    let s = summary(&h, json!({}), now).await.unwrap();
    let clients = s["clients"].as_array().unwrap();
    assert_eq!(
        clients.len(),
        2,
        "a client that received nothing is not listed"
    );
    assert!(s.get("nextCursor").is_none());
    let mine = clients.iter().find(|c| c["client"]["id"] == AGENT).unwrap();
    assert_eq!(mine["entries"], 2);
    assert_eq!(mine["retrievals"], 2);
    assert_eq!(mine["purposes"], json!([PURPOSE]));
    assert_eq!(mine["categories"], json!(["health_context", "preferences"]));
    assert_eq!(mine["grants"][0]["status"], "active");
    assert_eq!(mine["firstAt"], crate::entries::at(q1));
    assert_eq!(mine["lastAt"], crate::entries::at(q2));
    assert_eq!(
        mine["usableUntil"],
        crate::entries::at(crate::entries::use_until(
            q2,
            a.grant
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
        ))
    );
    assert_eq!(mine["notification"], "none");
    assert_eq!(mine["client"]["name"], crate::stub::fixtures::CLIENT_NAME);
    let theirs = clients.iter().find(|c| c["client"]["id"] == other).unwrap();
    assert_eq!(theirs["grants"][0]["status"], "revoked");
    // Expired, an hour past every grant.
    let late = summary(&h, json!({ "client": AGENT }), now + Duration::hours(5))
        .await
        .unwrap();
    assert_eq!(late["clients"][0]["grants"][0]["status"], "expired");

    // Filters narrow what each summary is computed from.
    let health = summary(&h, json!({ "category": "health_context" }), now)
        .await
        .unwrap();
    let only = health["clients"].as_array().unwrap();
    assert_eq!(only.len(), 1);
    assert_eq!(only[0]["client"]["id"], AGENT);
    assert_eq!(only[0]["entries"], 1);
    // Both of the agent's queries disclosed both entries (ordering never
    // filters); the other client's grant reads only `preferences`.
    assert_eq!(only[0]["retrievals"], 2);
    assert_eq!(only[0]["categories"], json!(["health_context"]));
    let early = summary(&h, json!({ "to": q1.to_rfc3339() }), now)
        .await
        .unwrap();
    let early = early["clients"].as_array().unwrap();
    assert_eq!(early.len(), 1, "inclusive of q1, before the other's query");
    assert_eq!(early[0]["retrievals"], 1);
}

/// HCP 6.2.4, question 59: `notification` is the client's most recent
/// notice's state — `none` while it is retried, `delivered` once acknowledged
/// (and `usableUntil` then the delivery), `abandoned` once given up.
#[tokio::test]
async fn hcp_6_2_4_the_summary_carries_the_notice_state() {
    let h = Harness::new();
    let t0 = Utc::now();
    write(&h, "Window seat", "preferences", t0).await;
    let other = "did:key:z6MkSecondAgent";
    let a = grant_for(&h, AGENT, t0).await;
    let b = grant_for(&h, other, t0).await;
    query(&h, AGENT, &a, "seat", t0).await;
    query(&h, other, &b, "seat", t0).await;
    let notice_a = revoke(&h, &a, t0 + Duration::seconds(1)).await.unwrap();
    let notice_b = revoke(&h, &b, t0 + Duration::seconds(1)).await.unwrap();
    let pending = summary(&h, json!({ "client": AGENT }), t0 + Duration::seconds(2))
        .await
        .unwrap();
    assert_eq!(pending["clients"][0]["notification"], "none");

    let delivered_at = t0 + Duration::seconds(3);
    VtaHcp
        .notice_answered(
            &h.ctx(&as_client(AGENT, "n"), delivered_at),
            &notice_a,
            NoticeAnswer::Acknowledged,
        )
        .await
        .unwrap();
    VtaHcp
        .notice_answered(
            &h.ctx(&as_client(other, "n"), delivered_at),
            &notice_b,
            NoticeAnswer::Refused,
        )
        .await
        .unwrap();
    let s = summary(&h, json!({}), t0 + Duration::seconds(4))
        .await
        .unwrap();
    let find = |id: &str| {
        s["clients"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["client"]["id"] == id)
            .unwrap()
            .clone()
    };
    let mine = find(AGENT);
    assert_eq!(mine["notification"], "delivered");
    assert_eq!(mine["usableUntil"], crate::entries::at(delivered_at));
    let theirs = find(other);
    assert_eq!(theirs["notification"], "abandoned");
    assert_eq!(
        theirs["usableUntil"],
        crate::entries::at(crate::entries::use_until(
            t0,
            b.grant
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
        )),
        "an abandoned notice leaves the copies usable until their useUntil"
    );
}

/// HCP 9.5: the summary pages by client, with a cursor absent on the last page.
#[tokio::test]
async fn hcp_9_5_the_summary_pages_by_client() {
    let h = Harness::new();
    let t0 = Utc::now();
    write(&h, "Window seat", "preferences", t0).await;
    for c in ["did:key:z6MkA", "did:key:z6MkB", "did:key:z6MkC"] {
        let g = grant_for(&h, c, t0).await;
        query(&h, c, &g, "seat", t0).await;
    }
    let now = t0 + Duration::seconds(1);
    let mut seen = Vec::new();
    let mut body = json!({ "limit": 1 });
    loop {
        let page = summary(&h, body.clone(), now).await.unwrap();
        seen.push(
            page["clients"][0]["client"]["id"]
                .as_str()
                .unwrap()
                .to_owned(),
        );
        match page.get("nextCursor") {
            Some(c) => body = json!({ "limit": 1, "cursor": c }),
            None => break,
        }
    }
    assert_eq!(seen, ["did:key:z6MkA", "did:key:z6MkB", "did:key:z6MkC"]);
}
