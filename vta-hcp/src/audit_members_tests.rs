//! The client team's review of A4 and A6 (#2897), against HCP 2.0-draft-3 at
//! 324c4ee: the summary's `usableUntil` per grant (HCP 6.2.4, 7.6, 8.6), the
//! assurance a Context Client's write is recorded with (HCP 3.7), an erased
//! initiator after a redaction (HCP 3.9, 8.2), the participants and `data`
//! members HCP 8.2 fixes per event type, `useUntil` under an entry's
//! `validUntil` (HCP 7.6 item 1), and a retrieval that disclosed nothing.

#![allow(deprecated)] // create 0.1 is still served and is what the harness writes with.

use chrono::{DateTime, Duration, Timelike, Utc};
use serde_json::{Value, json};

use crate::VtaHcp;
use crate::audit::REDACTED_INITIATOR;
use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entries::{ASSURANCE_AUTHENTICATED, ASSURANCE_UNVERIFIED, at, use_until};
use crate::events::{EventOutcome, HcpEvent, HcpEventKind, IndexRow};
use crate::model::{GrantId, NoticeId};
use crate::provider::{EntryAuthor, HcpProvider, IssuedGrant, NoticeAnswer};
use crate::tests::{ADMIN, AGENT, Harness, PURPOSE, agent_origin, issue};
use crate::wire::{audit_read, disclosures_summary, entries_create, entries_query, grants_revoke};

/// The Management Client, on a document of its own.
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

/// `t` in whole seconds, as every `useUntil` is.
fn secs(t: DateTime<Utc>) -> DateTime<Utc> {
    t.with_nanosecond(0).unwrap()
}

fn entry_write(value: &str, assertion: Value) -> Value {
    json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": value },
        "assertion": assertion,
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
    })
}

/// The person writes `value` in `preferences`, with `assertion`.
async fn person_writes(h: &Harness, value: &str, assertion: Value, now: DateTime<Utc>) {
    let o = admin();
    let p: entries_create::Payload = serde_json::from_value(entry_write(value, assertion)).unwrap();
    VtaHcp
        .create_entry(&h.ctx(&o, now), EntryAuthor::Person(by(&o)), p)
        .await
        .unwrap();
}

/// The agent writes `value` under `issued`.
async fn agent_writes(h: &Harness, issued: &IssuedGrant, value: &str, now: DateTime<Utc>) {
    let origin = agent_origin("t-write");
    let ctx = h.ctx(&origin, now);
    let mut body = entry_write(value, json!({ "declarationType": "person-declared" }));
    body["subject"]["id"] = json!(issued.grant.subject.id.as_str());
    body["accessToken"] = json!(issued.token.expose());
    let grant = verify_grant(&ctx, &issued.token, &Demand::write("preferences"))
        .await
        .unwrap();
    VtaHcp
        .create_entry(
            &ctx,
            EntryAuthor::Grant(Box::new(grant)),
            serde_json::from_value(body).unwrap(),
        )
        .await
        .unwrap();
}

/// The agent queries under `issued`; the response.
async fn query(h: &Harness, issued: &IssuedGrant, max: Option<u64>, now: DateTime<Utc>) -> Value {
    let origin = agent_origin("t-q");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let mut body =
        json!({ "accessToken": issued.token.expose(), "purpose": PURPOSE, "query": "seat" });
    if let Some(m) = max {
        body["maxEntries"] = json!(m);
    }
    let q: entries_query::Payload = serde_json::from_value(body).unwrap();
    serde_json::to_value(VtaHcp.query_entries(&ctx, &grant, &q).await.unwrap()).unwrap()
}

async fn revoke(h: &Harness, issued: &IssuedGrant, now: DateTime<Utc>) -> NoticeId {
    let o = admin();
    let p: grants_revoke::Payload =
        serde_json::from_value(json!({ "grantId": issued.grant.grant_id.to_string() })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap()
        .notice
        .unwrap()
        .notice_id
}

async fn answer(h: &Harness, notice: &NoticeId, answer: NoticeAnswer, now: DateTime<Utc>) {
    VtaHcp
        .notice_answered(&h.ctx(&agent_origin("n"), now), notice, answer)
        .await
        .unwrap();
}

async fn summary(h: &Harness, now: DateTime<Utc>) -> Value {
    let o = admin();
    let p: disclosures_summary::Payload = serde_json::from_value(json!({})).unwrap();
    let r = VtaHcp
        .disclosures_summary(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap();
    serde_json::to_value(r).unwrap()
}

async fn audit(h: &Harness, now: DateTime<Utc>) -> Vec<Value> {
    let o = admin();
    let p: audit_read::Payload = serde_json::from_value(json!({})).unwrap();
    let r = VtaHcp
        .read_audit(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap();
    crate::entry_ops_tests::assert_valid(&r);
    serde_json::to_value(r).unwrap()["events"]
        .as_array()
        .unwrap()
        .clone()
}

fn of_type<'a>(events: &'a [Value], kind: &str) -> Vec<&'a Value> {
    events.iter().filter(|e| e["eventType"] == kind).collect()
}

// ---- #2897 item 1: `usableUntil` per grant --------------------------------------

/// HCP 6.2.4, 7.6, 8.6: delivery of one grant's notice ends that grant's
/// copies, not those a later grant disclosed.
#[tokio::test]
async fn hcp_8_6_a_delivered_notice_does_not_cut_another_grants_copies() {
    let h = Harness::new();
    let t0 = Utc::now();
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t0,
    )
    .await;
    let g1 = issue(&h, "t-g1", t0).await;
    let g2 = issue(&h, "t-g2", t0).await;
    query(&h, &g1, None, t0).await;
    let notice = revoke(&h, &g1, t0 + Duration::minutes(1)).await;
    answer(
        &h,
        &notice,
        NoticeAnswer::Acknowledged,
        t0 + Duration::minutes(2),
    )
    .await;
    let read_at = t0 + Duration::minutes(3);
    query(&h, &g2, None, read_at).await;

    let s = summary(&h, t0 + Duration::minutes(4)).await;
    let mine = &s["clients"][0];
    assert_eq!(mine["notification"], "delivered");
    assert_eq!(
        mine["usableUntil"],
        at(use_until(
            read_at,
            g2.grant
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
        )),
        "G2's copies stay usable until their own useUntil"
    );
}

/// HCP 6.2.4, 7.6, 8.6: an abandoned notice for one grant leaves its copies
/// usable, but does not bring back copies a delivered notice already ended.
#[tokio::test]
async fn hcp_8_6_an_abandoned_notice_does_not_revive_delivered_copies() {
    let h = Harness::new();
    let t0 = Utc::now();
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t0,
    )
    .await;
    let g1 = issue(&h, "t-g1", t0).await;
    let g2 = issue(&h, "t-g2", t0).await;
    query(&h, &g2, None, t0).await;
    query(&h, &g1, None, t0 + Duration::minutes(50)).await;
    let n1 = revoke(&h, &g1, t0 + Duration::minutes(51)).await;
    let delivered = t0 + Duration::minutes(52);
    answer(&h, &n1, NoticeAnswer::Acknowledged, delivered).await;
    let n2 = revoke(&h, &g2, t0 + Duration::minutes(53)).await;
    answer(&h, &n2, NoticeAnswer::Refused, t0 + Duration::minutes(54)).await;

    let s = summary(&h, t0 + Duration::minutes(55)).await;
    let mine = &s["clients"][0];
    assert_eq!(mine["notification"], "abandoned");
    let g2_until = use_until(
        t0,
        g2.grant
            .expires_at
            .as_ref()
            .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time())),
    );
    assert!(g2_until > secs(delivered));
    assert_eq!(
        mine["usableUntil"],
        at(g2_until),
        "G1's copies ended at delivery; G2's run to their useUntil"
    );
}

// ---- #2897 item 2: assurance ----------------------------------------------------

/// HCP 3.7: a Context Client's `person-declared` write is `unverified`; the
/// person's own, through the Management Client, is `authenticated`.
#[tokio::test]
async fn hcp_3_7_a_clients_person_declared_write_is_unverified() {
    let h = Harness::new();
    let t0 = Utc::now();
    let writer = issue(&h, "t-w", t0).await;
    agent_writes(&h, &writer, "Aisle seat, the agent says", t0).await;
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t0,
    )
    .await;

    let reader = issue(&h, "t-r", t0).await;
    let r = query(&h, &reader, None, t0 + Duration::seconds(1)).await;
    let standing = |value: &str| {
        r["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["content"]["value"] == value)
            .unwrap()["standing"]["assurance"]
            .clone()
    };
    assert_eq!(standing("Aisle seat, the agent says"), ASSURANCE_UNVERIFIED);
    assert_eq!(standing("Window seat"), ASSURANCE_AUTHENTICATED);

    // The whole entry, as the Management Client reads it, agrees.
    let o = admin();
    let ctx = h.ctx(&o, t0);
    for e in h.stores.entries().await.unwrap() {
        let doc = crate::entries::entry_json(&ctx, &e).await.unwrap();
        let expected = match e.author {
            crate::model::EntryAuthorRecord::Client { .. } => ASSURANCE_UNVERIFIED,
            _ => ASSURANCE_AUTHENTICATED,
        };
        assert_eq!(
            doc["record"]["provenance"]["assertedBy"]["assurance"],
            expected
        );
    }
}

// ---- #2897 item 3: a redacted initiator -----------------------------------------

/// HCP 3.9, 8.2: a row whose actor a redaction erased keeps its initiator's
/// role, read from the event, and is never shown as the provider's own act.
#[tokio::test]
async fn hcp_3_9_a_redacted_initiator_keeps_its_role() {
    let h = Harness::new();
    let t0 = Utc::now();
    let grant = GrantId::new("urn:uuid:00000000-0000-4000-8000-000000000001");
    let client = Vid::new(AGENT);
    let cases = [
        (
            HcpEvent::new(HcpEventKind::ContextRead, EventOutcome::Success)
                .with_grant(&grant)
                .with_client(&client),
            "context-client",
        ),
        (
            HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                .with_grant(&grant)
                .with_client(&client),
            "management-client",
        ),
        (
            HcpEvent::new(HcpEventKind::GrantRevoked, EventOutcome::Success)
                .with_grant(&grant)
                .with_client(&client)
                .relinquished(),
            "context-client",
        ),
        (
            HcpEvent::new(HcpEventKind::ContextCreated, EventOutcome::Success),
            "management-client",
        ),
    ];
    for (i, (event, _)) in cases.iter().enumerate() {
        let mut event = event.clone();
        event.at = Some(t0 + Duration::seconds(i64::try_from(i).unwrap()));
        let key = format!(
            "ev:{:020}:{}",
            event.at.unwrap().timestamp_micros(),
            event.event_id
        );
        h.stores
            .audit_index()
            .insert(
                key,
                &IndexRow {
                    actor: String::new(),
                    channel: None,
                    event,
                },
            )
            .await
            .unwrap();
    }
    let events = audit(&h, t0 + Duration::minutes(1)).await;
    assert_eq!(events.len(), cases.len());
    for (ev, (_, role)) in events.iter().zip(cases.iter()) {
        let initiator = &ev["participants"]["initiator"];
        assert_eq!(initiator["role"], *role, "{ev:#}");
        assert_eq!(initiator["id"], REDACTED_INITIATOR, "{ev:#}");
    }
}

// ---- #2897 items 4 and 5: participants and `data` ------------------------------

/// HCP 3.9, 8.2: every event concerning a grant names the Authorizing
/// Principal and the Requesting Party; each event type carries the `data`
/// members HCP 8.2 fixes for it.
#[tokio::test]
async fn hcp_8_2_participants_and_data_members_per_event_type() {
    let h = Harness::new();
    let t0 = Utc::now();
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t0,
    )
    .await;
    let g = issue(&h, "t-1", t0).await;
    agent_writes(&h, &g, "Aisle seat", t0 + Duration::seconds(1)).await;
    query(&h, &g, Some(3), t0 + Duration::seconds(2)).await;
    revoke(&h, &g, t0 + Duration::seconds(3)).await;
    let events = audit(&h, t0 + Duration::seconds(4)).await;
    let grant = serde_json::to_value(&g.grant).unwrap();
    let principal = grant["authorizingPrincipal"]["id"].clone();
    // No requesting party was bound: it is the Context Subject (HCP 3.4).
    let party = grant["subject"]["id"].clone();

    for kind in [
        "grant.issued",
        "context.read",
        "grant.revoked",
        "revocation.notified",
    ] {
        for ev in of_type(&events, kind) {
            assert_eq!(
                ev["participants"]["authorizingPrincipal"]["id"], principal,
                "{kind}"
            );
            assert_eq!(ev["participants"]["requestingParty"]["id"], party, "{kind}");
        }
    }
    let created = of_type(&events, "context.created");
    assert_eq!(created.len(), 2);
    for ev in &created {
        assert_eq!(ev["data"]["version"], 1);
    }
    // The client's create is under the grant: it names both parties too.
    let by_client = created.iter().find(|e| !e["grantId"].is_null()).unwrap();
    assert_eq!(by_client["participants"]["requestingParty"]["id"], party);

    let issued = &of_type(&events, "grant.issued")[0]["data"];
    assert_eq!(issued["grantType"], "temporary");
    assert_eq!(issued["expiresAt"], grant["expiresAt"]);
    assert_eq!(issued["access"][0]["categories"], json!(["preferences"]));
    assert_eq!(
        issued["access"][0]["purposes"],
        json!([{ "code": PURPOSE }]),
        "purposes by code; never a client's free-text description"
    );

    let read = &of_type(&events, "context.read")[0]["data"];
    assert_eq!(read["maxEntries"], 3);
    assert_eq!(read["categoriesSearched"], json!(["preferences"]));
    assert_eq!(read["directives"], json!([]));
}

/// HCP 6.2.4, 8.6: the copy a client's own create is answered with carries a
/// `useUntil`, which `context.created` records.
#[tokio::test]
async fn hcp_6_2_4_a_clients_create_records_its_copys_use_until() {
    let h = Harness::new();
    let t0 = Utc::now();
    let g = issue(&h, "t-1", t0).await;
    agent_writes(&h, &g, "Aisle seat", t0).await;
    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.kind == HcpEventKind::ContextCreated)
        .unwrap();
    assert_eq!(
        row.event.use_until,
        Some(use_until(
            t0,
            g.grant
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
        ))
    );
    assert_eq!(row.event.version, Some(1));
    assert_eq!(
        crate::revoke::last_use_until(
            &h.ctx(&admin(), t0),
            &GrantId::new(g.grant.grant_id.to_string()),
            &Vid::new(AGENT)
        )
        .await
        .unwrap(),
        row.event.use_until
    );
}

// ---- #2897 item 6: `validUntil` -------------------------------------------------

/// HCP 7.6 item 1: an entry's `validUntil` applies first, even below the
/// hour's floor; each entry carries its own `useUntil`.
#[tokio::test]
async fn hcp_7_6_an_entrys_valid_until_applies_first() {
    let h = Harness::new();
    let t0 = secs(Utc::now());
    let valid = t0 + Duration::minutes(10);
    person_writes(
        &h,
        "Window seat until the trip",
        json!({ "declarationType": "person-declared", "validUntil": at(valid) }),
        t0,
    )
    .await;
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t0,
    )
    .await;
    let g = issue(&h, "t-1", t0).await;
    let r = query(&h, &g, None, t0).await;
    let until_of = |value: &str| {
        r["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["content"]["value"] == value)
            .unwrap()["useUntil"]
            .clone()
    };
    let hour = use_until(
        t0,
        g.grant
            .expires_at
            .as_ref()
            .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time())),
    );
    assert_eq!(until_of("Window seat until the trip"), at(valid));
    assert_eq!(until_of("Window seat"), at(hour));

    let row = h
        .index()
        .await
        .into_iter()
        .find(|r| r.event.kind == HcpEventKind::ContextRead)
        .unwrap();
    let mut recorded: Vec<_> = row.event.disclosed.iter().map(|d| d.use_until).collect();
    recorded.sort();
    assert_eq!(
        recorded,
        vec![valid, hour],
        "the log records each entry's own"
    );
    assert_eq!(row.event.use_until, Some(hour), "and the latest of them");
}

// ---- #2897 item 7: a retrieval that disclosed nothing ---------------------------

/// HCP 8.6: a retrieval that disclosed nothing is not context received and
/// counts toward no member of the summary.
#[tokio::test]
async fn hcp_8_6_an_empty_retrieval_counts_for_nothing() {
    let h = Harness::new();
    let t0 = Utc::now();
    let g = issue(&h, "t-1", t0).await;
    let r = query(&h, &g, None, t0).await;
    assert!(r["entries"].as_array().unwrap().is_empty());
    let t1 = t0 + Duration::seconds(10);
    person_writes(
        &h,
        "Window seat",
        json!({ "declarationType": "person-declared" }),
        t1,
    )
    .await;
    let t2 = t0 + Duration::seconds(20);
    query(&h, &g, None, t2).await;

    let s = summary(&h, t2 + Duration::seconds(1)).await;
    let mine = &s["clients"][0];
    assert_eq!(mine["retrievals"], 1);
    assert_eq!(mine["firstAt"], at(t2));
}
