//! Standing rules (HCP 6.3; the suite's `hcp/rules/{set,list,remove}` 0.1), on
//! the harness in `tests.rs`: the three tasks, and a rule taking effect on
//! grants, queries, reads, issuance and the export. Every response is
//! validated against its pinned schema; every refusal asserts the wire code,
//! the typed error and the row.

#![allow(deprecated)] // the superseded versions are still served and still tested.

use serde_json::{Value, json};
use std::time::{Duration, SystemTime};

use crate::check::{Demand, verify_grant};
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{HcpError, InvalidTokenCause, NotPermittedCause, OutsideGrantCause};
use crate::events::{self, EventOutcome, HcpEventKind};
use crate::model::{ConsentEvidence, HoldKey, RuleRecord};
use crate::provider::{
    ConsentDecision, ConsentStatus, EntryAuthor, GrantRequest, GrantRequestOutcome, HcpProvider,
    IssuedGrant,
};
use crate::request::{TASK_CONSENT_MODALITY, shown_client_name};
use crate::rules::{SET_BY_CONTEXT_SUBJECT, denial_from};
use crate::stub::StubHcp;
use crate::tests::{ADMIN, AGENT, Harness, PURPOSE, agent_origin, assert_permission_denied};
use crate::wire::{
    entries_create, entries_get, entries_query, export, grants_request, rules_list, rules_remove,
    rules_set,
};
use crate::{AccessToken, VtaHcp};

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

/// The stub's Client Operator domain: every stub grant is issued to
/// `https://operator.example`.
const STUB_OPERATOR_DOMAIN: &str = "operator.example";

async fn set(h: &Harness, body: Value, now: SystemTime) -> Result<Value, HcpError> {
    let (origin, by) = admin();
    let payload: rules_set::Payload = serde_json::from_value(body).unwrap();
    let out = VtaHcp.set_rule(&h.ctx(&origin, now), &by, &payload).await?;
    assert_valid(&out.response);
    let mut v = serde_json::to_value(&out.response).unwrap();
    v["__notices"] = json!(out.notices.len());
    Ok(v)
}

async fn list(h: &Harness, now: SystemTime) -> Value {
    let (origin, by) = admin();
    let payload: rules_list::Payload = serde_json::from_value(json!({})).unwrap();
    let r = VtaHcp
        .list_rules(&h.ctx(&origin, now), &by, &payload)
        .await
        .unwrap();
    assert_valid(&r);
    serde_json::to_value(r).unwrap()
}

async fn remove(h: &Harness, rule_id: &str, now: SystemTime) -> Result<(), HcpError> {
    let (origin, by) = admin();
    let payload: rules_remove::Payload =
        serde_json::from_value(json!({ "ruleId": rule_id })).unwrap();
    let r = VtaHcp
        .remove_rule(&h.ctx(&origin, now), &by, &payload)
        .await?;
    assert_valid(&r);
    Ok(())
}

async fn rows(h: &Harness, kind: HcpEventKind) -> Vec<events::IndexRow> {
    events::index_rows(&h.stores)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.event.kind == kind)
        .collect()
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

/// A stub grant on `thread` reaching `categories` (read and write), issued to
/// the stub's operator.
async fn grant_for(h: &Harness, thread: &str, categories: &[&str], now: SystemTime) -> IssuedGrant {
    let payload: grants_request::Payload = serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read", "write"],
            "categories": categories,
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    }))
    .unwrap();
    match StubHcp
        .request_grant(
            &h.ctx(&agent_origin(thread), now),
            GrantRequest {
                payload: &payload,
                payload_digest: "digest-rules",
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

async fn query(
    h: &Harness,
    token: &AccessToken,
    thread: &str,
    now: SystemTime,
) -> Result<Value, HcpError> {
    let origin = agent_origin(thread);
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, token, &Demand::read(None, PURPOSE)).await?;
    let payload: entries_query::Payload = serde_json::from_value(
        json!({ "accessToken": token.expose(), "purpose": PURPOSE, "query": "x", "maxEntries": 20 }),
    )
    .unwrap();
    let r = VtaHcp.query_entries(&ctx, &grant, &payload).await?;
    assert_valid(&r);
    Ok(serde_json::to_value(r).unwrap())
}

fn values(r: &Value) -> Vec<String> {
    let mut v: Vec<String> = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["content"]["value"].as_str().unwrap().to_owned())
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn hcp_6_3_set_answers_the_rule_as_held_with_the_providers_members() {
    let h = Harness::new();
    let now = crate::clock::now();
    let r = set(
        &h,
        json!({ "operators": ["ads.example"], "categories": ["health_context"] }),
        now,
    )
    .await
    .unwrap();
    let rule = &r["rule"];
    assert!(rule["ruleId"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(rule["effect"], "deny");
    assert_eq!(rule["setBy"], SET_BY_CONTEXT_SUBJECT);
    assert_eq!(rule["operators"], json!(["ads.example"]));
    // Absent stays absent, never `[]`.
    assert!(rule.get("requires").is_none(), "{rule:#}");

    let held = h.stores.all_rules().await.unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].set_by_client.as_str(), ADMIN);

    // HCP 8.1, 8.2: `rule.set` with the rule's id, operators, categories and
    // setBy, as the Management Client.
    let set_rows = rows(&h, HcpEventKind::RuleSet).await;
    assert_eq!(set_rows.len(), 1);
    let ev = &set_rows[0].event;
    assert_eq!(ev.outcome, EventOutcome::Success);
    assert_eq!(ev.categories, vec!["health_context".to_owned()]);
    let facts = ev.rule.as_ref().unwrap();
    assert_eq!(facts.rule_id.as_str(), rule["ruleId"].as_str().unwrap());
    assert_eq!(facts.operators, vec!["ads.example".to_owned()]);
    assert_eq!(set_rows[0].actor, ADMIN);
}

#[tokio::test]
async fn hcp_6_1_9_a_context_clients_token_never_sets_lists_or_removes_a_rule() {
    let h = Harness::new();
    let now = crate::clock::now();
    let err = set(
        &h,
        json!({ "operators": ["ads.example"], "accessToken": "hcp_at_not_management" }),
        now,
    )
    .await
    .unwrap_err();
    assert_permission_denied(&err);
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert!(h.stores.all_rules().await.unwrap().is_empty());
    let denied = rows(&h, HcpEventKind::RuleSet).await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].event.outcome, EventOutcome::Denied);

    let (origin, by) = admin();
    let payload: rules_list::Payload =
        serde_json::from_value(json!({ "accessToken": "hcp_at_not_management" })).unwrap();
    let err = VtaHcp
        .list_rules(&h.ctx(&origin, now), &by, &payload)
        .await
        .unwrap_err();
    assert_permission_denied(&err);

    let payload: rules_remove::Payload = serde_json::from_value(
        json!({ "ruleId": "urn:uuid:00000000-0000-4000-8000-000000000000", "accessToken": "hcp_at_x" }),
    )
    .unwrap();
    let err = VtaHcp
        .remove_rule(&h.ctx(&origin, now), &by, &payload)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
}

#[tokio::test]
async fn hcp_6_3_list_and_remove_and_a_removed_rule_is_unknown() {
    let h = Harness::new();
    let now = crate::clock::now();
    assert_eq!(list(&h, now).await["rules"], json!([]));
    let a = set(&h, json!({ "operators": ["ads.example"] }), now)
        .await
        .unwrap();
    let b = set(
        &h,
        json!({ "requires": ["https://hcp.example/spec/clients/directives/2.0"], "categories": ["education_learner_profile"] }),
        now + Duration::from_secs(1),
    )
    .await
    .unwrap();
    let listed = list(&h, now).await;
    let ids: Vec<&str> = listed["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![
            a["rule"]["ruleId"].as_str().unwrap(),
            b["rule"]["ruleId"].as_str().unwrap()
        ],
        "oldest first"
    );

    let a_id = a["rule"]["ruleId"].as_str().unwrap();
    remove(&h, a_id, now).await.unwrap();
    assert_eq!(list(&h, now).await["rules"].as_array().unwrap().len(), 1);
    let removed = rows(&h, HcpEventKind::RuleRemoved).await;
    assert_eq!(removed.len(), 1);
    assert_eq!(
        removed[0].event.rule.as_ref().unwrap().rule_id.as_str(),
        a_id
    );

    // Question 27: unknown or already removed is the one permissionDenied.
    for id in [a_id, "urn:uuid:00000000-0000-4000-8000-000000000000"] {
        let err = remove(&h, id, now).await.unwrap_err();
        assert_permission_denied(&err);
        assert!(matches!(
            err,
            HcpError::NotPermitted(NotPermittedCause::UnknownRule)
        ));
    }
    let denied: Vec<_> = rows(&h, HcpEventKind::RuleRemoved)
        .await
        .into_iter()
        .filter(|r| r.event.outcome == EventOutcome::Denied)
        .collect();
    assert_eq!(denied.len(), 2);
}

#[tokio::test]
async fn hcp_6_3_a_rule_withholds_its_categories_and_any_entry_carrying_one() {
    let h = Harness::new();
    let now = crate::clock::now();
    create(&h, "window seat", &["preferences"], now).await;
    create(&h, "low sodium", &["health"], now).await;
    create(&h, "both kinds", &["preferences", "health"], now).await;
    let issued = grant_for(&h, "t-rules-a", &["preferences", "health"], now).await;
    assert_eq!(
        values(&query(&h, &issued.token, "t-rules-a", now).await.unwrap()),
        vec!["both kinds", "low sodium", "window seat"]
    );

    let r = set(
        &h,
        json!({ "operators": [STUB_OPERATOR_DOMAIN], "categories": ["health"] }),
        now,
    )
    .await
    .unwrap();
    // The grant still reaches `preferences`, so it is not revoked.
    assert_eq!(r["__notices"], 0);
    assert!(
        h.stores
            .tombstone(&crate::model::GrantId::new(
                issued.grant.grant_id.to_string()
            ))
            .await
            .unwrap()
            .is_none()
    );

    // A query naming nothing drops the denied category, and withholds the
    // entry that carries it beside an allowed one (HCP 4.5, 7.1).
    assert_eq!(
        values(&query(&h, &issued.token, "t-rules-a", now).await.unwrap()),
        vec!["window seat"]
    );

    // A request naming the denied category is refused.
    let origin = agent_origin("t-rules-a");
    let err = verify_grant(
        &h.ctx(&origin, now),
        &issued.token,
        &Demand::read(Some(vec!["health".into()]), PURPOSE),
    )
    .await
    .unwrap_err();
    assert_permission_denied(&err);
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::StandingRule)
    ));

    // Removing the rule restores disclosure from that moment.
    remove(&h, r["rule"]["ruleId"].as_str().unwrap(), now)
        .await
        .unwrap();
    assert_eq!(
        values(&query(&h, &issued.token, "t-rules-a", now).await.unwrap()),
        vec!["both kinds", "low sodium", "window seat"]
    );
}

#[tokio::test]
#[allow(deprecated)] // `get` 0.1 is the agent's token path; 0.3 superseded it for the Management Client.
async fn hcp_6_3_a_rule_withholds_an_entry_already_disclosed_from_get() {
    let h = Harness::new();
    let now = crate::clock::now();
    create(&h, "both kinds", &["preferences", "health"], now).await;
    let issued = grant_for(&h, "t-rules-get", &["preferences", "health"], now).await;
    let disclosed = query(&h, &issued.token, "t-rules-get", now).await.unwrap();
    let r#ref = disclosed["entries"][0]["ref"].as_str().unwrap().to_owned();

    set(
        &h,
        json!({ "operators": [STUB_OPERATOR_DOMAIN], "categories": ["health"] }),
        now,
    )
    .await
    .unwrap();

    let origin = agent_origin("t-rules-get");
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &Demand::read(None, PURPOSE))
        .await
        .unwrap();
    let payload: entries_get::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(), "purpose": PURPOSE, "ref": r#ref,
    }))
    .unwrap();
    let err = VtaHcp.get_entry(&ctx, &grant, &payload).await.unwrap_err();
    assert_permission_denied(&err);
    assert!(matches!(
        err,
        HcpError::OutsideGrant(OutsideGrantCause::StandingRule)
    ));
}

#[tokio::test]
async fn hcp_6_3_a_rule_covering_every_category_of_a_grant_revokes_it_with_its_notice() {
    let h = Harness::new();
    let now = crate::clock::now();
    create(&h, "window seat", &["preferences"], now).await;
    let issued = grant_for(&h, "t-rules-b", &["preferences"], now).await;
    // Something was disclosed, so the revocation owes a notice (HCP 6.2.3).
    query(&h, &issued.token, "t-rules-b", now).await.unwrap();

    let r = set(&h, json!({ "operators": [STUB_OPERATOR_DOMAIN] }), now)
        .await
        .unwrap();
    assert_eq!(r["__notices"], 1);
    let err = query(&h, &issued.token, "t-rules-b", now)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Revoked)
    ));
    let revoked = rows(&h, HcpEventKind::GrantRevoked).await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].actor, ADMIN);

    // Removing the rule restores nothing a rule already ended.
    remove(&h, r["rule"]["ruleId"].as_str().unwrap(), now)
        .await
        .unwrap();
    assert!(query(&h, &issued.token, "t-rules-b", now).await.is_err());
}

#[tokio::test]
async fn hcp_6_3_a_rule_for_another_operator_changes_nothing() {
    let h = Harness::new();
    let now = crate::clock::now();
    create(&h, "window seat", &["preferences"], now).await;
    let issued = grant_for(&h, "t-rules-c", &["preferences"], now).await;
    let r = set(&h, json!({ "operators": ["ads.example"] }), now)
        .await
        .unwrap();
    assert_eq!(r["__notices"], 0);
    assert_eq!(
        values(&query(&h, &issued.token, "t-rules-c", now).await.unwrap()),
        vec!["window seat"]
    );
}

#[test]
fn hcp_6_3_a_rule_with_requires_denies_a_client_that_makes_no_claim() {
    let rule: rules_set::StandingRule = serde_json::from_value(json!({
        "ruleId": "urn:uuid:3e9b1c7d-5a2f-4d8e-9b6c-0f1a2e3d4c5b",
        "effect": "deny",
        "requires": ["https://hcp.example/spec/clients/directives/2.0"],
        "categories": ["education_learner_profile"],
        "setBy": "context-subject",
        "createdAt": "2026-11-25T10:00:01Z",
    }))
    .unwrap();
    let records = vec![RuleRecord {
        rule,
        set_by_client: Vid::new(ADMIN),
    }];
    // No operators: every operator; this provider records no claim for any
    // client, so every client lacks the one required.
    let d = denial_from(&records, "https://any.example");
    assert!(d.denies("education_learner_profile"));
    assert!(!d.denies("preferences"));
}

fn agent_key(thread: &str) -> HoldKey {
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

async fn submit(
    h: &Harness,
    thread: &str,
    payload: &grants_request::Payload,
    consent: ConsentStatus,
    now: SystemTime,
) -> Result<GrantRequestOutcome, HcpError> {
    VtaHcp
        .request_grant(
            &h.ctx(&agent_origin(thread), now),
            GrantRequest {
                payload,
                payload_digest: "digest-rules-issue",
                consent,
            },
        )
        .await
}

async fn approve(h: &Harness, thread: &str, at: SystemTime) {
    VtaHcp
        .record_decision(
            &h.ctx(&agent_origin(thread), at),
            &agent_key(thread),
            ConsentDecision::Approved {
                evidence: evidence(at),
                confirmed_name: shown_client_name(&agent_key(thread)),
            },
        )
        .await
        .unwrap();
}

fn two_categories() -> grants_request::Payload {
    serde_json::from_value(json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences", "health"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    }))
    .unwrap()
}

#[tokio::test]
async fn hcp_6_3_new_grants_tell_the_person_what_a_rule_excludes_and_never_reach_it() {
    let h = Harness::new();
    let now = crate::clock::now();
    // With no Client Operator configured, the operator is the client's own
    // VID, a did:webvh at agent.example.
    set(
        &h,
        json!({ "operators": ["agent.example"], "categories": ["health"] }),
        now,
    )
    .await
    .unwrap();
    let payload = two_categories();
    let ask = match submit(&h, "t-rules-new", &payload, ConsentStatus::NotRaised, now)
        .await
        .unwrap()
    {
        GrantRequestOutcome::Held { ask, .. } => ask.expect("a new hold asks the person"),
        other => panic!("held, got {other:?}"),
    };
    let health = ask
        .effects
        .iter()
        .find(|e| e["kind"] == "hcpCategory" && e["detail"]["category"] == "health")
        .unwrap();
    assert_eq!(health["detail"]["excludedByStandingRule"], true);
    assert!(
        health["summary"]
            .as_str()
            .unwrap()
            .contains("standing rule")
    );
    let prefs = ask
        .effects
        .iter()
        .find(|e| e["kind"] == "hcpCategory" && e["detail"]["category"] == "preferences")
        .unwrap();
    assert!(prefs["detail"].get("excludedByStandingRule").is_none());

    approve(&h, "t-rules-new", now + Duration::from_secs(20)).await;
    let issued = match submit(
        &h,
        "t-rules-new",
        &payload,
        ConsentStatus::Approved(evidence(now + Duration::from_secs(20))),
        now + Duration::from_secs(25),
    )
    .await
    .unwrap()
    {
        GrantRequestOutcome::Issued(g) => *g,
        other => panic!("issued, got {other:?}"),
    };
    let reached: Vec<String> = issued
        .grant
        .access
        .iter()
        .flat_map(|d| d.categories.iter().map(|c| c.as_str().to_owned()))
        .collect();
    assert_eq!(reached, vec!["preferences".to_owned()]);
}

#[tokio::test]
async fn hcp_6_3_a_request_every_category_of_which_a_rule_denies_is_never_issued() {
    let h = Harness::new();
    let now = crate::clock::now();
    set(&h, json!({ "operators": ["agent.example"] }), now)
        .await
        .unwrap();
    let payload = two_categories();
    submit(&h, "t-rules-none", &payload, ConsentStatus::NotRaised, now)
        .await
        .unwrap();
    approve(&h, "t-rules-none", now + Duration::from_secs(20)).await;
    let err = submit(
        &h,
        "t-rules-none",
        &payload,
        ConsentStatus::Approved(evidence(now + Duration::from_secs(20))),
        now + Duration::from_secs(25),
    )
    .await
    .unwrap_err();
    assert_permission_denied(&err);
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::StandingRule)
    ));
    assert!(h.stores.grants().await.unwrap().is_empty());
}

#[tokio::test]
async fn hcp_6_3_the_export_carries_the_standing_rules() {
    let h = Harness::new();
    let now = crate::clock::now();
    let r = set(
        &h,
        json!({ "operators": ["ads.example"], "categories": ["health_context"] }),
        now,
    )
    .await
    .unwrap();
    let (origin, by) = admin();
    let payload: export::Payload = serde_json::from_value(json!({})).unwrap();
    let out = VtaHcp
        .export(&h.ctx(&origin, now), &by, &payload)
        .await
        .unwrap();
    assert_valid(&out);
    let out = serde_json::to_value(out).unwrap();
    assert_eq!(out["export"]["rules"], json!([r["rule"]]));
}

fn record(v: Value) -> RuleRecord {
    let mut rule = json!({
        "ruleId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "effect": "deny",
        "setBy": "context-subject",
        "createdAt": "2026-11-25T10:00:01Z",
    });
    for (k, val) in v.as_object().unwrap() {
        rule[k] = val.clone();
    }
    RuleRecord {
        rule: serde_json::from_value(rule).unwrap(),
        set_by_client: Vid::new(ADMIN),
    }
}

#[test]
fn hcp_6_3_not_to_lists_the_domains_a_rule_denies_a_details_categories() {
    let rules = vec![
        record(json!({ "operators": ["Ads.Example"], "categories": ["health"] })),
        record(json!({ "operators": ["did:web:op.example"], "categories": ["health"] })),
        record(json!({ "operators": ["tracker.example"] })),
        record(json!({ "operators": ["other.example"], "categories": ["preferences"] })),
    ];
    // Only DNS domains; a rule naming no categories reaches every detail.
    assert_eq!(
        crate::rules::not_to(&rules, ["health"].into_iter()),
        vec!["ads.example".to_owned(), "tracker.example".to_owned()]
    );

    let mut grant = json!({ "access": [
        { "categories": ["health"], "onwardSharing": { "notTo": ["kept.example"] } },
        { "categories": ["health"] },
    ]});
    crate::rules::with_current_not_to(&mut grant, &rules);
    assert_eq!(
        grant["access"][0]["onwardSharing"]["notTo"],
        json!(["ads.example", "kept.example", "tracker.example"])
    );
    // A detail without onwardSharing is left as issued.
    assert!(grant["access"][1].get("onwardSharing").is_none());
}
