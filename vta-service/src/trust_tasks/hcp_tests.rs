//! The `hcp/*` tasks through the real spine (tasks A8 and A3): admission,
//! refusals, the Management Client, the hold of `hcp/grants/request` and the
//! person's decision, re-delivery, and the token-retention census.
//!
//! Every document goes in as the transports hand it over —
//! `accept_from_proven_sender` inside the binding's scope (TSP for the agent
//! client, DIDComm for Keyring), or `dispatch_trust_task_core` under `https`
//! for REST. Every refusal test asserts the wire code, the typed error and the
//! audit row.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vta_hcp::events::{self, EventOutcome, HcpEventKind, IndexRow};
use vta_sdk::protocols::audit_management::list::AuditLogEntry;
use vta_sdk::trust_tasks as uris;

use super as hcp;
use super::super::*;
use crate::server::AppState;
use crate::test_support::{
    TEST_ADMIN_SEED, build_signing_test_app_state_with_sink, did_for_seed, seed_acl_entry,
    sign_as_for,
};
use crate::trust_tasks::transport::{self, TransportConfidentiality};

/// The agent client: a VID with no ACL entry.
const AGENT: u8 = 0xA1;
/// Another VID with no ACL entry, presenting the agent's token.
const OTHER_AGENT: u8 = 0xA2;
/// An ACL entry that is not the admin role.
const READER: u8 = 0xB2;
const ADMIN: u8 = TEST_ADMIN_SEED[0];
const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";

/// Every row the audit sink was handed.
#[derive(Default)]
struct Recording(Mutex<Vec<AuditLogEntry>>);

#[async_trait]
impl vta_audit::AuditSink for Recording {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), crate::error::AppError> {
        self.0.lock().unwrap().push(entry.clone());
        Ok(())
    }
}

struct Vta {
    state: AppState,
    _dir: tempfile::TempDir,
    audit: Arc<Recording>,
    vta_did: String,
}

async fn vta() -> Vta {
    vta_with(false).await
}

/// A VTA whose audit rows go to its own hash chain (`chained`), as a running
/// VTA's do, rather than to the recording sink, which then stays empty.
async fn vta_with(chained: bool) -> Vta {
    let audit = Arc::new(Recording::default());
    let sink: Option<vta_audit::SharedAuditSink> = if chained { None } else { Some(audit.clone()) };
    let (state, dir) = build_signing_test_app_state_with_sink(sink).await;
    seed_acl_entry(
        &state.acl_ks,
        &did_for_seed(READER).0,
        crate::acl::Role::Reader,
        Vec::new(),
    )
    .await;
    let vta_did = state.config.read().await.vta_did.clone().unwrap();
    // A mediator route, so the consent request is pushed to Keyring (a
    // `did:key` approver routes through the VTA's configured mediator).
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    // The person's HCP context: entries are memory items of a source
    // (hcp-memory-one-store.md §4.1), so the fixture sets one, as Keyring
    // would; the context-sources tests start from none (`with_contexts`).
    state
        .hcp
        .stores
        .put_context_sources(&default_sources())
        .await
        .unwrap();
    Vta {
        state,
        _dir: dir,
        audit,
        vta_did,
    }
}

/// The fixture's source: context `general`, no map, default
/// `general_preferences`.
fn default_sources() -> vta_hcp::context_sources::ContextSourcesRecord {
    vta_hcp::context_sources::ContextSourcesRecord {
        sources: vec![vta_hcp::context_sources::ContextSource {
            context_id: "general".into(),
            prefixes: Vec::new(),
            excluded_prefixes: None,
            default_category: "general_preferences".into(),
        }],
        set_by: did(ADMIN),
        set_at: std::time::SystemTime::now(),
        request: None,
    }
}

fn did(seed: u8) -> String {
    did_for_seed(seed).0
}

/// A request from `seed`, signed for `authentication` (hcp.md §4.2).
fn document(
    vta: &Vta,
    seed: u8,
    type_uri: &str,
    payload: Value,
    thread: Option<&str>,
) -> TrustTask<Value> {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri.parse().unwrap(),
        payload,
    );
    doc.issuer = Some(did(seed));
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    doc.thread_id = thread.map(str::to_owned);
    sign_as_for(seed, "authentication", &mut doc);
    doc
}

fn bytes(doc: &TrustTask<Value>) -> Vec<u8> {
    serde_json::to_vec(doc).unwrap()
}

async fn over(vta: &Vta, binding: &'static str, seed: u8, body: &[u8]) -> Value {
    let outcome = transport::with_binding(
        binding,
        accept_from_proven_sender(
            &vta.state,
            &did(seed),
            body,
            TransportConfidentiality::EndToEnd,
        ),
    )
    .await;
    serde_json::from_slice(&outcome.body).unwrap_or(Value::Null)
}

/// The agent client, over TSP.
async fn tsp(vta: &Vta, seed: u8, doc: &TrustTask<Value>) -> Value {
    over(vta, "tsp", seed, &bytes(doc)).await
}

/// Keyring (or another ACL holder), over DIDComm.
async fn didcomm(vta: &Vta, seed: u8, doc: &TrustTask<Value>) -> Value {
    over(vta, "didcomm", seed, &bytes(doc)).await
}

fn code(reply: &Value) -> Option<&str> {
    reply.pointer("/payload/code").and_then(Value::as_str)
}

fn grant_request() -> Value {
    json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read", "write"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel" }],
        }],
    })
}

fn query(token: &str) -> Value {
    json!({ "accessToken": token, "purpose": PURPOSE, "query": "seat" })
}

fn entry(token: Option<&str>) -> Value {
    let mut v = json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:x:subject" },
        "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegetarian" },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
    });
    if let Some(t) = token {
        v["accessToken"] = json!(t);
    }
    v
}

fn next_step_type() -> &'static str {
    <trust_tasks_rs::specs::trust_task_next_step::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

/// Whether `reply` is the hold's `trust-task-next-step`.
fn is_next_step(reply: &Value) -> bool {
    reply["type"].as_str() == Some(next_step_type())
}

/// The agent's grant request on `thread` (a fresh document each call).
async fn request_grant(vta: &Vta, thread: &str) -> Value {
    let doc = document(
        vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some(thread),
    );
    tsp(vta, AGENT, &doc).await
}

/// The `task-consent/request`s the VTA pushed for the held `thread`.
fn consent_requests(vta: &Vta, thread: &str) -> Vec<(String, Value)> {
    crate::messaging::push::take_pushes(&vta.state)
        .into_iter()
        .filter(|p| {
            p.body["type"].as_str() == Some("https://trusttasks.org/spec/task-consent/request/0.1")
                && p.body["parentThreadId"].as_str() == Some(thread)
        })
        .map(|p| (p.recipient_did, p.body))
        .collect()
}

/// Keyring's signed `task-consent/decision/0.2` on `request`, as the admin DID,
/// over DIDComm (an attestation: `assertionMethod`).
async fn decide(vta: &Vta, request: &Value, decision: &str) -> Value {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uris::TASK_TASK_CONSENT_DECISION_0_2.parse().unwrap(),
        json!({
            "challenge": request["payload"]["challenge"],
            "payloadDigest": request["payload"]["payloadDigest"],
            "decision": decision,
        }),
    );
    doc.issuer = Some(did(ADMIN));
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    sign_as_for(ADMIN, "assertionMethod", &mut doc);
    didcomm(vta, ADMIN, &doc).await
}

/// Hold the agent's request on `thread` and have the person decide it: the
/// pushed consent request and the decision's reply.
async fn hold_and_decide(vta: &Vta, thread: &str, decision: &str) -> (Value, Value) {
    let held = request_grant(vta, thread).await;
    assert!(is_next_step(&held), "held: {held}");
    let mut asked = consent_requests(vta, thread);
    assert_eq!(asked.len(), 1, "the person is asked once");
    let (_, request) = asked.remove(0);
    let reply = decide(vta, &request, decision).await;
    (request, reply)
}

/// A grant for the agent on `thread`, through the hold and the person's
/// approval: the response's token and grant id.
async fn grant(vta: &Vta, thread: &str) -> (String, String) {
    let (_, decided) = hold_and_decide(vta, thread, "approve").await;
    assert_eq!(
        decided.pointer("/payload/status").and_then(Value::as_str),
        Some("granted"),
        "{decided}"
    );
    let reply = request_grant(vta, thread).await;
    let token = reply
        .pointer("/payload/accessToken")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a grant and a token: {reply}"))
        .to_owned();
    let grant_id = reply
        .pointer("/payload/grant/grantId")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    (token, grant_id)
}

async fn index(vta: &Vta) -> Vec<IndexRow> {
    events::index_rows(&vta.state.hcp.stores).await.unwrap()
}

/// The one denied row of `kind` (the last), with its typed cause.
async fn denied_row(vta: &Vta, kind: HcpEventKind) -> IndexRow {
    index(vta)
        .await
        .into_iter()
        .rev()
        .find(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Denied)
        .unwrap_or_else(|| panic!("a denied {kind:?} row"))
}

// ---- discovery ---------------------------------------------------------------

/// hcp.md §9.4, decision 26: discovery advertises the served `hcp/*` tasks (V0's
/// six, A7's `directives/set`, H1's six, `export` and
/// `entries/{get,revise,withdraw}/0.2`), and never `hcp/grants/revoked`,
/// which the VTA sends.
#[test]
fn hcp_9_4_discovery_lists_the_served_hcp_tasks() {
    let served: Vec<&str> = dispatched_uris()
        .into_iter()
        .filter(|u| u.starts_with("https://trusttasks.org/spec/hcp/"))
        .collect();
    let mut expected = vec![
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        uris::TASK_HCP_GRANTS_REQUEST_0_2,
        uris::TASK_HCP_GRANTS_REQUEST_0_3,
        uris::TASK_HCP_GRANTS_ELECT_0_1,
        uris::TASK_HCP_GRANTS_RENEW_0_1,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        uris::TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
        uris::TASK_HCP_GRANTS_FETCH_REQUEST_0_2,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_2,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3,
        uris::TASK_HCP_DIRECTIVES_SET_0_1,
        uris::TASK_HCP_ENTRIES_GET_0_1,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        uris::TASK_HCP_ENTRIES_GET_0_2,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        uris::TASK_HCP_ENTRIES_REVISE_0_2,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_2,
        uris::TASK_HCP_ENTRIES_CREATE_0_2,
        uris::TASK_HCP_ENTRIES_REVISE_0_3,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_3,
        uris::TASK_HCP_IMPORT_0_2,
        uris::TASK_HCP_GRANTS_READ_OWN_0_1,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
        uris::TASK_HCP_SHARES_REPORT_0_1,
        uris::TASK_HCP_EXPORT_0_1,
        uris::TASK_HCP_IMPORT_0_1,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        uris::TASK_HCP_ENTRIES_CONFIRM_0_1,
        uris::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
        uris::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
        uris::TASK_HCP_GRANTS_LIST_0_1,
        uris::TASK_HCP_DIRECTIVES_LIST_0_1,
        uris::TASK_HCP_DIRECTIVES_REMOVE_0_1,
        uris::TASK_HCP_RULES_SET_0_1,
        uris::TASK_HCP_RULES_LIST_0_1,
        uris::TASK_HCP_RULES_REMOVE_0_1,
        uris::TASK_HCP_EXPORT_INITIATE_0_1,
        uris::TASK_HCP_IMPORT_INITIATE_0_1,
        uris::TASK_HCP_TRANSFER_PUT_CHUNK_0_1,
        uris::TASK_HCP_TRANSFER_GET_CHUNK_0_1,
        uris::TASK_HCP_IMPORT_FINALIZE_0_1,
        uris::TASK_HCP_TRANSFER_END_0_1,
        uris::TASK_HCP_CONTEXT_SOURCES_SET_0_1,
        uris::TASK_HCP_CONTEXT_SOURCES_GET_0_1,
    ];
    let mut served_sorted = served.clone();
    served_sorted.sort_unstable();
    expected.sort_unstable();
    assert_eq!(served_sorted, expected);
    assert!(!served.contains(&uris::TASK_HCP_GRANTS_REVOKED_0_1));
    assert!(KNOWN_FEATURE_GATED_URIS.contains(&uris::TASK_HCP_GRANTS_REVOKED_0_1));
    assert!(!served.contains(&uris::TASK_HCP_GRANTS_ISSUED_0_1));
    assert!(KNOWN_FEATURE_GATED_URIS.contains(&uris::TASK_HCP_GRANTS_ISSUED_0_1));
}

/// hcp.md §9.4, decision 26, end to end: the agent client — holding no ACL
/// entry, over TSP — asks `trust-task-discovery/0.4` and is told every served
/// `hcp/*` task, and not `hcp/grants/revoked`, `hcp/grants/issued` or
/// `hcp/management-client/removal-notice`, which the VTA sends.
#[tokio::test]
async fn hcp_9_4_the_agent_discovers_the_served_hcp_tasks() {
    let vta = vta().await;
    let ask = document(
        &vta,
        AGENT,
        vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4,
        json!({}),
        None,
    );
    let reply = tsp(&vta, AGENT, &ask).await;
    assert_eq!(code(&reply), None, "answered: {reply}");
    let listed = reply.to_string();
    for uri in vta_sdk::trust_tasks::HCP_URIS {
        let served = *uri != uris::TASK_HCP_GRANTS_REVOKED_0_1
            && *uri != uris::TASK_HCP_GRANTS_ISSUED_0_1
            && *uri != uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
            && *uri != uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2
            && *uri != uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3;
        assert_eq!(
            listed.contains(&format!("\"{uri}\"")),
            served,
            "{uri}: listed = {}",
            !served
        );
    }
    // Only what a stranger may invoke: no operator task is named to it.
    assert!(!listed.contains(uris::TASK_ACL_LIST_0_4), "{listed}");

    // An ACL holder (Keyring, the admin DID) is told every served task, as before.
    let ask = document(
        &vta,
        ADMIN,
        vta_sdk::trust_tasks::TASK_TRUST_TASK_DISCOVERY_0_4,
        json!({}),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &ask).await;
    assert_eq!(code(&reply), None, "answered: {reply}");
    assert!(reply.to_string().contains(uris::TASK_ACL_LIST_0_4));
}

// ---- admission -----------------------------------------------------------------

/// hcp.md §4.3: exactly the agent-sent tasks are admitted with no ACL entry —
/// `grants/request`, the token-carrying context tasks (`entries/query`,
/// `entries/create` under a write grant, H1's
/// six, and `entries/{get,revise,withdraw}/0.2`, which carry a token when the
/// agent sends them), `grants/list` (its own token lists its own grant,
/// question 19), the notice's acknowledgement, a pushed grant's
/// acknowledgement (`hcp/grants/issued`, from the site) and a removal
/// notice's acknowledgement (from a key that may have left the ACL).
#[test]
fn hcp_4_3_only_the_agent_sent_tasks_take_the_context_client_hook() {
    let admitted: Vec<String> = vta_sdk::trust_tasks::HCP_URIS
        .iter()
        .flat_map(|u| [u.to_string(), format!("{u}#response")])
        .filter(|u| hcp::is_context_client_task(u))
        .collect();
    assert_eq!(
        admitted,
        vec![
            uris::TASK_HCP_GRANTS_REQUEST_0_1.to_string(),
            uris::TASK_HCP_GRANTS_REQUEST_0_2.to_string(),
            uris::TASK_HCP_GRANTS_REQUEST_0_3.to_string(),
            format!(
                "{}#response",
                uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
            ),
            format!(
                "{}#response",
                uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2
            ),
            format!(
                "{}#response",
                uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3
            ),
            uris::TASK_HCP_GRANTS_RENEW_0_1.to_string(),
            format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1),
            format!("{}#response", uris::TASK_HCP_GRANTS_ISSUED_0_1),
            uris::TASK_HCP_ENTRIES_QUERY_0_1.to_string(),
            uris::TASK_HCP_ENTRIES_CREATE_0_1.to_string(),
            uris::TASK_HCP_ENTRIES_CREATE_0_2.to_string(),
            uris::TASK_HCP_ENTRIES_GET_0_1.to_string(),
            uris::TASK_HCP_ENTRIES_GET_0_2.to_string(),
            uris::TASK_HCP_ENTRIES_GET_0_3.to_string(),
            uris::TASK_HCP_ENTRIES_REVISE_0_1.to_string(),
            uris::TASK_HCP_ENTRIES_REVISE_0_2.to_string(),
            uris::TASK_HCP_ENTRIES_REVISE_0_3.to_string(),
            uris::TASK_HCP_ENTRIES_WITHDRAW_0_1.to_string(),
            uris::TASK_HCP_ENTRIES_WITHDRAW_0_2.to_string(),
            uris::TASK_HCP_ENTRIES_WITHDRAW_0_3.to_string(),
            uris::TASK_HCP_GRANTS_READ_OWN_0_1.to_string(),
            uris::TASK_HCP_GRANTS_RELINQUISH_0_1.to_string(),
            uris::TASK_HCP_SHARES_REPORT_0_1.to_string(),
            uris::TASK_HCP_GRANTS_LIST_0_1.to_string(),
        ]
    );
    assert!(!is_public_task(uris::TASK_HCP_GRANTS_REQUEST_0_1));
}

/// hcp.md §4.3: the agent, with no ACL entry, gets a grant and queries under it
/// — admitted on a zero-authority claim, its authority the grant.
#[tokio::test]
async fn hcp_4_3_the_agent_is_granted_and_queries_with_no_acl_entry() {
    let vta = vta().await;
    assert!(
        crate::acl::get_acl_entry(&vta.state.acl_ks, &did(AGENT))
            .await
            .unwrap()
            .is_none()
    );
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-happy").await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(
        reply.pointer("/payload/entries").is_some(),
        "a query answer: {reply}"
    );
    let rows = index(&vta).await;
    assert!(
        rows.iter()
            .any(|r| r.event.kind == HcpEventKind::GrantIssued
                && r.event.grant_id.as_ref().map(|g| g.as_str()) == Some(grant_id.as_str()))
    );
    assert!(
        rows.iter()
            .any(|r| r.event.kind == HcpEventKind::ContextRead
                && r.event.outcome == EventOutcome::Success
                && r.channel.as_deref() == Some("tsp"))
    );
}

/// hcp.md §4.3: the hook admits nothing else. The agent's governance task is
/// refused at the ACL, before any HCP code runs, and leaves no HCP state.
#[tokio::test]
async fn hcp_4_3_a_task_outside_the_hook_from_the_agent_is_refused_at_the_acl() {
    let vta = vta().await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": "urn:uuid:00000000-0000-4000-8000-000000000002" }),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    // Typed error and row: refused by `resolve_trust_task_sender`, so no HCP
    // decision was taken and no `hcp.*` row exists.
    assert!(index(&vta).await.is_empty());
    let create = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert_eq!(
        code(&tsp(&vta, AGENT, &create).await),
        Some("permissionDenied")
    );
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());
}

// ---- refusals --------------------------------------------------------------------

/// hcp.md §4.2, decision 5: `hcp/*` over REST is refused — REST carries no
/// sender binding — even from an authenticated, properly signed caller.
#[tokio::test]
async fn hcp_4_2_hcp_over_rest_is_refused() {
    let vta = vta().await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some("urn:uuid:thread-rest"),
    );
    let claims = crate::auth::AuthClaims {
        did: did(AGENT),
        ..crate::test_support::super_admin_claims()
    };
    let outcome = transport::with_binding(
        "https",
        dispatch_trust_task_core(
            &vta.state,
            &claims,
            &bytes(&doc),
            TransportConfidentiality::HopByHop,
        ),
    )
    .await;
    let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(UnboundTransport)")
    );
    assert_eq!(row.channel.as_deref(), Some("rest"));
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());
}

/// The suite's question 53: a request with no proof is refused before any HCP
/// code runs — DIDComm and TSP bind every document to its sender by its proof.
#[tokio::test]
async fn hcp_question_53_a_request_with_no_proof_is_refused() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-noproof").await;
    let before = index(&vta).await.len();
    let mut doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    doc.proof = None;
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("proofRequired"), "{reply}");
    // No HCP decision was taken, so no `hcp.*` row: the refusal is the spine's.
    assert_eq!(index(&vta).await.len(), before);
}

/// HCP 6.2.2: a revoked grant's token answers `hcp:invalidToken`, sent with the
/// `retryable: false` the task declares (`with_retryable(code.retryable)`).
#[tokio::test]
async fn hcp_6_2_2_a_revoked_token_is_invalid_token_with_its_declared_retryable() {
    let vta = vta().await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-revoked").await;
    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revoke).await;
    assert!(code(&reply).is_none(), "revoked: {reply}");

    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("hcp:invalidToken"), "{reply}");
    assert_eq!(reply.pointer("/payload/retryable"), Some(&json!(false)));
    let row = denied_row(&vta, HcpEventKind::ContextRead).await;
    assert_eq!(row.event.refusal.as_deref(), Some("InvalidToken(Revoked)"));
}

/// The suite's questions 22 and 49: a live token from another VID answers
/// `permissionDenied`, revealing nothing else, and is a security alert. The
/// row names the presenter and (review I1) the grant whose token leaked; the
/// answer does not.
#[tokio::test]
async fn hcp_question_49_another_vids_token_is_permission_denied_and_an_alert() {
    let vta = vta().await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-stolen").await;
    let doc = document(
        &vta,
        OTHER_AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let reply = tsp(&vta, OTHER_AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert_eq!(
        reply.pointer("/payload/message").and_then(Value::as_str),
        Some(vta_hcp::error::PERMISSION_DENIED_MESSAGE)
    );
    let row = denied_row(&vta, HcpEventKind::ContextRead).await;
    assert_eq!(row.event.refusal.as_deref(), Some("WrongClient"));
    assert!(row.event.security_alert);
    assert_eq!(row.actor, did(OTHER_AGENT));
    assert_eq!(
        row.event.client.as_ref().map(|c| c.as_str()),
        Some(did(OTHER_AGENT).as_str()),
        "the presenter"
    );
    assert_eq!(
        row.event.grant_id.as_ref().map(|g| g.as_str()),
        Some(grant_id.as_str()),
        "the grant whose token leaked"
    );
    assert!(
        !reply.to_string().contains(&grant_id),
        "the answer names no grant: {reply}"
    );
}

/// `hcp:credentialInvalid` reaches the wire as `hcp/entries/create` declares it,
/// `retryable: false`, through the spine's mapping.
#[test]
fn hcp_conventions_1_credential_invalid_is_sent_as_declared() {
    let doc: TrustTask<Value> = TrustTask::new(
        "urn:uuid:00000000-0000-4000-8000-0000000000c1".to_string(),
        uris::TASK_HCP_ENTRIES_CREATE_0_1.parse().unwrap(),
        json!({}),
    );
    let out = hcp::to_wire(&doc, &vta_hcp::HcpError::CredentialInvalid("proof"));
    let reply: Value = serde_json::from_slice(&out.body).unwrap();
    assert_eq!(code(&reply), Some("hcp:credentialInvalid"));
    assert_eq!(reply.pointer("/payload/retryable"), Some(&json!(false)));
}

// ---- the Management Client -----------------------------------------------------

/// hcp.md §4.4: Keyring, as the admin DID with the admin role, creates an entry
/// and runs every governance task with no `accessToken`.
#[tokio::test]
async fn hcp_4_4_the_admin_did_creates_and_governs_with_no_token() {
    let vta = vta().await;
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-gov").await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &create).await;
    assert!(code(&reply).is_none(), "created: {reply}");
    let stored = vta.state.hcp.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);

    for (uri, payload) in [
        (uris::TASK_HCP_AUDIT_READ_0_1, json!({})),
        (uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1, json!({})),
        (
            uris::TASK_HCP_GRANTS_REVOKE_0_1,
            json!({ "grantId": grant_id }),
        ),
    ] {
        let doc = document(&vta, ADMIN, uri, payload, None);
        let reply = didcomm(&vta, ADMIN, &doc).await;
        assert!(code(&reply).is_none(), "{uri}: {reply}");
    }
}

/// A6's acceptance (hcp-tasks.md; #2897's test gap): `audit/verify` still
/// passes over a chain holding the `hcp.*` rows and the `audit.read` rows the
/// person's reads leave (VTI-AUD-005, VTI-AUD-006).
#[tokio::test]
async fn vti_aud_005_the_chain_verifies_with_the_hcp_rows_in_it() {
    let vta = vta_with(true).await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-chain").await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());
    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    assert!(code(&tsp(&vta, AGENT, &q).await).is_none());
    for (uri, payload) in [
        (uris::TASK_HCP_AUDIT_READ_0_1, json!({})),
        (uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1, json!({})),
        (
            uris::TASK_HCP_GRANTS_REVOKE_0_1,
            json!({ "grantId": grant_id }),
        ),
    ] {
        let doc = document(&vta, ADMIN, uri, payload, None);
        assert!(code(&didcomm(&vta, ADMIN, &doc).await).is_none(), "{uri}");
    }

    let report = crate::operations::audit::verify_audit_chain(&vta.state.audit_ks)
        .await
        .unwrap();
    assert!(
        report.verified && report.chain_break.is_none(),
        "the chain verifies: {report:?}"
    );
    // The chain holds the HCP events and the person's reads of them.
    let rows = vta.state.audit_ks.prefix_iter_raw("log:").await.unwrap();
    let text: String = rows
        .iter()
        .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
        .collect();
    for action in [
        "hcp.grant.issued",
        "hcp.context.created",
        "hcp.context.read",
        "hcp.grant.revoked",
        "audit.read",
    ] {
        assert!(text.contains(action), "the chain holds {action}");
    }
    assert!(report.entries_verified >= 5, "{report:?}");
}

/// hcp.md §4.4: an issuer that is not the enrolled admin DID — here an ACL entry
/// without the admin role — is refused `permissionDenied`, with a row.
#[tokio::test]
async fn hcp_4_4_a_caller_without_the_admin_role_is_permission_denied() {
    let vta = vta().await;
    let create = document(
        &vta,
        READER,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, READER, &create).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());

    let revoke = document(
        &vta,
        READER,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": "urn:uuid:00000000-0000-4000-8000-000000000002" }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, READER, &revoke).await),
        Some("permissionDenied")
    );
    let row = denied_row(&vta, HcpEventKind::GrantRevoked).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );

    // The governance reads have no HCP 8.1 event: their row is `task.refused`.
    let read = document(&vta, READER, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None);
    assert_eq!(
        code(&didcomm(&vta, READER, &read).await),
        Some("permissionDenied")
    );
    let rows = vta.audit.0.lock().unwrap().clone();
    let refused = rows
        .iter()
        .rev()
        .find(|r| r.action == "task.refused")
        .expect("a task.refused row");
    assert_eq!(
        refused.resource.as_deref(),
        Some(uris::TASK_HCP_AUDIT_READ_0_1)
    );
    assert_eq!(refused.outcome, "denied:permissionDenied");
    assert_eq!(
        refused.detail.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );
    assert_eq!(refused.actor, did(READER));
}

/// hcp.md §4.4, decision 7: governance answers only the enrolled admin DID —
/// the Management Client a held request is put to — and never another
/// unrestricted admin, which is `permissionDenied` with a row on every
/// governance task and a tokenless create.
#[tokio::test]
async fn hcp_4_4_another_unrestricted_admin_is_not_the_management_client() {
    let vta = vta().await;
    const OTHER_ADMIN: u8 = 0xC3;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-other-admin").await;

    let revoke = document(
        &vta,
        OTHER_ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(&vta, OTHER_ADMIN, &revoke).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantRevoked).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );
    assert_eq!(row.actor, did(OTHER_ADMIN));
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id.clone()))
            .await
            .unwrap()
            .is_none()
    );

    let create = document(
        &vta,
        OTHER_ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, OTHER_ADMIN, &create).await),
        Some("permissionDenied")
    );
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );

    for uri in [
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ] {
        let read = document(&vta, OTHER_ADMIN, uri, json!({}), None);
        assert_eq!(
            code(&didcomm(&vta, OTHER_ADMIN, &read).await),
            Some("permissionDenied"),
            "{uri}"
        );
        let rows = vta.audit.0.lock().unwrap().clone();
        let refused = rows
            .iter()
            .rev()
            .find(|r| r.action == "task.refused")
            .expect("a task.refused row");
        assert_eq!(refused.resource.as_deref(), Some(uri));
        assert_eq!(
            refused.detail.as_deref(),
            Some("NotPermitted(NotManagementClient)")
        );
        assert_eq!(refused.actor, did(OTHER_ADMIN));
    }

    // The enrolled admin DID still governs.
    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &revoke).await).is_none());
}

/// hcp.md §4.4, §4.5: with no `[hcp] management_client` and more than one
/// unrestricted admin, no Management Client is enrolled, so nobody governs —
/// each admin is `permissionDenied`, as a held request is `unavailable` — until
/// one is configured.
#[tokio::test]
async fn hcp_4_4_with_no_resolvable_management_client_nobody_governs() {
    let vta = vta().await;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(0xC3),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    let read = document(&vta, ADMIN, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None);
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &read).await),
        Some("permissionDenied")
    );
    let rows = vta.audit.0.lock().unwrap().clone();
    let refused = rows
        .iter()
        .rev()
        .find(|r| r.action == "task.refused")
        .expect("a task.refused row");
    assert_eq!(
        refused.detail.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );

    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    let read = document(&vta, ADMIN, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None);
    assert!(code(&didcomm(&vta, ADMIN, &read).await).is_none());
}

/// hcp-memory-one-store.md §6: `vta/contexts/delete` of the person's HCP
/// context, which would erase every entry in it, is the Management Client's
/// alone. Another unrestricted admin is `permissionDenied` with the fixed
/// message and the entry stays; the Management Client deletes it.
#[tokio::test]
async fn hcp_one_store_only_the_management_client_deletes_the_hcp_context() {
    let vta = vta().await;
    const OTHER_ADMIN: u8 = 0xC3;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    if crate::contexts::get_context(&vta.state.contexts_ks, "general")
        .await
        .unwrap()
        .is_none()
    {
        crate::operations::contexts::create_context(
            &vta.state.contexts_ks,
            &vta.state.acl_ks,
            &crate::auth::AuthClaims {
                role: crate::acl::Role::Admin,
                ..Default::default()
            },
            "general",
            "General".into(),
            None,
            None,
            "test",
        )
        .await
        .unwrap();
    }
    let entry_id = keyring_creates(&vta).await;
    let held = || async {
        vta.state
            .hcp
            .stores
            .entry_managed(&vta_hcp::model::EntryId::new(entry_id.as_str()))
            .await
            .unwrap()
            .is_some()
    };
    assert!(held().await);

    let delete = |seed: u8| {
        document(
            &vta,
            seed,
            uris::TASK_CONTEXTS_DELETE_1_2,
            json!({ "id": "general", "force": true }),
            None,
        )
    };
    let reply = didcomm(&vta, OTHER_ADMIN, &delete(OTHER_ADMIN)).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert!(
        reply["payload"]["message"]
            .as_str()
            .is_some_and(|m| m.ends_with(crate::operations::contexts::HCP_DELETE_REFUSED)),
        "{reply}"
    );
    assert!(held().await, "the entry is still there");
    assert!(
        crate::contexts::get_context(&vta.state.contexts_ks, "general")
            .await
            .unwrap()
            .is_some()
    );

    let reply = didcomm(&vta, ADMIN, &delete(ADMIN)).await;
    assert!(code(&reply).is_none(), "{reply}");
    assert!(!held().await, "the entry went with its context");
}

/// hcp.md §5.2, §10: the VTA's sweep forgets a hold, and the `consent:` row
/// naming it, once no resubmission on its thread can be answered — and keeps a
/// live one.
#[tokio::test]
async fn hcp_10_the_sweep_forgets_an_unreachable_hold_with_its_consent_row() {
    let vta = vta().await;
    let old = "urn:uuid:thread-swept";
    let live = "urn:uuid:thread-kept";
    for thread in [old, live] {
        assert!(is_next_step(&request_grant(&vta, thread).await));
    }
    let stores = &vta.state.hcp.stores;
    assert_eq!(stores.consent_holds().await.unwrap().len(), 2);
    let key = vta_hcp::model::HoldKey {
        thread_id: old.into(),
        issuer: vta_hcp::Vid::new(did(AGENT)),
    };
    // Age the first hold past everything a resubmission could reach.
    let mut hold = stores.hold(&key).await.unwrap().unwrap();
    hold.expires_at = std::time::SystemTime::now() - std::time::Duration::from_secs(2 * 3600);
    stores.put_hold(&hold).await.unwrap();

    crate::operations::hcp::sweep_holds(&vta.state).await;

    assert!(stores.hold(&key).await.unwrap().is_none());
    let consents = stores.consent_holds().await.unwrap();
    assert_eq!(consents.len(), 1);
    assert_eq!(consents[0].1.thread_id, live);
}

/// `hcp/grants/revoke` "Authorization": a governance task carrying a token is
/// refused `permissionDenied`, even from the admin DID.
#[tokio::test]
async fn hcp_4_4_a_governance_task_with_a_token_is_permission_denied() {
    let vta = vta().await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-gov-token").await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id, "accessToken": token }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantRevoked).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(ContextClientOnGovernance)")
    );
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id))
            .await
            .unwrap()
            .is_none()
    );
}

// ---- Management Client tokens (H0) ------------------------------------------

/// A Management Client token for the admin DID, minted through the provider
/// (no task issues one yet: hcp.md §12).
async fn management_token(vta: &Vta) -> String {
    let origin = vta_hcp::RequestOrigin::new(
        vta_hcp::Vid::new(did(ADMIN)),
        Some(vta_hcp::Vid::new(did(ADMIN))),
        vta_hcp::Transport::Didcomm,
        "urn:uuid:00000000-0000-4000-8000-0000000000ad",
        None,
    );
    let policy = hcp::live_policy(&vta.state).await;
    let ctx = hcp::ctx(&vta.state, &policy, &origin);
    let by =
        vta_hcp::ManagementAuthority::from_enrolled_admin(&origin, &vta_hcp::Vid::new(did(ADMIN)))
            .unwrap();
    let issued = vta_hcp::management::issue(&ctx, &by).await.unwrap();
    issued.token.expose().to_owned()
}

/// hcp.md §4.4: an act of the Management Client that waited for another party is
/// finished only while that client is the one enrolled.
#[tokio::test]
async fn hcp_4_4_a_management_client_enrolled_no_more_finishes_nothing() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use vta_hcp::error::NotPermittedCause;
    use vta_hcp::{HcpError, Standing};
    const OTHER_ADMIN: u8 = 0xC3;
    let vta = vta().await;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    let origin = vta_hcp::RequestOrigin::new(
        vta_hcp::Vid::new(did(ADMIN)),
        Some(vta_hcp::Vid::new(did(ADMIN))),
        vta_hcp::Transport::Didcomm,
        "urn:uuid:00000000-0000-4000-8000-0000000000ae",
        None,
    );
    let enrolled = hcp::enrolled(&vta.state).await.unwrap();
    let by =
        vta_hcp::ManagementAuthority::from_listed_key(&origin, &enrolled.listed, &enrolled.person)
            .unwrap();
    let auth = crate::messaging::auth::auth_from_did(
        &did(ADMIN),
        &vta.state.acl_ks,
        &vta.state.sessions_ks,
    )
    .await
    .unwrap();
    let act = async {
        let sender = hcp::SenderStanding {
            state: &vta.state,
            auth: &auth,
        };
        sender.recheck(Some(&by)).await.unwrap();
        vta.state.config.write().await.hcp.management_client = Some(did(OTHER_ADMIN));
        // Its own access is as it was.
        sender.recheck(None).await.unwrap();
        sender.recheck(Some(&by)).await
    };
    let done = with_dispatch(&vta.state, ClaimsSource::Sender, &auth, Vec::new(), act).await;
    assert!(
        matches!(
            done,
            Err(HcpError::NotPermitted(NotPermittedCause::AccessChanged))
        ),
        "{done:?}"
    );
}

/// HCP 3.2.3, 5.2.2, 5.2.4, 5.2.5, 9.4.2 (hcp.md §4.4, "Management tokens"):
/// Keyring, presenting a Management Client token, gets, revises and withdraws
/// the person's entry by its `entryId` over DIDComm, and receives the whole
/// `Entry`.
#[tokio::test]
async fn hcp_4_4_the_management_client_gets_revises_and_withdraws_by_entry_id() {
    let vta = vta().await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &create).await;
    let id = reply
        .pointer("/payload/entry/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("created: {reply}"))
        .to_owned();
    let token = management_token(&vta).await;

    let get = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_1,
        json!({ "entryId": id, "purpose": PURPOSE, "accessToken": token }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &get).await;
    assert!(code(&reply).is_none(), "get: {reply}");
    assert_eq!(reply["payload"]["entry"]["id"], id.as_str());
    assert_eq!(reply["payload"]["directives"], Value::Null);

    let revise = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        json!({
            "entryId": id,
            "expectedVersion": 1,
            "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            "reason": "The person changed it.",
            "accessToken": token,
        }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revise).await;
    assert!(code(&reply).is_none(), "revise: {reply}");
    assert_eq!(reply["payload"]["entry"]["content"]["value"], "Vegan");

    let withdraw = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        json!({ "entryId": id, "reason": "Forget it.", "accessToken": token }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &withdraw).await;
    assert!(code(&reply).is_none(), "withdraw: {reply}");
    assert_eq!(reply["payload"]["entryId"], id.as_str());
    assert_eq!(reply["payload"]["status"], "deleted");
}

// ---- entry governance ---------------------------------------------------------

/// The person's entry, created by Keyring over DIDComm; its `id`.
async fn keyring_creates(vta: &Vta) -> String {
    let create = document(
        vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(vta, ADMIN, &create).await;
    reply
        .pointer("/payload/entry/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("created: {reply}"))
        .to_owned()
}

/// HCP 3.8, 4.2.1, 4.2.6, 5.4.2: Keyring, DID-proven with no token, confirms,
/// recategorizes, narrows and finally erases an entry over DIDComm, each
/// recorded as its HCP 8.1 event; after the hard delete nothing returns it.
#[tokio::test]
async fn hcp_5_4_the_management_client_governs_an_entry() {
    let vta = vta().await;
    let id = keyring_creates(&vta).await;

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CONFIRM_0_1,
        json!({ "entryId": id, "disposition": "confirmed", "expectedVersion": 1 }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "confirm: {reply}");
    assert_eq!(
        reply["payload"]["entry"]["record"]["provenance"]["confirmations"][0]["disposition"],
        "confirmed"
    );

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
        json!({ "entryId": id, "categories": ["preferences", "health"], "expectedVersion": 1 }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "set-categories: {reply}");
    assert_eq!(
        reply["payload"]["entry"]["classification"]["categories"],
        json!(["preferences", "health"])
    );

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
        json!({ "entryId": id, "permittedPurposes": [PURPOSE], "expectedVersion": 1 }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "restrict-purposes: {reply}");
    assert_eq!(
        reply["payload"]["entry"]["classification"]["permittedPurposes"],
        json!([PURPOSE])
    );

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        json!({ "entryId": id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "hard-delete: {reply}");
    assert_eq!(reply["payload"]["hardDeleted"], true);

    // Nothing returns it: export holds no entry, a get is refused.
    let export = document(&vta, ADMIN, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &export).await;
    assert!(
        reply["payload"]["export"]["entries"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let get = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &get).await),
        Some("permissionDenied")
    );

    let kinds: Vec<HcpEventKind> = index(&vta)
        .await
        .iter()
        .filter(|r| r.event.outcome == EventOutcome::Success)
        .map(|r| r.event.kind)
        .collect();
    for kind in [
        HcpEventKind::ContextConfirmed,
        HcpEventKind::ContextRecategorized,
        HcpEventKind::ContextRestricted,
        HcpEventKind::ContextHardDeleted,
    ] {
        assert!(kinds.contains(&kind), "{kind:?} recorded");
    }
}

/// HCP 6.1.9: the four are governance. A caller without the admin role, the
/// admin DID presenting a Context Client's token, and the agent are refused,
/// and the entry is untouched.
#[tokio::test]
async fn hcp_6_1_9_only_the_management_client_governs_an_entry() {
    let vta = vta().await;
    let id = keyring_creates(&vta).await;
    let (token, _) = grant(&vta, "urn:uuid:thread-governance-token").await;
    let tasks = [
        (
            uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
            json!({ "entryId": id }),
        ),
        (
            uris::TASK_HCP_ENTRIES_CONFIRM_0_1,
            json!({ "entryId": id, "disposition": "rejected", "expectedVersion": 1 }),
        ),
        (
            uris::TASK_HCP_ENTRIES_SET_CATEGORIES_0_1,
            json!({ "entryId": id, "categories": ["health"], "expectedVersion": 1 }),
        ),
        (
            uris::TASK_HCP_ENTRIES_RESTRICT_PURPOSES_0_1,
            json!({ "entryId": id, "permittedPurposes": [], "expectedVersion": 1 }),
        ),
    ];
    for (uri, payload) in &tasks {
        let doc = document(&vta, READER, uri, payload.clone(), None);
        assert_eq!(
            code(&didcomm(&vta, READER, &doc).await),
            Some("permissionDenied"),
            "{uri} from a reader"
        );
        let mut with_token = payload.clone();
        with_token["accessToken"] = json!(token);
        let doc = document(&vta, ADMIN, uri, with_token.clone(), None);
        assert_eq!(
            code(&didcomm(&vta, ADMIN, &doc).await),
            Some("permissionDenied"),
            "{uri} with a Context Client's token"
        );
        let doc = document(&vta, AGENT, uri, with_token, None);
        assert_eq!(
            code(&tsp(&vta, AGENT, &doc).await),
            Some("permissionDenied"),
            "{uri} from the agent"
        );
    }
    let export = document(&vta, ADMIN, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &export).await;
    let entries = reply["payload"]["export"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "not erased");
    assert_eq!(entries[0]["record"]["status"], "active", "not rejected");
    assert_eq!(
        entries[0]["classification"]["categories"],
        json!(["preferences"])
    );
    assert!(
        entries[0]["classification"]
            .get("permittedPurposes")
            .is_none()
    );
}

// ---- export ------------------------------------------------------------------

/// HCP 5.4.1 (the suite's `hcp/export`): Keyring, DID-proven with no token,
/// exports the person's context over DIDComm and finds every entry, a
/// withdrawn one included, with its `id`; `context.exported` is recorded.
#[tokio::test]
async fn hcp_5_4_1_the_management_client_exports_every_entry_with_its_id() {
    let vta = vta().await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let create = document(
            &vta,
            ADMIN,
            uris::TASK_HCP_ENTRIES_CREATE_0_1,
            entry(None),
            None,
        );
        let reply = didcomm(&vta, ADMIN, &create).await;
        ids.push(
            reply
                .pointer("/payload/entry/id")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("created: {reply}"))
                .to_owned(),
        );
    }
    let token = management_token(&vta).await;
    let withdraw = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        json!({ "entryId": ids[1], "reason": "Forget it.", "accessToken": token }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &withdraw).await;
    assert!(code(&reply).is_none(), "withdraw: {reply}");

    let export = document(&vta, ADMIN, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &export).await;
    assert!(code(&reply).is_none(), "export: {reply}");
    let entries = reply["payload"]["export"]["entries"].as_array().unwrap();
    let mut got: Vec<&str> = entries.iter().map(|e| e["id"].as_str().unwrap()).collect();
    got.sort_unstable();
    let mut want: Vec<&str> = ids.iter().map(String::as_str).collect();
    want.sort_unstable();
    assert_eq!(got, want);
    let withdrawn = entries.iter().find(|e| e["id"] == ids[1].as_str()).unwrap();
    assert_eq!(withdrawn["record"]["status"], "deleted");
    assert!(!reply.to_string().contains(&token));
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextExported
                && r.event.outcome == EventOutcome::Success)
    );

    // `excludeDeleted` leaves the withdrawn one out.
    let export = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_EXPORT_0_1,
        json!({ "excludeDeleted": true }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &export).await;
    let entries = reply["payload"]["export"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], ids[0].as_str());
}

/// The suite's `hcp/export`, "Export size": an export too large for one
/// document is sent as the task's declared `hcp/export:tooLarge`, not
/// retryable, never as a truncated export (the provider's refusal is tested in
/// `vta-hcp`'s `export_tests`).
#[test]
fn hcp_export_size_a_too_large_export_is_sent_as_declared() {
    let refusal = vta_hcp::HcpError::ExportTooLarge.refusal(uris::TASK_HCP_EXPORT_0_1);
    let vta_hcp::RefusalCode::Declared(code) = refusal.code() else {
        panic!("tooLarge is declared by hcp/export");
    };
    assert_eq!(code.code, "hcp/export:tooLarge");
    assert!(!code.retryable);
    assert!(!refusal.security_alert());
}

/// HCP 5.1, 6.1.9: export is governance. A caller without the admin role, the
/// admin DID presenting a Context Client's token, and the agent are each
/// refused; nothing is exported.
#[tokio::test]
async fn hcp_6_1_9_only_the_management_client_exports() {
    let vta = vta().await;
    let doc = document(&vta, READER, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    assert_eq!(
        code(&didcomm(&vta, READER, &doc).await),
        Some("permissionDenied")
    );
    let row = denied_row(&vta, HcpEventKind::ContextExported).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );

    let (token, _) = grant(&vta, "urn:uuid:thread-export-token").await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_EXPORT_0_1,
        json!({ "accessToken": token }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &doc).await),
        Some("permissionDenied")
    );

    // The agent holds no ACL entry and export is not one of its tasks: refused
    // at the ACL.
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_EXPORT_0_1,
        json!({ "accessToken": token }),
        None,
    );
    assert_eq!(
        code(&tsp(&vta, AGENT, &doc).await),
        Some("permissionDenied")
    );
    assert!(
        !index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextExported
                && r.event.outcome == EventOutcome::Success)
    );
}

/// HCP 3.2.3 (question 56): the Management Client may govern with its token
/// as well as by its proof alone.
#[tokio::test]
async fn hcp_4_4_the_management_client_governs_with_its_token() {
    let vta = vta().await;
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-gov-mgmt").await;
    let token = management_token(&vta).await;
    for (uri, payload) in [
        (
            uris::TASK_HCP_AUDIT_READ_0_1,
            json!({ "accessToken": token }),
        ),
        (
            uris::TASK_HCP_GRANTS_REVOKE_0_1,
            json!({ "grantId": grant_id, "accessToken": token }),
        ),
    ] {
        let doc = document(&vta, ADMIN, uri, payload, None);
        let reply = didcomm(&vta, ADMIN, &doc).await;
        assert!(code(&reply).is_none(), "{uri}: {reply}");
    }
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id))
            .await
            .unwrap()
            .is_some()
    );
}

/// Questions 22, 49: a Management Client token presented by another VID —
/// the agent client — is `permissionDenied` and a security alert, and its
/// `entryId` reaches nothing.
#[tokio::test]
async fn hcp_question_49_a_management_token_from_the_agent_is_permission_denied() {
    let vta = vta().await;
    let token = management_token(&vta).await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_1,
        json!({
            "entryId": "urn:uuid:00000000-0000-4000-8000-000000000001",
            "purpose": PURPOSE,
            "accessToken": token,
        }),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::ContextRead).await;
    assert_eq!(row.event.refusal.as_deref(), Some("WrongClient"));
    assert!(row.event.security_alert);
}

// ---- the Management Client with no token (entries 0.2, question 56) ---------------

/// Keyring creates an entry and returns its `entryId`.
async fn created_entry(vta: &Vta) -> String {
    let create = document(
        vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(vta, ADMIN, &create).await;
    reply
        .pointer("/payload/entry/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("created: {reply}"))
        .to_owned()
}

/// Question 56, `hcp/entries/{get,revise,withdraw}/0.2`: Keyring, the enrolled
/// Management Client, proven by its request alone with no `accessToken`, gets
/// the person's entry by `entryId` over DIDComm (whole, `directives` null),
/// revises it as the person's write, and withdraws it; a get afterwards still
/// reads it, `deleted`. Each act is recorded with no client.
#[tokio::test]
async fn hcp_question_56_keyring_gets_revises_and_withdraws_by_entry_id_with_no_token() {
    let vta = vta().await;
    let id = created_entry(&vta).await;

    let get = |vta: &Vta| {
        document(
            vta,
            ADMIN,
            uris::TASK_HCP_ENTRIES_GET_0_2,
            json!({ "entryId": id, "purpose": PURPOSE }),
            None,
        )
    };
    let reply = didcomm(&vta, ADMIN, &get(&vta)).await;
    assert!(code(&reply).is_none(), "get: {reply}");
    assert_eq!(reply["payload"]["entry"]["id"], id.as_str());
    assert_eq!(reply["payload"]["directives"], Value::Null);

    let revise = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_REVISE_0_2,
        json!({
            "entryId": id,
            "expectedVersion": 1,
            "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            "reason": "The person changed it.",
        }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revise).await;
    assert!(code(&reply).is_none(), "revise: {reply}");
    assert_eq!(reply["payload"]["entry"]["record"]["version"], 2);
    assert_eq!(reply["payload"]["entry"]["content"]["value"], "Vegan");

    let withdraw = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_2,
        json!({ "entryId": id, "reason": "Forget it." }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &withdraw).await;
    assert!(code(&reply).is_none(), "withdraw: {reply}");
    assert_eq!(reply["payload"]["status"], "deleted");

    let reply = didcomm(&vta, ADMIN, &get(&vta)).await;
    assert!(code(&reply).is_none(), "get after withdraw: {reply}");
    assert_eq!(reply["payload"]["entry"]["record"]["status"], "deleted");

    let rows = index(&vta).await;
    for kind in [
        HcpEventKind::ContextRead,
        HcpEventKind::ContextRevised,
        HcpEventKind::ContextWithdrawn,
    ] {
        let row = rows
            .iter()
            .rev()
            .find(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Success)
            .unwrap_or_else(|| panic!("a {kind:?} row"));
        assert!(row.event.client.is_none(), "{kind:?} names no client");
        assert!(row.event.grant_id.is_none(), "{kind:?} is under no grant");
    }
}

/// Question 56: a tokenless request must name the entry by `entryId`; a `ref`
/// exists only under a grant, so naming one is `permissionDenied`.
#[tokio::test]
async fn hcp_question_56_a_tokenless_request_by_ref_is_permission_denied() {
    let vta = vta().await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_2,
        json!({ "ref": "hcp-ref-anything", "purpose": PURPOSE }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
}

/// Question 56: a tokenless 0.2 request from anyone but the enrolled
/// Management Client — here the agent, with no ACL entry, over TSP — is
/// `permissionDenied`, and reaches no entry.
#[tokio::test]
async fn hcp_question_56_a_tokenless_request_from_another_did_is_permission_denied() {
    let vta = vta().await;
    let id = created_entry(&vta).await;
    for (uri, payload) in [
        (
            uris::TASK_HCP_ENTRIES_GET_0_2,
            json!({ "entryId": id, "purpose": PURPOSE }),
        ),
        (
            uris::TASK_HCP_ENTRIES_WITHDRAW_0_2,
            json!({ "entryId": id, "reason": "Forget it." }),
        ),
    ] {
        let doc = document(&vta, AGENT, uri, payload, None);
        let reply = tsp(&vta, AGENT, &doc).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{uri}: {reply}");
    }
    let stored = vta
        .state
        .hcp
        .stores
        .entry(&vta_hcp::model::EntryId::new(&id))
        .await
        .unwrap()
        .expect("the entry");
    assert!(stored.is_active(), "a refused withdraw changes nothing");
}

/// Question 56: with a token, 0.2 is exactly 0.1 — the agent gets the entry it
/// was disclosed, by its `ref`, under its grant, with its directives list.
#[tokio::test]
async fn hcp_question_56_with_a_token_0_2_is_0_1() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-0-2-token").await;
    created_entry(&vta).await;
    let r#ref = disclosed_ref(&vta, &token).await;
    let get = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_2,
        json!({ "ref": r#ref, "purpose": PURPOSE, "accessToken": token }),
        None,
    );
    let got = tsp(&vta, AGENT, &get).await;
    assert!(code(&got).is_none(), "get: {got}");
    assert_eq!(got["payload"]["entry"]["ref"], r#ref.as_str());
    assert_eq!(got["payload"]["directives"], json!([]));
    assert!(
        got["type"]
            .as_str()
            .is_some_and(|t| t.starts_with(uris::TASK_HCP_ENTRIES_GET_0_2)),
        "answered as 0.2: {got}"
    );
}

/// Question 60, `hcp/entries/get/0.3`: Keyring, the enrolled Management Client,
/// reads its entry by `entryId` with no token and no `purpose`; the
/// `context.read` row carries no purpose. Stating one records it, unchecked.
#[tokio::test]
async fn hcp_question_60_keyring_gets_by_entry_id_without_a_purpose() {
    let vta = vta().await;
    let id = created_entry(&vta).await;

    let bare = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &bare).await;
    assert!(code(&reply).is_none(), "get with no purpose: {reply}");
    assert_eq!(reply["payload"]["entry"]["id"], id.as_str());
    assert_eq!(reply["payload"]["directives"], Value::Null);
    let retrieval = reply["payload"]["retrievalId"]
        .as_str()
        .unwrap()
        .to_string();
    let row = index(&vta)
        .await
        .into_iter()
        .find(|r| r.event.retrieval_id.as_deref() == Some(retrieval.as_str()))
        .expect("the get's context.read");
    assert!(row.event.client.is_none() && row.event.grant_id.is_none());
    assert!(
        row.event.purpose.is_none(),
        "no purpose stated, none recorded"
    );

    let stated = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id, "purpose": PURPOSE }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &stated).await;
    assert!(code(&reply).is_none(), "get with a purpose: {reply}");
    let retrieval = reply["payload"]["retrievalId"]
        .as_str()
        .unwrap()
        .to_string();
    let row = index(&vta)
        .await
        .into_iter()
        .find(|r| r.event.retrieval_id.as_deref() == Some(retrieval.as_str()))
        .expect("the get's context.read");
    assert_eq!(row.event.purpose.as_deref(), Some(PURPOSE));
}

/// Question 60: with a token, 0.3 still requires `purpose` — a token request
/// without one is `malformedRequest` — and with one it is exactly 0.1.
#[tokio::test]
async fn hcp_question_60_with_a_token_0_3_needs_a_purpose_and_is_then_0_1() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-0-3-token").await;
    created_entry(&vta).await;
    let r#ref = disclosed_ref(&vta, &token).await;

    let no_purpose = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "ref": r#ref, "accessToken": token }),
        None,
    );
    let reply = tsp(&vta, AGENT, &no_purpose).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");

    let get = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "ref": r#ref, "purpose": PURPOSE, "accessToken": token }),
        None,
    );
    let got = tsp(&vta, AGENT, &get).await;
    assert!(code(&got).is_none(), "get: {got}");
    assert_eq!(got["payload"]["entry"]["ref"], r#ref.as_str());
    assert_eq!(got["payload"]["directives"], json!([]));
    assert!(
        got["type"]
            .as_str()
            .is_some_and(|t| t.starts_with(uris::TASK_HCP_ENTRIES_GET_0_3)),
        "answered as 0.3: {got}"
    );
}

/// Question 60: a tokenless 0.3 request from anyone but the enrolled
/// Management Client is `permissionDenied`, purpose or none.
#[tokio::test]
async fn hcp_question_60_a_tokenless_0_3_request_from_another_did_is_permission_denied() {
    let vta = vta().await;
    let id = created_entry(&vta).await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id }),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
}

// ---- directives (A7) ------------------------------------------------------------

fn directive(categories: Option<&[&str]>) -> Value {
    let mut v = json!({
        "action": "share",
        "effect": "deny",
        "text": "Never pass my preferences to another agent.",
    });
    if let Some(c) = categories {
        v["categories"] = json!(c);
    }
    v
}

/// HCP 6.4, A7: Keyring, the admin DID, sets a directive with no token; the
/// agent's next query carries it (the suite's "Delivery"), and
/// `directive.set` is recorded.
#[tokio::test]
async fn hcp_6_4_the_admin_did_sets_a_directive_and_the_next_query_carries_it() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-directive").await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());

    let set = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_DIRECTIVES_SET_0_1,
        directive(Some(&["preferences"])),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &set).await;
    assert!(code(&reply).is_none(), "set: {reply}");
    let held = &reply["payload"]["directive"];
    assert_eq!(held["setBy"], "context-subject");
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::DirectiveSet
                && r.event.outcome == EventOutcome::Success)
    );

    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let answer = tsp(&vta, AGENT, &q).await;
    assert_eq!(
        answer.pointer("/payload/directives"),
        Some(&json!([held])),
        "{answer}"
    );
}

/// HCP 6.1.9, hcp.md §4.4: setting a directive is governance. A caller without
/// the admin role, and the admin DID presenting a Context Client's token, are
/// `permissionDenied` with a `directive.set` denial; nothing is stored.
#[tokio::test]
async fn hcp_6_1_9_only_the_management_client_sets_a_directive() {
    let vta = vta().await;
    let doc = document(
        &vta,
        READER,
        uris::TASK_HCP_DIRECTIVES_SET_0_1,
        directive(None),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, READER, &doc).await),
        Some("permissionDenied")
    );
    let row = denied_row(&vta, HcpEventKind::DirectiveSet).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );

    let (token, _) = grant(&vta, "urn:uuid:thread-directive-token").await;
    let mut body = directive(None);
    body["accessToken"] = json!(token);
    let doc = document(&vta, ADMIN, uris::TASK_HCP_DIRECTIVES_SET_0_1, body, None);
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &doc).await),
        Some("permissionDenied")
    );
    let rows = index(&vta).await;
    assert!(
        rows.iter()
            .any(|r| r.event.kind == HcpEventKind::DirectiveSet
                && r.event.refusal.as_deref() == Some("NotPermitted(ContextClientOnGovernance)"))
    );
    assert!(
        vta.state
            .hcp
            .stores
            .all_directives()
            .await
            .unwrap()
            .is_empty()
    );
}

// ---- the hold (A3) ------------------------------------------------------------

/// The suite's "Holding while the person decides", rules 1 and 5: a held
/// request answers a signed `trust-task-next-step` to its `issuer`, on its
/// thread, with `continuation: resubmit` and `hint.retryAfter` in whole
/// seconds — never an error — and nothing is granted.
#[tokio::test]
async fn hcp_grants_request_rule_1_a_held_request_answers_a_next_step_never_an_error() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-held";
    let reply = request_grant(&vta, thread).await;
    assert!(is_next_step(&reply), "{reply}");
    assert!(code(&reply).is_none(), "never an error: {reply}");
    assert_eq!(reply["recipient"], did(AGENT));
    assert_eq!(reply["threadId"], thread);
    assert!(reply.get("proof").is_some(), "signed like every answer");
    let payload = &reply["payload"];
    <trust_tasks_rs::specs::trust_task_next_step::v0_1::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(payload)
        .expect("a valid next step");
    assert_eq!(payload["continuation"], "resubmit");
    let expects = &payload["expects"][0];
    assert_eq!(
        expects["typeUri"].as_str(),
        Some(format!("{}#request", uris::TASK_HCP_GRANTS_REQUEST_0_1).as_str())
    );
    assert_eq!(expects["hint"]["retryAfter"], json!(5));
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());
    assert!(index(&vta).await.is_empty(), "a hold records no HCP event");
}

/// hcp.md §5.1, §5.2, decision 19: the pending `task-consent/request` is
/// pushed to the admin DID alone, signed, bound to the request's digest
/// (`taskType`, `requester`), with `parentThreadId` equal to the held
/// `threadId` and the HCP 6.1.6 items as effects of the six published kinds; a
/// resubmission while the person decides is held again and never re-rings the
/// phone.
#[tokio::test]
async fn hcp_5_2_the_consent_request_is_bound_to_the_admin_with_parent_thread_id_and_effects() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-ask";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    let asked = consent_requests(&vta, thread);
    assert_eq!(asked.len(), 1);
    let (recipient, request) = &asked[0];
    assert_eq!(recipient, &did(ADMIN));
    assert_eq!(request["recipient"], did(ADMIN));
    assert_eq!(request["parentThreadId"], thread);
    assert_eq!(request["issuer"], vta.vta_did);
    assert!(request.get("proof").is_some(), "signed by the VTA");
    let payload = &request["payload"];
    assert_eq!(payload["taskType"], uris::TASK_HCP_GRANTS_REQUEST_0_1);
    assert_eq!(payload["requester"], did(AGENT));
    assert_eq!(payload["approverSet"], hcp::HCP_APPROVER_SET);
    let kinds: Vec<&str> = payload["effects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, vta_hcp::request::EFFECT_KINDS.to_vec());
    assert!(
        payload["effects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["summary"].as_str().is_some_and(|s| !s.is_empty()))
    );
    let use_until = payload["effects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "hcpUseUntil")
        .unwrap();
    assert_eq!(use_until["detail"]["maxUseSeconds"], 3600);

    let again = request_grant(&vta, thread).await;
    assert!(is_next_step(&again), "{again}");
    assert!(consent_requests(&vta, thread).is_empty(), "never re-rung");
}

/// hcp.md §5.2, decision 10, question 52: the approval records the client's
/// registration, with the `issuer` VID as its notice VID, before the client
/// resubmits; the resubmission then gets the grant and a token both expiring
/// 4 hours later, after one `grant.issued` carrying the `task-consent`
/// modality.
#[tokio::test]
async fn hcp_question_52_the_approval_registers_the_client_and_the_resubmission_gets_the_grant() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-approve";
    let (_, decided) = hold_and_decide(&vta, thread, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    let reg = vta
        .state
        .hcp
        .stores
        .client(&vta_hcp::Vid::new(did(AGENT)))
        .await
        .unwrap()
        .expect("registered at approval");
    assert_eq!(reg.notice_vid.as_str(), did(AGENT));
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());

    let reply = request_grant(&vta, thread).await;
    let payload = &reply["payload"];
    assert!(payload["accessToken"].is_string(), "{reply}");
    assert_eq!(payload["tokenExpiresAt"], payload["grant"]["expiresAt"]);
    assert_eq!(
        payload["grant"]["client"]["name"].as_str(),
        Some(reg.name.as_str())
    );
    let expires: std::time::SystemTime =
        crate::clock::parse(payload["grant"]["expiresAt"].as_str().unwrap()).unwrap();
    let span = crate::clock::since(expires, crate::clock::now()).as_secs();
    assert!((4 * 3600 - 30..=4 * 3600).contains(&span), "{span}");
    let issued: Vec<IndexRow> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::GrantIssued)
        .collect();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].event.modality.as_deref(), Some("task-consent"));
}

/// SPEC §4.13.3 rule 2, decision 18: a decline answers the next resubmission
/// `permissionDenied`, and every later one the same; nothing is granted or
/// registered.
#[tokio::test]
async fn hcp_decision_18_a_decline_is_permission_denied_and_the_thread_never_reopens() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-decline";
    let (_, decided) = hold_and_decide(&vta, thread, "deny").await;
    assert_eq!(decided["payload"]["status"], "denied", "{decided}");
    for _ in 0..2 {
        let reply = request_grant(&vta, thread).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
        assert_eq!(
            reply.pointer("/payload/message").and_then(Value::as_str),
            Some(vta_hcp::error::PERMISSION_DENIED_MESSAGE)
        );
        let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
        assert_eq!(row.event.refusal.as_deref(), Some("NotPermitted(Declined)"));
    }
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());
    assert!(
        vta.state
            .hcp
            .stores
            .client(&vta_hcp::Vid::new(did(AGENT)))
            .await
            .unwrap()
            .is_none()
    );
}

/// The suite's rule 6, decision 18: a hold not approved within its 300 seconds
/// is denied, and the next resubmission — and every later one — gets the same
/// `permissionDenied` as a decline.
#[tokio::test]
async fn hcp_decision_18_a_timed_out_hold_is_permission_denied_like_a_decline() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-timeout";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    // Age the hold past its lifetime.
    let key = vta_hcp::model::HoldKey {
        thread_id: thread.into(),
        issuer: vta_hcp::Vid::new(did(AGENT)),
    };
    let mut hold = vta.state.hcp.stores.hold(&key).await.unwrap().unwrap();
    hold.expires_at = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
    vta.state.hcp.stores.put_hold(&hold).await.unwrap();
    for _ in 0..2 {
        let reply = request_grant(&vta, thread).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
        assert_eq!(
            reply.pointer("/payload/message").and_then(Value::as_str),
            Some(vta_hcp::error::PERMISSION_DENIED_MESSAGE)
        );
        let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
        assert_eq!(
            row.event.refusal.as_deref(),
            Some("NotPermitted(HoldExpired)")
        );
    }
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());
}

/// An audit sink that refuses while `down` is set.
#[derive(Default)]
struct Flaky {
    down: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl vta_audit::AuditSink for Flaky {
    async fn record(&self, _entry: &AuditLogEntry) -> Result<(), crate::error::AppError> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(crate::error::AppError::Internal("audit down".into()));
        }
        Ok(())
    }
}

/// The review's M1: the person's approval is spent only by a grant that is
/// issued. A resubmission that cannot issue (the audit trail is down, so
/// `grant.issued` cannot be written: `unavailable`) puts the approval back, and
/// the next resubmission collects it — the thread is not ended as lapsed.
#[tokio::test]
async fn hcp_5_2_a_failed_issue_keeps_the_persons_approval() {
    let sink = Arc::new(Flaky::default());
    let (state, _dir) = build_signing_test_app_state_with_sink(Some(sink.clone())).await;
    let vta_did = state.config.read().await.vta_did.clone().unwrap();
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    let vta = Vta {
        state,
        _dir,
        audit: Arc::new(Recording::default()),
        vta_did,
    };
    let thread = "urn:uuid:thread-flaky";
    let (_, decided) = hold_and_decide(&vta, thread, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    sink.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let reply = request_grant(&vta, thread).await;
    assert_eq!(code(&reply), Some("unavailable"), "{reply}");
    assert!(vta.state.hcp.stores.grants().await.unwrap().is_empty());
    sink.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let reply = request_grant(&vta, thread).await;
    assert!(
        reply.pointer("/payload/accessToken").is_some(),
        "the approval survived: {reply}"
    );
    assert_eq!(vta.state.hcp.stores.grants().await.unwrap().len(), 1);
}

/// Rule 3: a document on the held thread from another `issuer` is
/// `permissionDenied`, gets no next step, rings nobody, and leaves the hold as
/// it was.
#[tokio::test]
async fn hcp_grants_request_rule_3_another_issuer_on_the_held_thread_is_permission_denied() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-foreign";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    consent_requests(&vta, thread);
    let doc = document(
        &vta,
        OTHER_AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some(thread),
    );
    let reply = tsp(&vta, OTHER_AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(ForeignIssuerOnThread)")
    );
    assert!(consent_requests(&vta, thread).is_empty());
    // The held request is unaffected: it is still held for its issuer.
    assert!(is_next_step(&request_grant(&vta, thread).await));
}

/// Rule 4: a resubmission whose payload differs is `malformedRequest`.
#[tokio::test]
async fn hcp_grants_request_rule_4_a_changed_payload_is_malformed_request() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-changed";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    let mut changed = grant_request();
    changed["expiresIn"] = json!(600);
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        changed,
        Some(thread),
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
    assert!(
        row.event
            .refusal
            .as_deref()
            .unwrap()
            .starts_with("Malformed")
    );
}

/// With no `[hcp] management_client` and more than one unrestricted admin, no
/// person can be asked: the request answers `unavailable` (HCP 5.5
/// `subject-unavailable`) with a row, and once the Management Client is
/// configured the next resubmission is put to it.
#[tokio::test]
async fn hcp_5_5_a_hold_with_no_management_client_is_unavailable_until_one_is_configured() {
    let vta = vta().await;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(0xC3),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    let thread = "urn:uuid:thread-nobody";
    let reply = request_grant(&vta, thread).await;
    assert_eq!(code(&reply), Some("unavailable"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantIssued).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("ManagementClientNotConfigured { ambiguous: true }")
    );
    assert!(consent_requests(&vta, thread).is_empty());

    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    assert!(is_next_step(&request_grant(&vta, thread).await));
    assert_eq!(consent_requests(&vta, thread).len(), 1);
}

// ---- re-delivery and the notice acknowledgement ----------------------------------

/// hcp.md §5.2: a re-delivered `hcp/grants/request` (the same `id`) reaches the
/// handler again: held, it is answered with a next step again; once approved,
/// with a newly minted token for the same grant each time. The
/// duplicate-execution record holds no response for it.
#[tokio::test]
async fn hcp_5_2_a_redelivered_grant_request_gets_a_new_token_for_the_same_grant() {
    let vta = vta().await;
    let thread = "urn:uuid:thread-redelivery";
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some(thread),
    );
    assert!(is_next_step(&tsp(&vta, AGENT, &doc).await));
    assert!(
        is_next_step(&tsp(&vta, AGENT, &doc).await),
        "a held copy is held again"
    );
    let (_, request) = consent_requests(&vta, thread).remove(0);
    decide(&vta, &request, "approve").await;
    let first = tsp(&vta, AGENT, &doc).await;
    let again = tsp(&vta, AGENT, &doc).await;
    let token = |r: &Value| r.pointer("/payload/accessToken").cloned();
    let grant_id = |r: &Value| r.pointer("/payload/grant/grantId").cloned();
    assert!(token(&first).is_some(), "{first}");
    assert!(
        token(&again).is_some(),
        "the copy is answered, not absorbed: {again}"
    );
    assert_ne!(token(&first), token(&again));
    assert_eq!(grant_id(&first), grant_id(&again));
    let issued = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::GrantIssued)
        .count();
    assert_eq!(issued, 1, "no second grant.issued");
    assert!(!records_response(uris::TASK_HCP_GRANTS_REQUEST_0_1));
}

// ---- entries (A4) -----------------------------------------------------------------

/// A4: Keyring's entry appears in the agent's next query, ordered `lexical`,
/// as a `Disclosure` under a grant-scoped `ref`, and the read is recorded.
#[tokio::test]
async fn hcp_5_2_1_a_created_entry_appears_in_the_agents_next_query() {
    let vta = vta().await;
    person_writes(&vta).await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-entries").await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    let payload = &reply["payload"];
    assert_eq!(payload["minimization"]["method"], "lexical", "{reply}");
    assert_eq!(payload["directives"], json!([]));
    let entries = payload["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["content"]["value"], "Vegetarian");
    assert!(entries[0].get("id").is_none());
    let read = index(&vta)
        .await
        .into_iter()
        .find(|r| {
            r.event.kind == HcpEventKind::ContextRead && r.event.outcome == EventOutcome::Success
        })
        .expect("context.read");
    assert_eq!(
        read.event.grant_id.as_ref().map(|g| g.as_str()),
        Some(grant_id.as_str())
    );
    assert_eq!(
        read.event.refs,
        vec![entries[0]["ref"].as_str().unwrap().to_owned()]
    );
    assert!(read.event.use_until.is_some());
}

/// HCP 15.1, hcp.md §6: a `model-inferred` create is refused
/// `malformedRequest`, with a row and nothing stored.
#[tokio::test]
async fn hcp_15_1_a_model_inferred_create_is_malformed_request() {
    let vta = vta().await;
    let mut body = entry(None);
    body["assertion"] = json!({ "declarationType": "model-inferred", "confidence": "low" });
    let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");
    assert!(
        reply["payload"]["message"]
            .as_str()
            .unwrap()
            .contains("does not accept model-inferred entries")
    );
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert!(row.event.refusal.unwrap().contains("model-inferred"));
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());
}

/// HCP 4.2.6, question 7: `classification.permittedPurposes` is not a create
/// member; a create carrying it is `malformedRequest`, with a row.
#[tokio::test]
async fn hcp_4_2_6_a_create_setting_permitted_purposes_is_malformed_request() {
    let vta = vta().await;
    let mut body = entry(None);
    body["classification"]["permittedPurposes"] = json!([PURPOSE]);
    let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert!(row.event.refusal.unwrap().contains("permittedPurposes"));
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());
}

/// HCP 5.2.3: a client's create under its grant needs `write` on every
/// category it names; one it cannot write is `permissionDenied`, with a row.
#[tokio::test]
async fn hcp_5_2_3_a_client_create_outside_its_write_access_is_permission_denied() {
    let vta = vta().await;
    // A client that holds an ACL entry, so it reaches `hcp/entries/create`.
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(AGENT),
        crate::acl::Role::Reader,
        Vec::new(),
    )
    .await;
    let (token, _) = grant(&vta, "urn:uuid:thread-write").await;
    let mut body = entry(Some(&token));
    body["classification"]["categories"] = json!(["health_context"]);
    let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert_eq!(row.event.refusal.as_deref(), Some("OutsideGrant(Category)"));
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());
}

/// The suite's `hcp/entries/create`, "Repeated requests" (HCP 9.6): a
/// re-delivered document gets the original answer and no second
/// `context.created`.
#[tokio::test]
async fn hcp_9_6_a_redelivered_create_gets_the_original_answer_and_one_event() {
    let vta = vta().await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let first = didcomm(&vta, ADMIN, &doc).await;
    let again = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&first).is_none(), "{first}");
    assert_eq!(first["payload"], again["payload"], "{again}");
    assert_eq!(vta.state.hcp.stores.entries().await.unwrap().len(), 1);
    let created = index(&vta)
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::ContextCreated && r.event.outcome == EventOutcome::Success
        })
        .count();
    assert_eq!(created, 1);
}

/// The raw body `seed`'s `doc` is answered with over DIDComm.
async fn didcomm_raw(vta: &Vta, seed: u8, doc: &TrustTask<Value>) -> Vec<u8> {
    transport::with_binding(
        "didcomm",
        accept_from_proven_sender(
            &vta.state,
            &did(seed),
            &bytes(doc),
            TransportConfidentiality::EndToEnd,
        ),
    )
    .await
    .body
}

/// The text of the `"entry":` member's value in a create's raw answer, as
/// sent: balanced braces from its first `{`, strings respected.
fn raw_entry(body: &[u8]) -> String {
    let text = std::str::from_utf8(body).unwrap();
    let start = text.find("\"entry\":").expect("an entry member") + "\"entry\":".len();
    let rest = &text[start..];
    let open = rest.find('{').unwrap();
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for (i, c) in rest[open..].char_indices() {
        match (in_str, esc, c) {
            (true, true, _) => esc = false,
            (true, false, '\\') => esc = true,
            (true, false, '"') => in_str = false,
            (false, _, '"') => in_str = true,
            (false, _, '{') => depth += 1,
            (false, _, '}') => {
                depth -= 1;
                if depth == 0 {
                    return rest[open..=open + i].to_owned();
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced entry");
}

/// trust-tasks-tf #1421 (a whole `Entry` lost on a typed JSON round trip):
/// the duplicate-execution record keeps a create's answer as the JSON it
/// sent and replays it, never read back through the generated response type.
/// A re-delivered create is answered with a byte-identical `Entry`, carrying
/// the person's own `subject.id` (HCP 3.4), not the junk one it was sent.
#[tokio::test]
async fn hcp_9_6_a_redelivered_create_replays_a_byte_identical_entry() {
    let vta = vta().await;
    let mut body = entry(None);
    body["subject"]["id"] = json!("urn:x:junk-the-provider-ignores");
    let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let first = didcomm_raw(&vta, ADMIN, &doc).await;
    let again = didcomm_raw(&vta, ADMIN, &doc).await;
    let entry = raw_entry(&first);
    assert_eq!(entry, raw_entry(&again), "the replayed Entry differs");
    let parsed: Value = serde_json::from_str(&entry).unwrap();
    assert!(
        parsed["id"].is_string() && parsed["record"]["version"] == 1,
        "{entry}"
    );
    let person = parsed["subject"]["id"].as_str().unwrap();
    assert!(person.starts_with("urn:vti:hcp:subject:"), "{entry}");
    assert_eq!(
        parsed["record"]["provenance"]["assertedBy"]["id"].as_str(),
        Some(person)
    );
    assert!(!entry.contains("junk"), "{entry}");
    // The whole signed answer is replayed as sent, byte for byte.
    assert_eq!(first, again);
}

// ---- the governance reads (A6) --------------------------------------------------

/// HCP 8.3, 8.6, 6.1.9: a Context Client never reads the log or the summary —
/// with no ACL entry it is refused at the ACL, before any HCP code; with one
/// and its grant's token it is still not the Management Client, refused with
/// the spine's `task.refused` row. Neither leaves an `hcp.*` event.
#[tokio::test]
async fn hcp_8_3_a_context_client_is_refused_the_audit_log_and_the_summary() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-reads").await;
    let before = index(&vta).await.len();
    for uri in [
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ] {
        let doc = document(&vta, AGENT, uri, json!({}), None);
        let reply = tsp(&vta, AGENT, &doc).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{uri}: {reply}");
        // Refused by `resolve_trust_task_sender`, outside the context-client
        // hook: no HCP code ran. A sender without standing is refused through
        // `refuse_without_standing`, charged to the unauthenticated budget and
        // logged, never written to the trail, so a stranger cannot fill it
        // (as `hcp_4_3_a_task_outside_the_hook_*`).
        assert_eq!(index(&vta).await.len(), before, "{uri}: no HCP decision");
    }
    // The client again, now holding an ACL entry and presenting its token.
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(AGENT),
        crate::acl::Role::Reader,
        Vec::new(),
    )
    .await;
    for uri in [
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ] {
        vta.audit.0.lock().unwrap().clear();
        let doc = document(&vta, AGENT, uri, json!({ "accessToken": token }), None);
        let reply = tsp(&vta, AGENT, &doc).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{uri}: {reply}");
        let rows = vta.audit.0.lock().unwrap().clone();
        let row = rows
            .iter()
            .find(|r| r.action == "task.refused")
            .unwrap_or_else(|| panic!("{uri}: a task.refused row: {rows:?}"));
        assert_eq!(row.resource.as_deref(), Some(uri));
        // A Context Client's token on a governance task (HCP 6.1.9).
        assert_eq!(
            row.detail.as_deref(),
            Some("NotPermitted(ContextClientOnGovernance)")
        );
    }
    assert_eq!(index(&vta).await.len(), before, "no hcp.* event for a read");
}

/// HCP 8.3, 8.6, 6.2.4: the Management Client reads the log and the summary,
/// which carries the notice state once the client acknowledges; each read is
/// itself audited (VTI-AUD-006) and appends no HCP event.
#[tokio::test]
async fn hcp_8_6_the_management_client_reads_the_log_and_the_summary_with_the_notice_state() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-summary").await;
    let summary_doc = || {
        document(
            &vta,
            ADMIN,
            uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
            json!({}),
            None,
        )
    };
    let pending = didcomm(&vta, ADMIN, &summary_doc()).await;
    assert!(code(&pending).is_none(), "{pending}");
    assert_eq!(pending["payload"]["clients"][0]["notification"], "none");
    assert_eq!(
        pending["payload"]["clients"][0]["client"]["id"],
        did(AGENT).as_str()
    );
    assert_eq!(
        pending["payload"]["clients"][0]["grants"][0]["status"],
        "revoked"
    );

    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1);
    answer_notice(&vta, AGENT, &notice, &ack, json!({})).await;
    let delivered = didcomm(&vta, ADMIN, &summary_doc()).await;
    assert_eq!(
        delivered["payload"]["clients"][0]["notification"],
        "delivered"
    );

    let before = index(&vta).await.len();
    vta.audit.0.lock().unwrap().clear();
    let log = didcomm(
        &vta,
        ADMIN,
        &document(&vta, ADMIN, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None),
    )
    .await;
    let types: Vec<&str> = log["payload"]["events"]
        .as_array()
        .unwrap_or_else(|| panic!("{log}"))
        .iter()
        .map(|e| e["eventType"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "context.created",
            "grant.issued",
            "context.read",
            "grant.revoked",
            "revocation.notified"
        ]
    );
    assert!(log["payload"].get("nextCursor").is_none());
    assert_eq!(
        index(&vta).await.len(),
        before,
        "reading appends no HCP event"
    );
    let rows = vta.audit.0.lock().unwrap().clone();
    assert!(
        rows.iter().any(|r| r.action == "audit.read"
            && r.actor == did(ADMIN)
            && r.resource.as_deref() == Some(uris::TASK_HCP_AUDIT_READ_0_1)),
        "the read is audited: {rows:?}"
    );
}

/// HCP 9.5: a cursor the provider did not issue is `malformedRequest`, with
/// the spine's `task.refused` row (the read has no HCP event).
#[tokio::test]
async fn hcp_9_5_a_cursor_the_provider_did_not_issue_is_malformed_request() {
    let vta = vta().await;
    for uri in [
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ] {
        vta.audit.0.lock().unwrap().clear();
        let doc = document(
            &vta,
            ADMIN,
            uri,
            json!({ "cursor": "0123456789abcdef0123456789abcdef" }),
            None,
        );
        let reply = didcomm(&vta, ADMIN, &doc).await;
        assert_eq!(code(&reply), Some("malformedRequest"), "{uri}: {reply}");
        let rows = vta.audit.0.lock().unwrap().clone();
        let row = rows
            .iter()
            .find(|r| r.action == "task.refused")
            .unwrap_or_else(|| panic!("{uri}: {rows:?}"));
        assert!(row.detail.as_deref().unwrap().contains("cursor"));
    }
}

/// VTI-AUD-003, HCP 6.2.1: with the audit trail down, `hcp/entries/create` is
/// refused `unavailable` and stores nothing, and `hcp/grants/revoke` still
/// takes effect.
#[tokio::test]
async fn vti_aud_003_a_dead_trail_refuses_a_create_and_never_a_revoke() {
    let sink = Arc::new(Flaky::default());
    let (state, _dir) = build_signing_test_app_state_with_sink(Some(sink.clone())).await;
    let vta_did = state.config.read().await.vta_did.clone().unwrap();
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    let vta = Vta {
        state,
        _dir,
        audit: Arc::new(Recording::default()),
        vta_did,
    };
    vta.state
        .hcp
        .stores
        .put_context_sources(&default_sources())
        .await
        .unwrap();
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-dead-trail").await;
    sink.down.store(true, std::sync::atomic::Ordering::SeqCst);

    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &create).await;
    assert_eq!(code(&reply), Some("unavailable"), "{reply}");
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());

    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revoke).await;
    assert!(code(&reply).is_none(), "revoked: {reply}");
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id))
            .await
            .unwrap()
            .is_some()
    );
}

// ---- revocation and the notice (A5) ------------------------------------------------

/// Keyring writes an entry the agent's grant reads (`preferences`).
async fn person_writes(vta: &Vta) {
    let create = document(
        vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(vta, ADMIN, &create).await;
    assert!(code(&reply).is_none(), "created: {reply}");
}

/// Keyring writes an entry, and the agent is granted and queries, so it holds
/// an entry disclosed under the grant; Keyring revokes it. The revoke's reply
/// and the notice pushed.
async fn granted_queried_revoked(vta: &Vta, thread: &str) -> (String, Value, Value) {
    person_writes(vta).await;
    let (token, grant_id) = grant(vta, thread).await;
    let q = document(
        vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let answered = tsp(vta, AGENT, &q).await;
    assert_eq!(
        answered
            .pointer("/payload/entries")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1),
        "{answered}"
    );
    crate::messaging::push::take_pushes(&vta.state);
    let revoke = document(
        vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(vta, ADMIN, &revoke).await;
    let notices: Vec<_> = crate::messaging::push::take_pushes(&vta.state)
        .into_iter()
        .filter(|p| p.body["type"] == uris::TASK_HCP_GRANTS_REVOKED_0_1)
        .collect();
    assert_eq!(notices.len(), 1, "one notice: {reply}");
    assert_eq!(notices[0].recipient_did, did(AGENT));
    (grant_id, reply, notices[0].body.clone())
}

/// A client's document on the notice's thread, from `seed`, over TSP.
async fn answer_notice(
    vta: &Vta,
    seed: u8,
    notice: &Value,
    type_uri: &str,
    payload: Value,
) -> Vec<u8> {
    let doc = signed_answer(vta, seed, notice, type_uri, payload);
    receive_from(vta, seed, &serde_json::to_value(&doc).unwrap()).await
}

/// A document on the notice's thread, issued and signed by `seed`.
fn signed_answer(
    vta: &Vta,
    seed: u8,
    notice: &Value,
    type_uri: &str,
    payload: Value,
) -> TrustTask<Value> {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        type_uri.parse().unwrap(),
        payload,
    );
    doc.issuer = Some(did(seed));
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    doc.thread_id = notice["threadId"].as_str().map(str::to_owned);
    sign_as_for(seed, "authentication", &mut doc);
    doc
}

/// `doc` arriving over TSP from `seed`.
async fn receive_from(vta: &Vta, seed: u8, doc: &Value) -> Vec<u8> {
    transport::with_binding(
        "tsp",
        accept_from_proven_sender(
            &vta.state,
            &did(seed),
            &serde_json::to_vec(doc).unwrap(),
            TransportConfidentiality::EndToEnd,
        ),
    )
    .await
    .body
}

/// The error `payload` on the notice's thread, arriving from `seed`, in each
/// form that does not count as `seed`'s word to this VTA: no proof, `null` for
/// one, changed after it was signed, signed by `other`, and signed for another
/// recipient.
fn unproven_errors(
    vta: &Vta,
    seed: u8,
    other: u8,
    notice: &Value,
    payload: &Value,
) -> Vec<(&'static str, Value)> {
    const ERROR: &str = "https://trusttasks.org/spec/trust-task-error/0.5";
    let signed =
        |by| serde_json::to_value(signed_answer(vta, by, notice, ERROR, payload.clone())).unwrap();
    let mut unsigned = signed(seed);
    unsigned.as_object_mut().unwrap().remove("proof");
    let mut null = signed(seed);
    null["proof"] = Value::Null;
    let mut changed = signed(seed);
    changed["payload"]["message"] = json!("another reason");
    let mut in_anothers_name = signed(other);
    in_anothers_name["issuer"] = json!(did(seed));
    let mut for_another = signed_answer(vta, seed, notice, ERROR, payload.clone());
    for_another.proof = None;
    for_another.recipient = Some(did(other));
    sign_as_for(seed, "authentication", &mut for_another);
    let for_another = serde_json::to_value(for_another).unwrap();
    vec![
        ("no proof", unsigned),
        ("a null proof", null),
        ("changed after signing", changed),
        ("another's document", signed(other)),
        ("another's signature", in_anothers_name),
        ("for another recipient", for_another),
    ]
}

fn notice_id(notice: &Value) -> vta_hcp::model::NoticeId {
    vta_hcp::model::NoticeId::new(notice["payload"]["noticeId"].as_str().unwrap())
}

async fn notice_state(vta: &Vta, notice: &Value) -> vta_hcp::model::NoticeState {
    vta.state
        .hcp
        .stores
        .notice(&notice_id(notice))
        .await
        .unwrap()
        .unwrap()
        .state
}

/// hcp.md §8, the suite's "Delivery rules carried from HCP": a revoke of a
/// grant whose client holds a disclosed entry pushes one signed
/// `hcp/grants/revoked` to the client's registered VID, its `threadId` the
/// `noticeId`, and the notice stays pending until the client answers.
#[tokio::test]
async fn hcp_6_2_3_a_revoke_pushes_a_signed_notice_threaded_on_its_notice_id() {
    let vta = vta().await;
    let (grant_id, reply, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-notice").await;
    assert!(code(&reply).is_none(), "revoked: {reply}");
    assert_eq!(notice["threadId"], notice["payload"]["noticeId"]);
    assert_eq!(notice["payload"]["grantId"], grant_id);
    assert_eq!(notice["issuer"], vta.vta_did);
    assert!(notice.get("proof").is_some(), "signed");
    <vti_specs::hcp::grants::revoked::v0_1::Payload as trust_tasks_rs::validate::ValidatedPayload>::validate_value(
        &notice["payload"],
    )
    .expect("a valid notice");
    assert!(matches!(
        notice_state(&vta, &notice).await,
        vta_hcp::model::NoticeState::Pending { attempts: 1 }
    ));
    assert!(hcp::notice_still_owed(&vta.state, &notice).await);
}

/// hcp.md §8: the client's acknowledgement — from a sender with no ACL entry —
/// ends the notice `delivered`, records `revocation.notified` once and stops
/// the retries; one from another VID is ignored. Answered with nothing.
#[tokio::test]
async fn hcp_6_2_3_the_clients_acknowledgement_stops_the_retries_and_is_recorded() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-ack").await;
    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1);
    let body = answer_notice(&vta, OTHER_AGENT, &notice, &ack, json!({})).await;
    assert!(body.is_empty());
    assert!(
        hcp::notice_still_owed(&vta.state, &notice).await,
        "a stranger's acknowledgement counts for nothing"
    );
    for _ in 0..2 {
        let body = answer_notice(&vta, AGENT, &notice, &ack, json!({})).await;
        assert!(body.is_empty(), "{}", String::from_utf8_lossy(&body));
    }
    assert!(matches!(
        notice_state(&vta, &notice).await,
        vta_hcp::model::NoticeState::Delivered { .. }
    ));
    assert!(
        !hcp::notice_still_owed(&vta.state, &notice).await,
        "the retries stop"
    );
    let notified: Vec<IndexRow> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .collect();
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Delivered);
    assert_eq!(
        notified[0].event.notice_id.as_ref(),
        Some(&notice_id(&notice))
    );
}

/// `hcp/grants/revoked`, "Errors": the client's non-retryable error on the
/// notice's thread abandons delivery (`revocation.notified`, `abandoned`); a
/// retryable `unavailable` leaves it to be retried.
#[tokio::test]
async fn hcp_6_2_4_a_clients_non_retryable_error_abandons_the_notice() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-refused").await;
    let error_type = "https://trusttasks.org/spec/trust-task-error/0.5";
    answer_notice(
        &vta,
        AGENT,
        &notice,
        error_type,
        json!({ "code": "unavailable", "message": "busy", "retryable": true }),
    )
    .await;
    assert!(hcp::notice_still_owed(&vta.state, &notice).await, "retried");
    let refusal = json!({ "code": "permissionDenied", "message": "no", "retryable": false });
    // An error the client did not sign ends nothing: the notice stays owed.
    for (what, error) in unproven_errors(&vta, AGENT, OTHER_AGENT, &notice, &refusal) {
        assert!(
            receive_from(&vta, AGENT, &error).await.is_empty(),
            "an error is not answered: {what}"
        );
        assert!(
            matches!(
                notice_state(&vta, &notice).await,
                vta_hcp::model::NoticeState::Pending { .. }
            ),
            "{what}"
        );
        assert!(hcp::notice_still_owed(&vta.state, &notice).await, "{what}");
    }
    answer_notice(&vta, AGENT, &notice, error_type, refusal).await;
    assert!(matches!(
        notice_state(&vta, &notice).await,
        vta_hcp::model::NoticeState::Abandoned { .. }
    ));
    assert!(!hcp::notice_still_owed(&vta.state, &notice).await);
    let row = index(&vta)
        .await
        .into_iter()
        .find(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .expect("revocation.notified");
    assert_eq!(row.event.outcome, EventOutcome::Abandoned);
}

/// A notice whose only answer is an error without a proof is not sent for
/// ever: it is abandoned 24 hours after its first attempt, as one never
/// answered is.
#[tokio::test]
async fn hcp_6_2_4_a_notice_answered_only_by_an_unsigned_error_ends_after_24_hours() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-unsigned-only").await;
    let refusal = json!({ "code": "permissionDenied", "message": "no", "retryable": false });
    let (_, unsigned) = unproven_errors(&vta, AGENT, OTHER_AGENT, &notice, &refusal).remove(0);
    receive_from(&vta, AGENT, &unsigned).await;
    assert!(hcp::notice_still_owed(&vta.state, &notice).await);
    first_attempt_ago(
        &vta,
        &notice,
        std::time::Duration::from_secs(24 * 60 * 60 + 1),
    )
    .await;
    assert!(!hcp::notice_still_owed(&vta.state, &notice).await);
    hcp::expire_notices(&vta.state).await;
    assert!(matches!(
        notice_state(&vta, &notice).await,
        vta_hcp::model::NoticeState::Abandoned { .. }
    ));
}

/// Move a notice's first attempt `by` into the past, as if that long ago.
async fn first_attempt_ago(vta: &Vta, notice: &Value, by: std::time::Duration) {
    let stores = &vta.state.hcp.stores;
    let mut record = stores.notice(&notice_id(notice)).await.unwrap().unwrap();
    record.first_attempt_at -= by;
    stores.put_notice(&record).await.unwrap();
}

/// The `hcp/grants/revoked` documents pushed since the last look.
fn pushed_notices(vta: &Vta) -> Vec<Value> {
    crate::messaging::push::take_pushes(&vta.state)
        .into_iter()
        .filter(|p| p.body["type"] == uris::TASK_HCP_GRANTS_REVOKED_0_1)
        .map(|p| p.body)
        .collect()
}

/// Review L5: the revoke's first attempt cannot be queued (this VTA has no
/// messaging session, so no transport takes it) and no push carries the
/// notice. The push sweep queues it again through the same engine, as a fresh
/// signed attempt on the same thread, and the client's acknowledgement of that
/// attempt ends it `delivered`; nothing is queued after.
#[tokio::test]
async fn hcp_6_2_3_a_notice_whose_first_attempt_was_not_queued_is_queued_again_and_acknowledged() {
    let vta = vta().await;
    let (_, _, first) = granted_queried_revoked(&vta, "urn:uuid:thread-requeue").await;
    assert!(
        vti_common::trust_task_push::unsettled_threads(&vta.state.trust_task_pushes_ks)
            .await
            .unwrap()
            .is_empty(),
        "the first attempt was never queued"
    );
    hcp::requeue_notices(&vta.state).await;
    assert!(
        pushed_notices(&vta).is_empty(),
        "not while the revoke's own attempt may still be queueing"
    );

    first_attempt_ago(&vta, &first, std::time::Duration::from_mins(5)).await;
    hcp::requeue_notices(&vta.state).await;
    let again = pushed_notices(&vta);
    assert_eq!(again.len(), 1, "queued again");
    let again = &again[0];
    assert_ne!(again["id"], first["id"], "a fresh attempt");
    assert_eq!(again["threadId"], first["threadId"]);
    assert_eq!(again["payload"], first["payload"]);
    assert_eq!(again["recipient"], did(AGENT));
    assert!(again.get("proof").is_some(), "signed");
    assert!(matches!(
        notice_state(&vta, &first).await,
        vta_hcp::model::NoticeState::Pending { attempts: 2 }
    ));

    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1);
    assert!(
        answer_notice(&vta, AGENT, again, &ack, json!({}))
            .await
            .is_empty()
    );
    assert!(matches!(
        notice_state(&vta, &first).await,
        vta_hcp::model::NoticeState::Delivered { .. }
    ));
    hcp::requeue_notices(&vta.state).await;
    assert!(
        pushed_notices(&vta).is_empty(),
        "nothing after the acknowledgement"
    );
    let notified: Vec<IndexRow> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .collect();
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Delivered);
}

/// Review L5, HCP 6.2.4: a notice never queued and never acknowledged is
/// abandoned 24 hours after its first attempt, as before, and is not queued
/// again after them.
#[tokio::test]
async fn hcp_6_2_4_a_notice_never_queued_is_abandoned_after_24_hours() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-requeue-24h").await;
    first_attempt_ago(&vta, &notice, std::time::Duration::from_hours(24)).await;
    crate::messaging::push::sweep(&vta.state).await.unwrap();
    assert!(pushed_notices(&vta).is_empty(), "nothing after 24 hours");
    assert!(matches!(
        notice_state(&vta, &notice).await,
        vta_hcp::model::NoticeState::Abandoned { .. }
    ));
    let notified: Vec<IndexRow> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .collect();
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Abandoned);
}

/// `hcp/grants/revoked`, "When a notice is sent": a client holding no entry
/// disclosed under the grant is not told.
#[tokio::test]
async fn hcp_6_2_3_a_client_holding_no_disclosed_entry_is_not_notified() {
    let vta = vta().await;
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-quiet").await;
    crate::messaging::push::take_pushes(&vta.state);
    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &revoke).await).is_none());
    assert!(
        crate::messaging::push::take_pushes(&vta.state)
            .iter()
            .all(|p| p.body["type"] != uris::TASK_HCP_GRANTS_REVOKED_0_1)
    );
    assert!(vta.state.hcp.stores.notices().await.unwrap().is_empty());
}

/// Question 15: a repeat revoke succeeds with no second event or notice; an
/// unknown `grantId` is `permissionDenied` with a row.
#[tokio::test]
async fn hcp_question_15_a_repeat_revoke_succeeds_quietly_and_an_unknown_grant_is_denied() {
    let vta = vta().await;
    let (grant_id, _, _) = granted_queried_revoked(&vta, "urn:uuid:thread-repeat").await;
    let again = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &again).await).is_none());
    assert!(
        crate::messaging::push::take_pushes(&vta.state)
            .iter()
            .all(|p| p.body["type"] != uris::TASK_HCP_GRANTS_REVOKED_0_1),
        "no second notice"
    );
    let revoked = index(&vta)
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::GrantRevoked && r.event.outcome == EventOutcome::Success
        })
        .count();
    assert_eq!(revoked, 1, "no second event");

    let unknown = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": "urn:uuid:00000000-0000-4000-8000-0000000000ff" }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &unknown).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let row = denied_row(&vta, HcpEventKind::GrantRevoked).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(UnknownGrant)")
    );
}

/// HCP 6.2.1, decision 8, VTI-TRN-029's recorded divergence: the person's
/// revoke succeeds with the Management Client's operation budget exhausted,
/// which refuses every other task it sends.
#[tokio::test]
async fn hcp_6_2_1_a_revoke_succeeds_under_an_exhausted_operation_budget() {
    let mut vta = vta().await;
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-budget").await;
    let mut server = vta_config::ServerConfig::default();
    server.operation_rate_limit_per_subject_per_sec = Some(1);
    vta.state.operation_budget =
        std::sync::Arc::new(super::super::operation_budget::OperationBudget::with_clock(
            &server,
            super::super::operation_budget::BudgetClock::manual(),
        ));
    let mut exhausted = false;
    for _ in 0..50 {
        let read = document(&vta, ADMIN, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None);
        if code(&didcomm(&vta, ADMIN, &read).await) == Some("unavailable") {
            exhausted = true;
            break;
        }
    }
    assert!(exhausted, "the budget refuses the admin's other tasks");
    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revoke).await;
    assert!(
        code(&reply).is_none(),
        "revoked under an exhausted budget: {reply}"
    );
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id))
            .await
            .unwrap()
            .is_some()
    );
}

/// The suite's question 62 (trust-tasks-tf #1481), `hcp/grants/relinquish`
/// 0.1 Errors: with the budget for senders without standing spent, a
/// relinquishment whose token verifies still succeeds (budgeted per grant),
/// while one with an unknown token is charged to that budget and dropped.
#[tokio::test]
async fn hcp_q62_a_relinquish_is_never_charged_to_the_shared_unauthenticated_budget() {
    let mut vta = vta().await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-relinquish-budget").await;
    let mut server = vta_config::ServerConfig::default();
    server.operation_rate_limit_unauthenticated_per_sec = Some(1);
    vta.state.operation_budget =
        std::sync::Arc::new(super::super::operation_budget::OperationBudget::with_clock(
            &server,
            super::super::operation_budget::BudgetClock::manual(),
        ));
    let bogus = || {
        document(
            &vta,
            AGENT,
            uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
            json!({ "grantId": grant_id, "accessToken": "not-a-minted-token" }),
            None,
        )
    };
    let mut exhausted = false;
    for _ in 0..50 {
        if tsp(&vta, AGENT, &bogus()).await == Value::Null {
            exhausted = true;
            break;
        }
    }
    assert!(
        exhausted,
        "an unverified relinquishment spends the shared budget"
    );
    let relinquish = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
        json!({ "grantId": grant_id, "accessToken": token }),
        None,
    );
    let reply = tsp(&vta, AGENT, &relinquish).await;
    assert!(
        reply != Value::Null && code(&reply).is_none(),
        "relinquished with the shared budget spent: {reply}"
    );
    assert!(
        vta.state
            .hcp
            .stores
            .tombstone(&vta_hcp::model::GrantId::new(grant_id))
            .await
            .unwrap()
            .is_some()
    );
}

/// HCP 6.2.3, decision 8: no operator rule can condition a revoke. With
/// enforcement on and a consent rule naming both, `hcp/audit/read` is held by
/// the gate while `hcp/grants/revoke` goes through.
#[tokio::test]
async fn hcp_6_2_3_an_operator_policy_cannot_gate_a_revoke() {
    let vta = vta().await;
    let (_, grant_id) = grant(&vta, "urn:uuid:thread-policy").await;
    vta.state.config.write().await.policy.enforcement = true;
    crate::policy::seed_declarative_approvals(
        &vta.state.policy_ks,
        &[
            vta_sdk::approvals::ApprovalRule::consent(uris::TASK_HCP_GRANTS_REVOKE_0_1, "ops"),
            vta_sdk::approvals::ApprovalRule::consent(uris::TASK_HCP_AUDIT_READ_0_1, "ops"),
        ],
        &std::collections::HashMap::from([(
            "ops".to_string(),
            vec!["did:key:zApprover".to_string()],
        )]),
        &vta_sdk::tt_time::now_rfc3339_offset(),
    )
    .await
    .unwrap();
    let read = document(&vta, ADMIN, uris::TASK_HCP_AUDIT_READ_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &read).await;
    assert!(
        code(&reply).is_some(),
        "the gate holds an ungated task: {reply}"
    );
    let revoke = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revoke).await;
    assert!(code(&reply).is_none(), "never gated: {reply}");
}

/// The census of the code-level exemption (hcp.md §8, decision 8): exactly the
/// person's HCP revocation is unconditioned, and it is a governance task only
/// the Management Client reaches — never one the context-client hook admits.
#[test]
fn hcp_decision_8_unconditioned_census() {
    let unconditioned: Vec<&str> = dispatched_uris()
        .into_iter()
        .filter(|u| is_unconditioned(u))
        .collect();
    let both = [
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
    ];
    let mut sorted = unconditioned.clone();
    sorted.sort_unstable();
    let mut expected = both.to_vec();
    expected.sort_unstable();
    assert_eq!(sorted, expected);
    assert_eq!(UNCONDITIONED_URIS, &both);
    // The person's revoke comes only from the admin; a relinquishment only
    // from the agent, which has no standing, so the budget for senders
    // without standing still bounds it (`operation_budget`).
    assert!(!hcp::is_context_client_task(
        uris::TASK_HCP_GRANTS_REVOKE_0_1
    ));
    assert!(hcp::is_context_client_task(
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1
    ));
    for u in UNCONDITIONED_URIS {
        assert!(!is_public_task(u));
    }
}

// ---- the token-retention census ----------------------------------------------------

/// A `MakeWriter` that keeps everything written.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

async fn holds(ks: &crate::store::KeyspaceHandle, needle: &[u8]) -> bool {
    ks.prefix_iter_raw("")
        .await
        .unwrap()
        .iter()
        .any(|(k, v)| contains(k.as_ref(), needle) || contains(v.as_ref(), needle))
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// hcp.md §3, "Retained copies": **no access token is retained** — not in the
/// accepted-document store (the duplicate-execution record), not in the
/// idempotency cache, not in the audit trail, and not in a log line — after a
/// grant, its re-delivery, a resubmission, a query, a malformed query and a
/// create under the token, each keyed where a client would key it.
///
/// Also holds the static half: every served task whose response carries a
/// token is kept out of the duplicate-execution record, is never `Keyed` (a
/// keyed task's response is cached), and has its payload kept out of the
/// schema-error log.
#[tokio::test]
async fn hcp_token_census() {
    // The static half.
    for uri in dispatched_uris()
        .into_iter()
        .filter(|u| u.starts_with("https://trusttasks.org/spec/hcp/"))
    {
        // Every task whose request or response has an `accessToken` member
        // is kept out of the schema-error log; the chunked transfer tasks
        // after initiation carry none (a transfer holds its authority, never a
        // token).
        let has_token = |suffix: &str| {
            vti_specs::schema_index::schema_for(&format!("{uri}{suffix}"))
                .is_some_and(|s| s.contains("\"accessToken\""))
        };
        assert_eq!(
            carries_token(uri),
            has_token("") || has_token("#response"),
            "{uri}: carries_token disagrees with its schema"
        );
        let response_token = vti_specs::schema_index::schema_for(&format!("{uri}#response"))
            .is_some_and(|s| s.contains("\"accessToken\""));
        if response_token {
            assert!(!records_response(uri), "{uri}: response recorded");
            assert!(reissued_on_redelivery(uri), "{uri}: redelivery absorbed");
            assert!(
                !vta_sdk::retry_safety::retry_safety(uri)
                    .expect("classified")
                    .needs_key(),
                "{uri}: a keyed task's response is cached"
            );
        }
    }

    // The dynamic half, with every log line captured.
    let log = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(log.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let vta = vta().await;
    let thread = "urn:uuid:thread-census";
    let mut request = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some(thread),
    );
    request
        .extra
        .insert("idempotencyKey".into(), json!("census-request"));
    sign_as_for(AGENT, "authentication", &mut request);
    assert!(is_next_step(&tsp(&vta, AGENT, &request).await));
    let (_, ask) = consent_requests(&vta, thread).remove(0);
    decide(&vta, &ask, "approve").await;
    let first = tsp(&vta, AGENT, &request).await;
    let again = tsp(&vta, AGENT, &request).await;
    let resubmitted = tsp(
        &vta,
        AGENT,
        &document(
            &vta,
            AGENT,
            uris::TASK_HCP_GRANTS_REQUEST_0_1,
            grant_request(),
            Some(thread),
        ),
    )
    .await;
    let mut tokens: Vec<String> = [&first, &again, &resubmitted]
        .iter()
        .map(|r| {
            r.pointer("/payload/accessToken")
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("a token: {r}"))
                .to_owned()
        })
        .collect();
    tokens.dedup();
    assert_eq!(tokens.len(), 3, "three distinct tokens");

    for token in &tokens {
        let q = document(
            &vta,
            AGENT,
            uris::TASK_HCP_ENTRIES_QUERY_0_1,
            query(token),
            None,
        );
        assert!(
            tsp(&vta, AGENT, &q)
                .await
                .pointer("/payload/entries")
                .is_some()
        );
    }
    // A schema-invalid query: its error must not quote the token.
    let mut bad = query(&tokens[0]);
    bad["unexpected"] = json!(true);
    let bad = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_QUERY_0_1, bad, None);
    assert_eq!(
        code(&tsp(&vta, AGENT, &bad).await),
        Some("malformedRequest")
    );
    // A keyed create under the token, from an ACL holder that is the grant's
    // client is not possible in V0 (the agent has no entry); the admin's keyed
    // create still exercises the idempotency record beside the token-carrying
    // requests above.
    let mut create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    create
        .extra
        .insert("idempotencyKey".into(), json!("census-create"));
    sign_as_for(ADMIN, "authentication", &mut create);
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());

    drop(_guard);
    let logged = log.0.lock().unwrap().clone();
    assert!(
        !logged.is_empty(),
        "the log capture is broken, not the code"
    );
    let rows = vta.audit.0.lock().unwrap().clone();
    assert!(!rows.is_empty(), "the audit capture is broken");
    for token in &tokens {
        let t = token.as_bytes();
        assert!(
            !holds(&vta.state.accepted_ids_ks, t).await,
            "the accepted-document store holds a token"
        );
        assert!(
            !holds(&vta.state.idempotency_ks, t).await,
            "the idempotency cache holds a token"
        );
        assert!(
            !holds(&vta.state.audit_ks, t).await,
            "the audit keyspace holds a token"
        );
        assert!(
            !holds(vta.state.hcp.stores.audit_index(), t).await,
            "the HCP read index holds a token"
        );
        assert!(
            rows.iter()
                .all(|r| !format!("{r:?}").contains(token.as_str())),
            "an audit row holds a token"
        );
        assert!(!contains(&logged, t), "a log line holds a token");
    }
    // The request was recorded (the claim stands), by digest only.
    assert!(holds(&vta.state.accepted_ids_ks, request.id.as_bytes()).await);

    // The redaction census (H0): every keyspace the VTA opens, not only the
    // ones above, and every form a token takes — its plaintext, the octets it
    // encodes, and its SHA-256 (raw and hex). The hash is stored in exactly one
    // place, `hcp_tokens`, where the per-request check looks it up; it appears
    // nowhere else: no other keyspace, no audit row, no log line.
    let mut scanned = 0;
    for token in &tokens {
        let hash = vta_hcp::AccessToken::presented(token).hash();
        let hash_hex = hash.to_hex();
        let raw = base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, token)
            .expect("a token is base64url");
        let forms: [(&str, &[u8]); 4] = [
            ("token", token.as_bytes()),
            ("token octets", &raw),
            ("token hash", hash.as_bytes()),
            ("token hash (hex)", hash_hex.as_bytes()),
        ];
        for name in vta_keyspaces::ALL {
            let ks = vta.state.store.keyspace(name).unwrap();
            for (form, needle) in forms {
                let found = holds(&ks, needle).await;
                let allowed = *name == vta_keyspaces::HCP_TOKENS && form == "token hash (hex)";
                assert!(
                    !found || allowed,
                    "`{name}` holds the {form}: only `hcp_tokens` may hold a token, and only as its hash"
                );
            }
            scanned += 1;
        }
        assert!(
            holds(
                &vta.state.store.keyspace(vta_keyspaces::HCP_TOKENS).unwrap(),
                hash_hex.as_bytes()
            )
            .await,
            "the scan finds the hash where it is kept: the census can see"
        );
        let derived: [(&str, &[u8]); 2] = [
            ("token hash", hash.as_bytes()),
            ("token hash (hex)", hash_hex.as_bytes()),
        ];
        for (form, needle) in derived {
            assert!(!contains(&logged, needle), "a log line holds the {form}");
            assert!(
                rows.iter()
                    .all(|r| !contains(format!("{r:?}").as_bytes(), needle)),
                "an audit row holds the {form}"
            );
        }
    }
    assert_eq!(scanned, tokens.len() * vta_keyspaces::ALL.len());
}

/// A VTA whose DID is set up after boot (deferred setup, `vta_did` patched at
/// run time) names the DID it has now as the HCP provider, not the value the
/// policy was built with at boot (`recordedByProvider`, the audit provider).
#[tokio::test]
async fn hcp_provider_id_follows_a_vta_did_set_after_boot() {
    let vta = vta().await;
    let booted = vta.state.hcp.policy.provider_id.clone();
    assert_eq!(
        hcp::live_policy(&vta.state).await.provider_id,
        booted,
        "unchanged while the DID is the one the policy was built with"
    );

    let later = "did:webvh:Qmlater:vta.example".to_string();
    vta.state.config.write().await.vta_did = Some(later.clone());
    assert_eq!(
        hcp::live_policy(&vta.state).await.provider_id.as_deref(),
        Some(later.as_str()),
        "the live DID, without a restart"
    );
}

// ---- H1, the context plane ----------------------------------------------------

/// The agent's `ref` for the one entry its query discloses.
async fn disclosed_ref(vta: &Vta, token: &str) -> String {
    let q = document(
        vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(token),
        None,
    );
    let answer = tsp(vta, AGENT, &q).await;
    answer
        .pointer("/payload/entries/0/ref")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a disclosed entry: {answer}"))
        .to_owned()
}

/// HCP 5.2.2, 5.2.4, 5.2.5 over TSP, from the agent with no ACL entry: it gets
/// the entry it was disclosed, revises it (the replaced version kept, a stale
/// `expectedVersion` refused `hcp:versionConflict`), and withdraws it, after
/// which it is never disclosed again.
#[tokio::test]
async fn hcp_h1_the_agent_gets_revises_and_withdraws_an_entry_it_was_disclosed() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-h1").await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());
    let r#ref = disclosed_ref(&vta, &token).await;

    let get = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_1,
        json!({ "ref": r#ref, "purpose": PURPOSE, "accessToken": token }),
        None,
    );
    let got = tsp(&vta, AGENT, &get).await;
    assert!(code(&got).is_none(), "get: {got}");
    assert_eq!(got["payload"]["entry"]["ref"], r#ref.as_str());
    assert_eq!(got["payload"]["minimization"]["method"], "none");
    assert_eq!(got["payload"]["directives"], json!([]));

    let revision = |expected: u64| {
        json!({
            "ref": r#ref,
            "expectedVersion": expected,
            "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            "reason": "The person corrected it.",
            "accessToken": token,
        })
    };
    let revise = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        revision(1),
        None,
    );
    let revised = tsp(&vta, AGENT, &revise).await;
    assert!(code(&revised).is_none(), "revise: {revised}");
    assert_eq!(revised["payload"]["entry"]["version"], 2);
    let stale = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        revision(1),
        None,
    );
    assert_eq!(
        code(&tsp(&vta, AGENT, &stale).await),
        Some("hcp:versionConflict")
    );
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextRevised
                && r.event.outcome == EventOutcome::Success)
    );

    let withdraw = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        json!({ "ref": r#ref, "reason": "Forget it.", "accessToken": token }),
        None,
    );
    let withdrawn = tsp(&vta, AGENT, &withdraw).await;
    assert!(code(&withdrawn).is_none(), "withdraw: {withdrawn}");
    assert_eq!(withdrawn["payload"]["status"], "deleted");
    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    assert_eq!(tsp(&vta, AGENT, &q).await["payload"]["entries"], json!([]));
    let again = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_GET_0_1,
        json!({ "ref": r#ref, "purpose": PURPOSE, "accessToken": token }),
        None,
    );
    assert_eq!(
        code(&tsp(&vta, AGENT, &again).await),
        Some("permissionDenied")
    );
}

/// HCP 5.2.6 – 5.2.8 over TSP: the agent reads its own grant, a share the grant
/// did not allow is recorded and refused, and a relinquishment ends the grant
/// at once (a later request presents a token that is no longer valid).
#[tokio::test]
async fn hcp_h1_the_agent_reads_reports_on_and_relinquishes_its_grant() {
    let vta = vta().await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-h1-grant").await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());
    let r#ref = disclosed_ref(&vta, &token).await;

    let own = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_READ_OWN_0_1,
        json!({ "accessToken": token }),
        None,
    );
    let read = tsp(&vta, AGENT, &own).await;
    assert!(code(&read).is_none(), "read-own: {read}");
    assert_eq!(read["payload"]["grant"]["grantId"], grant_id.as_str());
    assert_eq!(read["payload"]["directives"], json!([]));

    // The grant has no onward sharing: recorded, then refused.
    let report = document(
        &vta,
        AGENT,
        uris::TASK_HCP_SHARES_REPORT_0_1,
        json!({
            "recipient": { "domain": "restaurants.example", "name": "Example Bistro" },
            "refs": [r#ref],
            "purpose": PURPOSE,
            "sharedAt": "2026-11-25T13:10:00Z",
            "accessToken": token,
        }),
        None,
    );
    assert_eq!(
        code(&tsp(&vta, AGENT, &report).await),
        Some("permissionDenied")
    );
    let shared: Vec<IndexRow> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextShared)
        .collect();
    assert_eq!(shared.len(), 1);
    assert!(!shared[0].event.share.as_ref().unwrap().permitted);

    let relinquish = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
        json!({ "grantId": grant_id, "accessToken": token }),
        None,
    );
    let out = tsp(&vta, AGENT, &relinquish).await;
    assert!(code(&out).is_none(), "relinquish: {out}");
    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    assert_eq!(code(&tsp(&vta, AGENT, &q).await), Some("hcp:invalidToken"));
}

/// hcp.md §4.2: the H1 tasks, like every token-carrying `hcp/*` task, are
/// refused over REST, whose sender is not bound to the token.
#[test]
fn hcp_h1_tasks_carry_tokens() {
    for u in [
        uris::TASK_HCP_ENTRIES_GET_0_1,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        uris::TASK_HCP_GRANTS_READ_OWN_0_1,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
        uris::TASK_HCP_SHARES_REPORT_0_1,
    ] {
        assert!(hcp::carries_token(u), "{u}");
    }
}

/// HCP 9.4.6 (the suite's `hcp/grants/list`, question 19): Keyring, DID-proven
/// with no token, is listed the person's grants over DIDComm; the agent,
/// presenting its own token over TSP, is listed its own grant alone. Neither
/// records an event, and no answer carries a token.
#[tokio::test]
async fn hcp_9_4_6_keyring_lists_every_grant_and_the_agent_only_its_own() {
    let vta = vta().await;
    let (token_a, grant_a) = grant(&vta, "urn:uuid:thread-list-a").await;
    let (_, grant_b) = grant(&vta, "urn:uuid:thread-list-b").await;
    let before = index(&vta).await.len();

    let doc = document(&vta, ADMIN, uris::TASK_HCP_GRANTS_LIST_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "list: {reply}");
    let mut got: Vec<&str> = reply["payload"]["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["grantId"].as_str().unwrap())
        .collect();
    got.sort_unstable();
    let mut want = vec![grant_a.as_str(), grant_b.as_str()];
    want.sort_unstable();
    assert_eq!(got, want);

    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_LIST_0_1,
        json!({ "accessToken": token_a }),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(code(&reply).is_none(), "own list: {reply}");
    let grants = reply["payload"]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["grantId"], grant_a.as_str());
    assert!(!reply.to_string().contains(&token_a));
    assert_eq!(index(&vta).await.len(), before, "a read records no event");
}

/// HCP 6.4, 9.4.15 (the suite's `hcp/directives/{list,remove}`): Keyring sets,
/// lists and removes a directive over DIDComm; `directive.removed` is recorded;
/// an unknown or already-removed directive, and a caller without the admin
/// role, are `permissionDenied`.
#[tokio::test]
async fn hcp_6_4_keyring_lists_and_removes_its_directives() {
    let vta = vta().await;
    let set = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_DIRECTIVES_SET_0_1,
        json!({ "action": "share", "effect": "deny", "text": "Never share my preferences." }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &set).await;
    let id = reply["payload"]["directive"]["directiveId"]
        .as_str()
        .unwrap_or_else(|| panic!("set: {reply}"))
        .to_owned();

    let list = || {
        document(
            &vta,
            ADMIN,
            uris::TASK_HCP_DIRECTIVES_LIST_0_1,
            json!({}),
            None,
        )
    };
    let reply = didcomm(&vta, ADMIN, &list()).await;
    assert!(code(&reply).is_none(), "list: {reply}");
    assert_eq!(
        reply["payload"]["directives"][0]["directiveId"],
        id.as_str()
    );

    let doc = document(
        &vta,
        READER,
        uris::TASK_HCP_DIRECTIVES_LIST_0_1,
        json!({}),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, READER, &doc).await),
        Some("permissionDenied")
    );

    let remove = || {
        document(
            &vta,
            ADMIN,
            uris::TASK_HCP_DIRECTIVES_REMOVE_0_1,
            json!({ "directiveId": id }),
            None,
        )
    };
    let reply = didcomm(&vta, ADMIN, &remove()).await;
    assert!(code(&reply).is_none(), "remove: {reply}");
    assert_eq!(reply["payload"], json!({}));
    let reply = didcomm(&vta, ADMIN, &list()).await;
    assert!(
        reply["payload"]["directives"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::DirectiveRemoved
                && r.event.outcome == EventOutcome::Success)
    );

    // A new document naming it again: it is no longer held (question 27).
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &remove()).await),
        Some("permissionDenied")
    );
}

/// A standing rule every client lacks the claim for (this provider records no
/// conformance claim), so it denies `preferences` to every Client Operator.
fn rule_denying_preferences() -> Value {
    json!({
        "requires": ["https://hcp.example/spec/clients/directives/2.0"],
        "categories": ["preferences"],
    })
}

/// HCP 6.3: Keyring, the admin DID, sets, lists and removes a standing rule
/// over DIDComm with no token; `rule.set` and `rule.removed` are recorded, and
/// a removed rule is unknown (question 27).
#[tokio::test]
async fn hcp_6_3_the_admin_did_sets_lists_and_removes_a_standing_rule() {
    let vta = vta().await;
    let set = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_RULES_SET_0_1,
        rule_denying_preferences(),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &set).await;
    assert!(code(&reply).is_none(), "set: {reply}");
    let rule = reply["payload"]["rule"].clone();
    assert_eq!(rule["effect"], "deny");
    assert_eq!(rule["setBy"], "context-subject");
    let rule_id = rule["ruleId"].as_str().unwrap().to_owned();

    let list = document(&vta, ADMIN, uris::TASK_HCP_RULES_LIST_0_1, json!({}), None);
    let listed = didcomm(&vta, ADMIN, &list).await;
    assert_eq!(
        listed.pointer("/payload/rules"),
        Some(&json!([rule])),
        "{listed}"
    );

    let remove = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_RULES_REMOVE_0_1,
        json!({ "ruleId": rule_id }),
        None,
    );
    let removed = didcomm(&vta, ADMIN, &remove).await;
    assert!(code(&removed).is_none(), "remove: {removed}");
    assert_eq!(removed["payload"], json!({}));

    let rows = index(&vta).await;
    for kind in [HcpEventKind::RuleSet, HcpEventKind::RuleRemoved] {
        assert!(
            rows.iter()
                .any(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Success),
            "{kind:?}"
        );
    }

    let again = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_RULES_REMOVE_0_1,
        json!({ "ruleId": rule_id }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &again).await),
        Some("permissionDenied")
    );
}

/// HCP 6.1.9: the rules are governance. A caller without the admin role is
/// `permissionDenied` with a `rule.set` denial, and nothing is held.
#[tokio::test]
async fn hcp_6_1_9_only_the_management_client_sets_a_standing_rule() {
    let vta = vta().await;
    let doc = document(
        &vta,
        READER,
        uris::TASK_HCP_RULES_SET_0_1,
        rule_denying_preferences(),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, READER, &doc).await),
        Some("permissionDenied")
    );
    let row = denied_row(&vta, HcpEventKind::RuleSet).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );
    assert!(vta.state.hcp.stores.all_rules().await.unwrap().is_empty());
}

/// HCP 6.3 "Existing grants": a rule covering every category a live grant
/// reaches revokes it from the moment it is set, so the agent's next query over
/// TSP answers `hcp:invalidToken`, and `grant.revoked` is recorded.
#[tokio::test]
async fn hcp_6_3_a_rule_covering_a_grant_ends_it_and_the_agent_is_refused() {
    let vta = vta().await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &create).await).is_none());
    let (token, _) = grant(&vta, "urn:uuid:thread-rule").await;
    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let before = tsp(&vta, AGENT, &q).await;
    assert!(code(&before).is_none(), "{before}");

    let set = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_RULES_SET_0_1,
        rule_denying_preferences(),
        None,
    );
    assert!(code(&didcomm(&vta, ADMIN, &set).await).is_none());

    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    assert_eq!(code(&tsp(&vta, AGENT, &q).await), Some("hcp:invalidToken"));
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::GrantRevoked
                && r.event.outcome == EventOutcome::Success)
    );
}

/// HCP 5.4.3: Keyring imports an export over DIDComm, by its proof alone. A dry
/// run changes nothing; the import loads the entry, one `context.imported`
/// lists it, and a second import of the same export skips it.
#[tokio::test]
async fn hcp_5_4_3_keyring_imports_an_export() {
    let vta = vta().await;
    let entry_id = "urn:uuid:13462b18-de39-4fcc-b94d-56b776184381";
    let export = json!({
        "@context": ["https://hcp.example/contexts/v2"],
        "type": "ContextExport",
        "schema": "https://hcp.example/spec/export/2.0",
        "subject": { "id": "did:web:person.example" },
        "exportedBy": "https://other-context.provider.example",
        "exportedAt": "2026-11-25T09:00:02Z",
        "entries": [{
            "@context": ["https://hcp.example/contexts/v2"],
            "schema": "https://hcp.example/spec/entry/2.0",
            "id": entry_id,
            "type": ["ContextEntry"],
            "subject": { "id": "did:web:person.example" },
            "content": {
                "profile": "https://hcp.example/spec/profiles/general-context/2.0",
                "value": "Runs three mornings a week.",
                "language": "en"
            },
            "assertion": { "declarationType": "person-declared" },
            "classification": { "categories": ["preferences"] },
            "record": {
                "status": "active",
                "version": 1,
                "provenance": {
                    "assertedBy": { "id": "did:web:person.example", "assurance": "authenticated" },
                    "assertedAt": "2026-08-03T07:15:00Z",
                    "source": "person-input",
                    "submittedByClient": {
                        "id": "wallet-app",
                        "name": "Person Wallet",
                        "operator": { "id": "wallet.person.example", "name": "Wallet Co" }
                    },
                    "authorizedUnder": "urn:uuid:7e702905-d484-487e-9c30-8f7fa67b6ac2",
                    "recordedByProvider": "https://other-context.provider.example",
                    "recordedAt": "2026-08-03T07:15:01Z"
                }
            }
        }],
        "rules": [{
            "ruleId": "urn:uuid:712a4602-9af5-401f-b0bf-8f631dd82a5b",
            "effect": "deny",
            "operators": ["ads.example"],
            "categories": ["health_context"],
            "setBy": "context-subject",
            "createdAt": "2026-09-14T18:20:00Z"
        }]
    });

    let dry = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_0_1,
        json!({ "export": export, "dryRun": true }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &dry).await;
    assert!(code(&reply).is_none(), "dry run: {reply}");
    assert_eq!(reply["payload"]["dryRun"], true);
    assert_eq!(reply["payload"]["outcomes"][0]["outcome"], "imported");
    assert!(
        !index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextImported),
        "a dry run records nothing"
    );

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_0_1,
        json!({ "export": export }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "import: {reply}");
    assert_eq!(reply["payload"]["outcomes"][0]["id"], entry_id);
    assert_eq!(reply["payload"]["outcomes"][0]["outcome"], "imported");

    // Keyring reads it back by its id, with the provenance it was exported with.
    let get = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": entry_id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &get).await;
    assert!(code(&reply).is_none(), "get: {reply}");
    assert_eq!(
        reply["payload"]["entry"]["record"]["provenance"]["recordedByProvider"],
        "https://other-context.provider.example"
    );

    let again = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_0_1,
        json!({ "export": export }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &again).await;
    assert_eq!(reply["payload"]["outcomes"][0]["outcome"], "skipped");

    let rows: Vec<_> = index(&vta)
        .await
        .into_iter()
        .filter(|r| r.event.kind == HcpEventKind::ContextImported)
        .collect();
    assert_eq!(rows.len(), 2, "one context.imported per import");
    assert!(
        index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::RuleSet)
    );
}

/// HCP 6.1.9: import is governance. A caller without the admin role, and the
/// admin DID presenting a Context Client's token, are refused; nothing loads.
#[tokio::test]
async fn hcp_6_1_9_only_the_management_client_imports() {
    let vta = vta().await;
    let export = json!({
        "@context": ["https://hcp.example/contexts/v2"],
        "type": "ContextExport",
        "schema": "https://hcp.example/spec/export/2.0",
        "subject": { "id": "did:web:person.example" },
        "exportedBy": "https://other-context.provider.example",
        "exportedAt": "2026-11-25T09:00:02Z",
        "entries": [],
        "rules": []
    });
    let doc = document(
        &vta,
        READER,
        uris::TASK_HCP_IMPORT_0_1,
        json!({ "export": export }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, READER, &doc).await),
        Some("permissionDenied")
    );
    let (token, _) = grant(&vta, "urn:uuid:thread-import-token").await;
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_0_1,
        json!({ "export": export, "accessToken": token }),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, ADMIN, &doc).await),
        Some("permissionDenied")
    );
    assert!(
        !index(&vta)
            .await
            .iter()
            .any(|r| r.event.kind == HcpEventKind::ContextImported
                && r.event.outcome == EventOutcome::Success)
    );
}

/// HCP 5.4.2 ("never returned again, by any operation") against the
/// duplicate-execution record: a get and a create Keyring sent before a hard
/// delete, re-delivered inside their acceptance window after it, are absorbed
/// with no body rather than answered with the erased content. Before the delete
/// the same redelivery is answered with the original, as SPEC §7.2 has it.
#[tokio::test]
async fn hcp_5_4_2_a_redelivery_after_a_hard_delete_returns_no_content() {
    let vta = vta().await;
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &create).await;
    let id = reply
        .pointer("/payload/entry/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("created: {reply}"))
        .to_owned();

    let get = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_3,
        json!({ "entryId": id }),
        None,
    );
    let first = didcomm(&vta, ADMIN, &get).await;
    assert!(first.to_string().contains("Vegetarian"), "get: {first}");
    let again = didcomm(&vta, ADMIN, &get).await;
    // The replayed response is signed afresh, so its proof's `created` can
    // tick over a second boundary; everything else is the original.
    let unsigned = |v: &Value| {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            o.remove("proof");
        }
        v
    };
    assert_eq!(
        unsigned(&again),
        unsigned(&first),
        "before the delete a redelivery gets the original"
    );

    let erase = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        json!({ "entryId": id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &erase).await;
    assert_eq!(
        reply["payload"]["hardDeleted"], true,
        "hard-delete: {reply}"
    );

    for (what, doc) in [("get", &get), ("create", &create)] {
        let replayed = didcomm(&vta, ADMIN, doc).await;
        assert!(
            !replayed.to_string().contains("Vegetarian"),
            "a redelivered {what} disclosed the erased entry: {replayed}"
        );
        assert!(
            code(&replayed).is_none(),
            "a redelivered {what} is absorbed, never refused: {replayed}"
        );
    }
    // Absorbed, not run again: still nothing to read.
    assert!(
        vta.state
            .hcp
            .stores
            .entry(&vta_hcp::model::EntryId::new(id.as_str()))
            .await
            .unwrap()
            .is_none()
    );
}

/// Through the spine: a `hcp/grants/request` whose `threadId` holds NUL or
/// another control character is `malformedRequest` at every version served,
/// and nothing is held or put to the person (the thread keys the hold,
/// `hold:<threadId>\0<issuer>`).
#[tokio::test]
async fn hcp_grants_request_a_control_character_in_the_thread_id_is_malformed() {
    let vta = vta().await;
    for (n, uri) in [
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        uris::TASK_HCP_GRANTS_REQUEST_0_3,
    ]
    .into_iter()
    .enumerate()
    {
        let thread = format!("urn:uuid:thread-nul-{n}\0x");
        let doc = document(&vta, AGENT, uri, grant_request(), Some(&thread));
        let reply = tsp(&vta, AGENT, &doc).await;
        assert_eq!(code(&reply), Some("malformedRequest"), "{uri}: {reply}");
        assert!(consent_requests(&vta, &thread).is_empty());
        assert!(vta.state.hcp.stores.holds().await.unwrap().is_empty());
    }
}

/// Chunked export and import (trust-tasks-tf #1486).
#[path = "hcp_transfer_tests.rs"]
mod transfer;

// ---- HCP 324c4ee (trust-tasks-tf #1492) ---------------------------------------------

/// A purpose no test grant approves.
const OFF_GRANT: &str = "https://registry.trustoverip.org/dtg/purpose/marketing/1";

fn completion_only() -> Value {
    json!({ "completion": { "outcome": "committed", "representation": "not-included" } })
}

/// The suite's question 70: Keyring, the Management Client, creates at 0.2 and
/// revises and withdraws at 0.3 under a purpose no grant approves — it holds
/// none — and each `context.*` row records that purpose, unchecked.
#[tokio::test]
async fn hcp_question_70_keyrings_purpose_is_recorded_and_not_checked() {
    let vta = vta().await;
    let mut body = entry(None);
    body["purpose"] = json!(OFF_GRANT);
    let create = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_CREATE_0_2, body, None);
    let reply = didcomm(&vta, ADMIN, &create).await;
    assert!(code(&reply).is_none(), "create 0.2: {reply}");
    let id = reply["payload"]["entry"]["id"].as_str().unwrap().to_owned();

    let revise = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_REVISE_0_3,
        json!({
            "entryId": id,
            "expectedVersion": 1,
            "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            "reason": "The person changed it.",
            "purpose": OFF_GRANT,
        }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &revise).await;
    assert!(code(&reply).is_none(), "revise 0.3: {reply}");
    assert_eq!(reply["payload"]["entry"]["record"]["version"], 2);

    let withdraw = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_3,
        json!({ "entryId": id, "reason": "Forget it.", "purpose": OFF_GRANT }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &withdraw).await;
    assert!(code(&reply).is_none(), "withdraw 0.3: {reply}");
    assert_eq!(reply["payload"]["status"], "deleted");

    let rows = index(&vta).await;
    for kind in [
        HcpEventKind::ContextCreated,
        HcpEventKind::ContextRevised,
        HcpEventKind::ContextWithdrawn,
    ] {
        let row = rows
            .iter()
            .rev()
            .find(|r| r.event.kind == kind && r.event.outcome == EventOutcome::Success)
            .unwrap_or_else(|| panic!("a {kind:?} row"));
        assert_eq!(row.event.purpose.as_deref(), Some(OFF_GRANT), "{kind:?}");
        assert!(row.event.grant_id.is_none(), "{kind:?} is under no grant");
    }
}

/// HCP 6.1.5.2: the agent's revise and withdraw at 0.3 are checked under their
/// purpose. A purpose the grant does not approve is `permissionDenied` and
/// changes nothing; the grant's own is served and recorded.
#[tokio::test]
async fn hcp_6_1_5_2_the_agents_0_3_write_is_checked_under_its_purpose() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-324c4ee-purpose").await;
    created_entry(&vta).await;
    let r#ref = disclosed_ref(&vta, &token).await;
    let revise = |purpose: &str| {
        json!({
            "ref": r#ref,
            "expectedVersion": 1,
            "content": { "profile": vta_hcp::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            "reason": "The person corrected it.",
            "purpose": purpose,
            "accessToken": token,
        })
    };
    for (uri, payload) in [
        (uris::TASK_HCP_ENTRIES_REVISE_0_3, revise(OFF_GRANT)),
        (
            uris::TASK_HCP_ENTRIES_WITHDRAW_0_3,
            json!({ "ref": r#ref, "reason": "Forget it.", "purpose": OFF_GRANT, "accessToken": token }),
        ),
    ] {
        let doc = document(&vta, AGENT, uri, payload, None);
        let reply = tsp(&vta, AGENT, &doc).await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{uri}: {reply}");
    }

    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_REVISE_0_3,
        revise(PURPOSE),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(code(&reply).is_none(), "revise 0.3: {reply}");
    assert_eq!(reply["payload"]["entry"]["ref"], r#ref.as_str());
    assert_eq!(reply["payload"]["entry"]["content"]["value"], "Vegan");
    assert!(
        reply["type"]
            .as_str()
            .is_some_and(|t| t.starts_with(uris::TASK_HCP_ENTRIES_REVISE_0_3)),
        "answered as 0.3: {reply}"
    );
    let revised = index(&vta)
        .await
        .into_iter()
        .rev()
        .find(|r| {
            r.event.kind == HcpEventKind::ContextRevised && r.event.outcome == EventOutcome::Success
        })
        .expect("context.revised");
    assert_eq!(revised.event.purpose.as_deref(), Some(PURPOSE));

    // A re-delivered copy before `useUntil` is the saved answer, not a conflict.
    // The replay is signed afresh, so its proof's `created` can tick over a
    // second boundary; everything else is the original.
    let again = tsp(&vta, AGENT, &doc).await;
    let unsigned = |v: &Value| {
        let mut v = v.clone();
        if let Some(o) = v.as_object_mut() {
            o.remove("proof");
        }
        v
    };
    assert!(again.get("proof").is_some(), "the replay is signed");
    assert_eq!(
        unsigned(&again),
        unsigned(&reply),
        "the duplicate-execution record replays it"
    );
}

/// The suite's question 71, at the spine's duplicate-execution record: a
/// saved create 0.2 or revise 0.3 response that discloses an entry is answered
/// as the completion-only result at or after its `useUntil`, and replayed
/// before it; no other version's, and no response without a `useUntil`.
#[test]
fn hcp_question_71_a_saved_disclosure_is_not_replayed_at_or_after_use_until() {
    let now = crate::clock::now();
    let saved = |until: std::time::SystemTime| {
        json!({ "payload": { "entry": {
            "ref": "hcp-ref-1",
            "useUntil": crate::clock::rfc3339_secs(until),
        }}})
    };
    let past = saved(now - std::time::Duration::from_secs(1));
    let at = saved(vta_sdk::tt_time::truncate_to_seconds(now));
    let future = saved(now + std::time::Duration::from_mins(10));
    for uri in [
        uris::TASK_HCP_ENTRIES_CREATE_0_2,
        uris::TASK_HCP_ENTRIES_REVISE_0_3,
    ] {
        assert_eq!(
            hcp::completion_on_replay(uri, &past, now),
            Some(completion_only())
        );
        assert_eq!(
            hcp::completion_on_replay(uri, &at, now),
            Some(completion_only())
        );
        assert_eq!(hcp::completion_on_replay(uri, &future, now), None);
        let request = format!("{uri}#request");
        assert!(hcp::completion_on_replay(&request, &past, now).is_some());
    }
    // The Management Client's own entry has no `useUntil`.
    let whole = json!({ "payload": { "entry": { "id": "urn:uuid:x" } } });
    assert_eq!(
        hcp::completion_on_replay(uris::TASK_HCP_ENTRIES_CREATE_0_2, &whole, now),
        None
    );
    // Earlier versions are replayed as saved.
    for uri in [
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        uris::TASK_HCP_ENTRIES_REVISE_0_2,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_3,
    ] {
        assert_eq!(hcp::completion_on_replay(uri, &past, now), None, "{uri}");
    }
}

/// `hcp/import/0.2`: Keyring's dry run is served as 0.1's, answered as 0.2.
#[tokio::test]
async fn hcp_import_0_2_is_served_and_answered_as_0_2() {
    let vta = vta().await;
    let export = document(&vta, ADMIN, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    let exported = didcomm(&vta, ADMIN, &export).await;
    assert!(code(&exported).is_none(), "export: {exported}");
    let import = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_IMPORT_0_2,
        json!({ "export": exported["payload"]["export"], "dryRun": true }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &import).await;
    assert!(code(&reply).is_none(), "import 0.2: {reply}");
    assert_eq!(reply["payload"]["dryRun"], true);
    assert!(reply["payload"]["outcomes"].is_array(), "{reply}");
    assert!(
        reply["type"]
            .as_str()
            .is_some_and(|t| t.starts_with(uris::TASK_HCP_IMPORT_0_2)),
        "answered as 0.2: {reply}"
    );
}

/// The superseded versions are served as before: a create 0.1 with no
/// `purpose`, recorded with none.
#[tokio::test]
async fn the_superseded_create_0_1_is_unchanged() {
    let vta = vta().await;
    person_writes(&vta).await;
    let created = index(&vta)
        .await
        .into_iter()
        .find(|r| {
            r.event.kind == HcpEventKind::ContextCreated && r.event.outcome == EventOutcome::Success
        })
        .expect("context.created");
    assert!(created.event.purpose.is_none());
}

// ---- C9: persistent grants ------------------------------------------------------

/// The agent's 0.2 request asking for persistence on `thread`.
async fn request_persistent(vta: &Vta, thread: &str) -> Value {
    let mut payload = grant_request();
    payload["grantType"] = json!("persistent");
    let doc = document(
        vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_2,
        payload,
        Some(thread),
    );
    tsp(vta, AGENT, &doc).await
}

/// Keyring's election for the request on `thread`, as the admin DID.
async fn elect(vta: &Vta, thread: &str, grant_type: &str) -> Value {
    let doc = document(
        vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_ELECT_0_1,
        json!({ "requestThreadId": thread, "grantType": grant_type }),
        None,
    );
    didcomm(vta, ADMIN, &doc).await
}

/// `seed`'s renewal under `grant_id`, over TSP.
async fn renew(vta: &Vta, seed: u8, grant_id: &str) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_GRANTS_RENEW_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    tsp(vta, seed, &doc).await
}

/// C9 end to end (the suite's `hcp/grants/elect` 0.1, `hcp/grants/request`
/// 0.2, `hcp/grants/renew` 0.1): the person is told `electBy` with the
/// request, the approval issues nothing, the election issues a persistent
/// grant once, the agent collects it with `election: persistent`, a second
/// election is `alreadyElected`, and the agent renews under its own key.
#[tokio::test]
async fn hcp_6_1_4_a_persistent_grant_is_elected_collected_and_renewed() {
    let vta = vta().await;
    let thread = "urn:uuid:c9000000-0000-4000-8000-000000000001";
    let held = request_persistent(&vta, thread).await;
    assert!(is_next_step(&held), "held: {held}");
    assert_eq!(
        held.pointer("/payload/expects/0/typeUri")
            .and_then(Value::as_str),
        Some(format!("{}#request", uris::TASK_HCP_GRANTS_REQUEST_0_2).as_str()),
        "the next step names the version sent"
    );
    let mut asked = consent_requests(&vta, thread);
    assert_eq!(asked.len(), 1);
    let (_, request) = asked.remove(0);
    let elect_by = request
        .pointer("/payload/ext/vnd.trusttasks.hcp-carriage/electBy")
        .and_then(Value::as_str)
        .expect("electBy in the consent request's ext");
    assert!(affinidi_time::parse_rfc3339(elect_by).is_ok());

    let decided = decide(&vta, &request, "approve").await;
    assert_eq!(
        decided.pointer("/payload/status").and_then(Value::as_str),
        Some("granted"),
        "{decided}"
    );
    assert!(
        is_next_step(&request_persistent(&vta, thread).await),
        "an approval awaiting election issues nothing"
    );

    let elected = elect(&vta, thread, "persistent").await;
    assert_eq!(
        elected
            .pointer("/payload/grantType")
            .and_then(Value::as_str),
        Some("persistent"),
        "{elected}"
    );
    assert_eq!(elected.pointer("/payload/expiresAt"), Some(&Value::Null));
    let grant_id = elected["payload"]["grantId"].as_str().unwrap().to_owned();

    let got = request_persistent(&vta, thread).await;
    assert_eq!(
        got.pointer("/payload/election").and_then(Value::as_str),
        Some("persistent"),
        "{got}"
    );
    assert_eq!(
        got.pointer("/payload/grant/grantId")
            .and_then(Value::as_str),
        Some(grant_id.as_str())
    );
    assert_eq!(got.pointer("/payload/grant/expiresAt"), Some(&Value::Null));
    assert!(got.pointer("/payload/accessToken").is_some());

    let again = elect(&vta, thread, "temporary").await;
    assert_eq!(code(&again), Some("hcp/grants/elect:alreadyElected"));
    assert_eq!(
        again
            .pointer("/payload/details/grantId")
            .and_then(Value::as_str),
        Some(grant_id.as_str())
    );
    assert_eq!(
        again
            .pointer("/payload/details/grantType")
            .and_then(Value::as_str),
        Some("persistent")
    );

    let renewed = renew(&vta, AGENT, &grant_id).await;
    let token = renewed
        .pointer("/payload/accessToken")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a renewed token: {renewed}"));
    assert!(renewed.pointer("/payload/renewableUntil").is_some());
    // The renewed token queries under the grant.
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(token),
        None,
    );
    let answered = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&answered), None, "{answered}");
}

/// `hcp/grants/elect:notAwaiting` for a request nobody holds; another client's
/// renewal is the one `permissionDenied`; a revoked grant is
/// `hcp/grants/renew:grantRevoked`.
#[tokio::test]
async fn hcp_6_1_4_elect_and_renew_refusals_reach_the_wire_as_declared() {
    let vta = vta().await;
    let unknown = elect(
        &vta,
        "urn:uuid:c9000000-0000-4000-8000-0000000000ff",
        "persistent",
    )
    .await;
    assert_eq!(code(&unknown), Some("hcp/grants/elect:notAwaiting"));

    let (_, grant_id) = grant(&vta, "urn:uuid:c9000000-0000-4000-8000-000000000002").await;
    let foreign = renew(&vta, 0xB7, &grant_id).await;
    assert_eq!(code(&foreign), Some("permissionDenied"), "{foreign}");

    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        json!({ "grantId": grant_id }),
        None,
    );
    let revoked = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(code(&revoked), None, "{revoked}");
    let refused = renew(&vta, AGENT, &grant_id).await;
    assert_eq!(code(&refused), Some("hcp/grants/renew:grantRevoked"));
    assert_eq!(refused.pointer("/payload/retryable"), Some(&json!(false)));
}

/// The codes the clock decides, sent as declared: `electionClosed` with the
/// grant it issued, `grantExpired` and `renewalLapsed`, `retryable: false`.
#[test]
fn hcp_6_1_4_the_clock_decided_codes_are_sent_as_declared() {
    let doc = |uri: &str| -> TrustTask<Value> {
        TrustTask::new(
            "urn:uuid:00000000-0000-4000-8000-0000000000c9".to_string(),
            uri.parse().unwrap(),
            json!({}),
        )
    };
    let wire = |uri: &str, err: vta_hcp::HcpError| -> Value {
        serde_json::from_slice(&hcp::to_wire(&doc(uri), &err).body).unwrap()
    };
    let grant_id = vta_hcp::model::GrantId::new("urn:uuid:c9000000-0000-4000-8000-0000000000aa");
    let closed = wire(
        uris::TASK_HCP_GRANTS_ELECT_0_1,
        vta_hcp::HcpError::ElectionClosed {
            grant_id: grant_id.clone(),
        },
    );
    assert_eq!(code(&closed), Some("hcp/grants/elect:electionClosed"));
    assert_eq!(
        closed.pointer("/payload/details"),
        Some(&json!({ "grantId": grant_id.as_str(), "grantType": "temporary" }))
    );
    let expired = wire(
        uris::TASK_HCP_GRANTS_RENEW_0_1,
        vta_hcp::HcpError::GrantExpired,
    );
    assert_eq!(code(&expired), Some("hcp/grants/renew:grantExpired"));
    assert_eq!(expired.pointer("/payload/retryable"), Some(&json!(false)));
    let lapsed = wire(
        uris::TASK_HCP_GRANTS_RENEW_0_1,
        vta_hcp::HcpError::RenewalLapsed,
    );
    assert_eq!(code(&lapsed), Some("hcp/grants/renew:renewalLapsed"));
    assert_eq!(lapsed.pointer("/payload/retryable"), Some(&json!(false)));
}

// ---- the Management Client: get, set, request 0.3 (question 74) -----------------

/// A second admin unrestricted in scope.
const SECOND_ADMIN: u8 = 0xC4;

async fn seed_admin(vta: &Vta, seed: u8, contexts: Vec<String>) {
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(seed),
        crate::acl::Role::Admin,
        contexts,
    )
    .await;
}

async fn management_client_get(vta: &Vta, seed: u8) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
        json!({}),
        None,
    );
    didcomm(vta, seed, &doc).await
}

async fn management_client_set(vta: &Vta, seed: u8, target: u8, replace: bool) -> Value {
    let mut payload = json!({ "did": did(target) });
    if replace {
        payload["replace"] = json!(true);
    }
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
        payload,
        None,
    );
    didcomm(vta, seed, &doc).await
}

/// The agent's grant request at `version`'s URI on `thread`.
async fn request_grant_at(vta: &Vta, uri: &str, thread: &str, payload: Value) -> Value {
    let doc = document(vta, AGENT, uri, payload, Some(thread));
    tsp(vta, AGENT, &doc).await
}

/// `hcp/management-client/get`: the sole unrestricted admin is in effect
/// (`soleAdmin`), `notSeen` until the VTA receives from it, then `ready` with
/// one sighting per transport, most recent first, to the second. Any admin
/// reads it, a restricted one too; an ACL holder that is not an admin is
/// `permissionDenied`.
#[tokio::test]
async fn hcp_management_client_get_reports_source_sightings_and_readiness() {
    let vta = vta().await;
    let got = management_client_get(&vta, ADMIN).await;
    assert!(code(&got).is_none(), "{got}");
    assert_eq!(got["payload"]["managementClient"], did(ADMIN).as_str());
    assert_eq!(got["payload"]["source"], "soleAdmin");
    assert_eq!(
        got["payload"]["keys"],
        json!([{ "did": did(ADMIN), "addedAt": null, "addedBy": null }])
    );
    assert_eq!(got["payload"]["maxKeys"], 8);
    assert_eq!(got["payload"]["formerKeys"], json!([]));
    assert_eq!(got["payload"]["hcpServed"], true);
    assert_eq!(got["payload"]["reachable"], json!([]));
    assert_eq!(
        got["payload"]["readiness"],
        json!({ "ready": true, "reason": "notSeen" })
    );

    vta.state.tsp_reach.record_didcomm(&did(ADMIN));
    vta.state.tsp_reach.record(&did(ADMIN));
    let got = management_client_get(&vta, ADMIN).await;
    let seen = got["payload"]["reachable"].as_array().unwrap();
    assert_eq!(seen.len(), 2, "{got}");
    assert_eq!(seen[0]["transport"], "tsp");
    assert_eq!(seen[1]["transport"], "didcomm");
    let at = seen[0]["lastSeenAt"].as_str().unwrap();
    let at = affinidi_time::parse_rfc3339(at).unwrap();
    assert!(at <= crate::clock::now(), "never later than the sighting");
    assert_eq!(
        got["payload"]["readiness"],
        json!({ "ready": true, "reason": "ready" })
    );

    // A restricted admin reads it; a reader is refused.
    seed_admin(&vta, SECOND_ADMIN, vec!["ctx-a".into()]).await;
    let got = management_client_get(&vta, SECOND_ADMIN).await;
    assert!(code(&got).is_none(), "{got}");
    assert_eq!(
        code(&management_client_get(&vta, READER).await),
        Some("permissionDenied")
    );
}

/// `get` with several candidates and none set is `ambiguous`; with none,
/// `noCandidate`; with `[hcp] management_client`, `config`.
#[tokio::test]
async fn hcp_management_client_get_reports_ambiguous_none_and_config() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["managementClient"], Value::Null, "{got}");
    assert_eq!(got["payload"]["source"], "none");
    assert_eq!(
        got["payload"]["readiness"],
        json!({ "ready": false, "reason": "ambiguous" })
    );

    vta.state.config.write().await.hcp.management_client = Some(did(SECOND_ADMIN));
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(
        got["payload"]["managementClient"],
        did(SECOND_ADMIN).as_str()
    );
    assert_eq!(got["payload"]["source"], "config");

    vta.state.config.write().await.hcp.management_client = None;
    seed_admin(&vta, SECOND_ADMIN, vec!["ctx-a".into()]).await;
    seed_admin(&vta, ADMIN, vec!["ctx-a".into()]).await;
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(
        got["payload"]["readiness"],
        json!({ "ready": false, "reason": "noCandidate" })
    );
}

/// `hcp/management-client/set`, every rule: a first set; the same DID
/// unchanged; another DID `alreadySet` with `details.current`, `replace`
/// from a non-current issuer too; a replacement by the current Management
/// Client; `notEligible`; `fixedByProvider` with `details.current`; a
/// restricted admin `permissionDenied`; each change audited.
#[tokio::test]
async fn hcp_management_client_set_follows_each_rule() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;

    let set = management_client_set(&vta, ADMIN, SECOND_ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    assert_eq!(
        set["payload"]["managementClient"],
        did(SECOND_ADMIN).as_str()
    );
    assert_eq!(set["payload"]["source"], "store");
    assert!(set["payload"].get("previous").is_none());
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["source"], "store");
    assert_eq!(
        got["payload"]["managementClient"],
        did(SECOND_ADMIN).as_str()
    );

    // Rule 2: the same DID is answered with the current value.
    let again = management_client_set(&vta, ADMIN, SECOND_ADMIN, true).await;
    assert!(code(&again).is_none(), "{again}");
    assert!(again["payload"].get("previous").is_none());

    // Rule 3: only the current Management Client replaces itself.
    for replace in [false, true] {
        let refused = management_client_set(&vta, ADMIN, ADMIN, replace).await;
        assert_eq!(
            code(&refused),
            Some("hcp/management-client/set:alreadySet"),
            "{refused}"
        );
        assert_eq!(
            refused["payload"]["details"]["current"],
            did(SECOND_ADMIN).as_str()
        );
    }
    let replaced = management_client_set(&vta, SECOND_ADMIN, ADMIN, true).await;
    assert!(code(&replaced).is_none(), "{replaced}");
    assert_eq!(replaced["payload"]["managementClient"], did(ADMIN).as_str());
    assert_eq!(replaced["payload"]["previous"], did(SECOND_ADMIN).as_str());

    // Rule 5: a DID that is not a candidate.
    let refused = management_client_set(&vta, ADMIN, READER, false).await;
    assert_eq!(
        code(&refused),
        Some("hcp/management-client/set:notEligible"),
        "{refused}"
    );

    // A restricted admin may not set.
    seed_admin(&vta, 0xC5, vec!["ctx-a".into()]).await;
    assert_eq!(
        code(&management_client_set(&vta, 0xC5, ADMIN, false).await),
        Some("permissionDenied")
    );

    // Rule 4: the configuration wins, and nothing is recorded.
    vta.state.config.write().await.hcp.management_client = Some(did(SECOND_ADMIN));
    let fixed = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert_eq!(
        code(&fixed),
        Some("hcp/management-client/set:fixedByProvider"),
        "{fixed}"
    );
    assert_eq!(
        fixed["payload"]["details"]["current"],
        did(SECOND_ADMIN).as_str()
    );
    let stored = vta
        .state
        .hcp
        .stores
        .management_client_for_update()
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.record.primary.as_ref().unwrap().as_str(), did(ADMIN));

    let rows = vta.audit.0.lock().unwrap().clone();
    let audited: Vec<&str> = rows
        .iter()
        .filter(|r| r.action == vta_hcp::management_client::SET_ACTION)
        .map(|r| r.outcome.as_str())
        .collect();
    assert_eq!(audited, ["set", "replaced"], "{rows:?}");
}

/// A stored Management Client that is no longer a candidate is not in effect:
/// `get` reports the sole admin and leaves it in place; the next grant
/// request (a mutating path) drops it, so it cannot return.
#[tokio::test]
async fn hcp_a_stale_stored_management_client_is_ignored_then_dropped() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let set = management_client_set(&vta, ADMIN, SECOND_ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    seed_admin(&vta, SECOND_ADMIN, vec!["ctx-a".into()]).await;

    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["source"], "soleAdmin", "{got}");
    assert_eq!(got["payload"]["managementClient"], did(ADMIN).as_str());
    let stores = &vta.state.hcp.stores;
    assert!(
        stores
            .management_client_for_update()
            .await
            .unwrap()
            .is_some()
    );

    assert!(is_next_step(
        &request_grant(&vta, "urn:uuid:thread-stale").await
    ));
    // Dropped from the list, its period closed with no remover; the history
    // stays, since a write's provenance may depend on it.
    let record = stores
        .management_client_for_update()
        .await
        .unwrap()
        .unwrap()
        .record;
    assert!(record.keys.is_empty());
    assert!(record.history[0].until.is_some() && record.history[0].removed_by.is_none());
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["source"], "none", "{got}");
    assert_eq!(
        got["payload"]["formerKeys"][0]["did"],
        did(SECOND_ADMIN).as_str()
    );
    assert_eq!(got["payload"]["formerKeys"][0]["removedBy"], Value::Null);
}

/// Request 0.3 with no Management Client to ask is refused as
/// `managementClientNotConfigured`, `details.reason` `ambiguous` or `none` and
/// `details.setWith` naming the set task; 0.1 and 0.2 still answer
/// `unavailable`.
#[tokio::test]
async fn hcp_request_0_3_without_a_management_client_is_refused_with_the_reason() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let set_with = format!("{}#request", uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3);

    let reply = request_grant_at(
        &vta,
        uris::TASK_HCP_GRANTS_REQUEST_0_3,
        "urn:uuid:thread-03-ambiguous",
        grant_request(),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/request:managementClientNotConfigured"),
        "{reply}"
    );
    assert_eq!(
        reply["payload"]["details"],
        json!({ "reason": "ambiguous", "setWith": set_with })
    );
    for (uri, thread) in [
        (
            uris::TASK_HCP_GRANTS_REQUEST_0_1,
            "urn:uuid:thread-01-ambiguous",
        ),
        (
            uris::TASK_HCP_GRANTS_REQUEST_0_2,
            "urn:uuid:thread-02-ambiguous",
        ),
    ] {
        let reply = request_grant_at(&vta, uri, thread, grant_request()).await;
        assert_eq!(code(&reply), Some("unavailable"), "{uri}: {reply}");
    }

    seed_admin(&vta, SECOND_ADMIN, vec!["ctx-a".into()]).await;
    seed_admin(&vta, ADMIN, vec!["ctx-a".into()]).await;
    let reply = request_grant_at(
        &vta,
        uris::TASK_HCP_GRANTS_REQUEST_0_3,
        "urn:uuid:thread-03-none",
        grant_request(),
    )
    .await;
    assert_eq!(
        code(&reply),
        Some("hcp/grants/request:managementClientNotConfigured"),
        "{reply}"
    );
    assert_eq!(
        reply["payload"]["details"],
        json!({ "reason": "none", "setWith": set_with })
    );
    assert!(consent_requests(&vta, "urn:uuid:thread-03-none").is_empty());
}

/// A 0.3 hold awaiting the person's persistence election names `electBy` in
/// its hint; 0.2's hint does not. Both say why it waits.
#[tokio::test]
async fn hcp_request_0_3_names_elect_by_while_an_election_is_pending() {
    let vta = vta().await;
    let mut payload = grant_request();
    payload["grantType"] = json!("persistent");
    for (uri, thread, names_elect_by) in [
        (
            uris::TASK_HCP_GRANTS_REQUEST_0_3,
            "urn:uuid:c9000000-0000-4000-8000-000000000301",
            true,
        ),
        (
            uris::TASK_HCP_GRANTS_REQUEST_0_2,
            "urn:uuid:c9000000-0000-4000-8000-000000000201",
            false,
        ),
    ] {
        let held = request_grant_at(&vta, uri, thread, payload.clone()).await;
        assert!(is_next_step(&held), "held: {held}");
        let (_, request) = consent_requests(&vta, thread).remove(0);
        let decided = decide(&vta, &request, "approve").await;
        assert_eq!(decided["payload"]["status"], "granted", "{decided}");

        let waiting = request_grant_at(&vta, uri, thread, payload.clone()).await;
        assert!(is_next_step(&waiting), "{waiting}");
        let expects = &waiting["payload"]["expects"][0];
        let reason = expects["reason"].as_str().unwrap();
        assert!(
            reason.starts_with("The person approved; a persistence choice is pending until "),
            "{reason}"
        );
        let elect_by = expects["hint"].get("electBy");
        assert_eq!(elect_by.is_some(), names_elect_by, "{uri}: {waiting}");
        if let Some(t) = elect_by.and_then(Value::as_str) {
            assert!(reason.ends_with(&format!("{t}.")), "{reason}");
            assert!(affinidi_time::parse_rfc3339(t).is_ok());
        }
    }
}

/// Summary 0.2 gives each revoked grant its notice's delivery (`pending`
/// with its attempts, `acknowledged` once answered); 0.1 carries no
/// `notice`.
#[tokio::test]
async fn hcp_summary_0_2_carries_each_grants_notice_delivery() {
    let vta = vta().await;
    let (_, _, notice) = granted_queried_revoked(&vta, "urn:uuid:thread-summary-02").await;
    let vta = &vta;
    let summary = |uri| {
        let doc = document(vta, ADMIN, uri, json!({}), None);
        async move { didcomm(vta, ADMIN, &doc).await }
    };
    let pending = summary(uris::TASK_HCP_DISCLOSURES_SUMMARY_0_2).await;
    assert!(code(&pending).is_none(), "{pending}");
    let n = &pending["payload"]["clients"][0]["grants"][0]["notice"];
    assert_eq!(n["status"], "pending", "{pending}");
    assert!(n["attempts"].as_u64().unwrap() >= 1, "{n}");
    assert!(n["lastAttemptAt"].is_string(), "{n}");
    assert!(n["lastOutcome"].is_string(), "{n}");

    let old = summary(uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1).await;
    assert!(code(&old).is_none(), "{old}");
    assert!(
        old["payload"]["clients"][0]["grants"][0]
            .get("notice")
            .is_none(),
        "{old}"
    );

    let ack = format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1);
    answer_notice(vta, AGENT, &notice, &ack, json!({})).await;
    let answered = summary(uris::TASK_HCP_DISCLOSURES_SUMMARY_0_2).await;
    assert_eq!(
        answered["payload"]["clients"][0]["grants"][0]["notice"]["status"], "acknowledged",
        "{answered}"
    );
}

/// A grant the agent relinquished owes no notice, though entries were
/// disclosed under it: summary 0.2 says `notOwed`.
#[tokio::test]
async fn hcp_summary_0_2_says_not_owed_for_a_relinquished_grant() {
    let vta = vta().await;
    person_writes(&vta).await;
    let (token, grant_id) = grant(&vta, "urn:uuid:thread-relinquished").await;
    let q = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    assert!(code(&tsp(&vta, AGENT, &q).await).is_none());
    let relinquish = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_RELINQUISH_0_1,
        json!({ "grantId": grant_id, "accessToken": token }),
        None,
    );
    assert!(code(&tsp(&vta, AGENT, &relinquish).await).is_none());
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_2,
        json!({}),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert_eq!(
        reply["payload"]["clients"][0]["grants"][0]["notice"],
        json!({ "status": "notOwed", "attempts": 0, "lastAttemptAt": null, "lastOutcome": "none" }),
        "{reply}"
    );
}

#[path = "hcp_fetch_tests.rs"]
mod fetch_tests;

#[path = "hcp_withdraw_tests.rs"]
mod withdraw_tests;

// ---- context sources (trust-tasks-tf #1503) -----------------------------------

fn source(context_id: &str) -> Value {
    json!({
        "contextId": context_id,
        "prefixes": [
            { "prefix": "user/", "category": "general_preferences" },
            { "prefix": "user/health/", "category": "health_context" },
            { "prefix": "project/", "category": "goals_and_constraints" },
        ],
        "excludedPrefixes": ["archive/"],
        "defaultCategory": "general_preferences",
    })
}

async fn with_contexts(vta: &Vta, ids: &[&str]) {
    // These tests set the sources themselves, from none.
    vta.state
        .hcp
        .stores
        .directives()
        .remove("ctxsrc:setting")
        .await
        .unwrap();
    for id in ids {
        crate::contexts::create_context(&vta.state.contexts_ks, id, id)
            .await
            .unwrap();
    }
}

async fn set_sources(vta: &Vta, seed: u8, sources: Value) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_CONTEXT_SOURCES_SET_0_1,
        json!({ "sources": sources }),
        None,
    );
    didcomm(vta, seed, &doc).await
}

async fn get_sources(vta: &Vta, seed: u8) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_CONTEXT_SOURCES_GET_0_1,
        json!({}),
        None,
    );
    didcomm(vta, seed, &doc).await
}

/// `hcp/context-sources/set`, "Changing the setting": the Management Client
/// sets a source, a repeat changes nothing, moving to another context names
/// the one that left and deletes nothing, and moving back restores it.
#[tokio::test]
async fn hcp_context_sources_set_switch_and_restore_deletes_nothing() {
    let vta = vta().await;
    with_contexts(&vta, &["general", "work"]).await;
    crate::operations::memory::put_by(
        &vta.state.memory_ks,
        &vta.state.memory_locks,
        "general",
        "user/tz",
        "Europe/Paris",
        None,
        &did(ADMIN),
    )
    .await
    .unwrap();

    let reply = set_sources(&vta, ADMIN, json!([source("general")])).await;
    assert!(code(&reply).is_none(), "{reply}");
    assert_eq!(reply["payload"]["changed"], true);
    assert!(reply["payload"].get("previous").is_none());
    assert!(
        vta.audit
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.action == "context_sources.set" && r.actor == did(ADMIN))
    );

    let again = set_sources(&vta, ADMIN, json!([source("general")])).await;
    assert_eq!(again["payload"]["changed"], false, "{again}");

    let moved = set_sources(&vta, ADMIN, json!([source("work")])).await;
    assert_eq!(moved["payload"]["changed"], true);
    assert_eq!(moved["payload"]["previous"], json!(["general"]));
    let items = crate::operations::hcp::context_items(
        &vta.state.memory_ks,
        &vta.state.hcp.stores,
        Some(&did(ADMIN)),
    )
    .await
    .unwrap();
    assert!(items.is_empty(), "general left the setting: {items:?}");
    // The item is still a memory item.
    let (found, _, _) = crate::operations::memory::get_many(
        &vta.state.memory_ks,
        "general",
        &["user/tz".to_string()],
        false,
    )
    .await
    .unwrap();
    assert_eq!(found.len(), 1);

    let back = set_sources(&vta, ADMIN, json!([source("general")])).await;
    assert_eq!(back["payload"]["previous"], json!(["work"]));
    let items = crate::operations::hcp::context_items(
        &vta.state.memory_ks,
        &vta.state.hcp.stores,
        Some(&did(ADMIN)),
    )
    .await
    .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "user/tz");
    assert!(items[0].disclosable());

    let got = get_sources(&vta, ADMIN).await;
    assert_eq!(got["payload"]["sources"], json!([source("general")]));
    assert_eq!(got["payload"]["maxSources"], 1);
    assert_eq!(
        got["payload"]["providerExcludedPrefixes"],
        json!(["credential/"])
    );

    let cleared = set_sources(&vta, ADMIN, json!([])).await;
    assert_eq!(cleared["payload"]["previous"], json!(["general"]));
    assert_eq!(
        get_sources(&vta, ADMIN).await["payload"]["sources"],
        json!([])
    );
}

/// `hcp/context-sources/set`, "Checks": each refusal carries its declared code
/// and details, and nothing is stored.
#[tokio::test]
async fn hcp_context_sources_set_refusals_change_nothing() {
    let vta = vta().await;
    with_contexts(&vta, &["general"]).await;
    let mut dup = source("general");
    dup["prefixes"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "prefix": "user/", "category": "contacts" }));
    let mut under = source("general");
    under["excludedPrefixes"] = json!(["user/"]);
    let mut fallback = source("general");
    fallback["excludedPrefixes"] = json!(["hc"]);
    let mut provider = source("general");
    provider["prefixes"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "prefix": "credential/github/", "category": "contacts" }));
    let mut both = provider.clone();
    both["excludedPrefixes"] = json!(["credential/"]);
    let mut category = source("general");
    category["defaultCategory"] = json!("https://[bad");
    let cases = [
        (
            json!([source("general"), source("general")]),
            "hcp/context-sources/set:tooManySources",
            json!({ "maxSources": 1 }),
        ),
        (
            json!([source("nope")]),
            "hcp/context-sources/set:unknownContext",
            json!({ "contextId": "nope" }),
        ),
        (
            json!([dup]),
            "hcp/context-sources/set:invalidMap",
            json!({ "contextId": "general", "reason": "duplicatePrefix", "prefix": "user/" }),
        ),
        (
            json!([under]),
            "hcp/context-sources/set:invalidMap",
            json!({
                "contextId": "general", "reason": "prefixExcluded", "prefix": "user/",
                "excludedPrefix": "user/", "excludedBy": "source"
            }),
        ),
        (
            json!([provider]),
            "hcp/context-sources/set:invalidMap",
            json!({
                "contextId": "general", "reason": "prefixExcluded", "prefix": "credential/github/",
                "excludedPrefix": "credential/", "excludedBy": "provider"
            }),
        ),
        (
            json!([both]),
            "hcp/context-sources/set:invalidMap",
            json!({
                "contextId": "general", "reason": "prefixExcluded", "prefix": "credential/github/",
                "excludedPrefix": "credential/", "excludedBy": "provider"
            }),
        ),
        (
            json!([fallback]),
            "hcp/context-sources/set:invalidMap",
            json!({
                "contextId": "general", "reason": "fallbackExcluded", "prefix": "hcp/",
                "excludedPrefix": "hc", "excludedBy": "source"
            }),
        ),
        (
            json!([category]),
            "hcp/context-sources/set:categoryNotAccepted",
            json!({ "category": "https://[bad" }),
        ),
    ];
    let mut seen = Vec::new();
    for (sources, want, details) in cases {
        seen.push(want);
        let reply = set_sources(&vta, ADMIN, sources).await;
        assert_eq!(code(&reply), Some(want), "{reply}");
        assert_eq!(reply.pointer("/payload/details"), Some(&details), "{reply}");
        assert_eq!(reply["payload"]["retryable"], false, "{reply}");
    }
    // Every code the task declares is driven above.
    assert!(seen.contains(&"hcp/context-sources/set:tooManySources"));
    assert!(seen.contains(&"hcp/context-sources/set:unknownContext"));
    assert!(seen.contains(&"hcp/context-sources/set:invalidMap"));
    assert!(seen.contains(&"hcp/context-sources/set:categoryNotAccepted"));
    assert!(
        vta.state
            .hcp
            .stores
            .context_sources()
            .await
            .unwrap()
            .is_none()
    );
}

/// `hcp/context-sources/set` and `get`, "Authorization": only the Management
/// Client in effect sets; another admin (a second key of the same person
/// included) is `permissionDenied` but may read; a non-admin is refused both.
#[tokio::test]
async fn hcp_context_sources_only_the_management_client_sets() {
    let vta = vta().await;
    with_contexts(&vta, &["general"]).await;
    const OTHER_ADMIN: u8 = 0xC3;
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(OTHER_ADMIN),
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));

    let reply = set_sources(&vta, OTHER_ADMIN, json!([source("general")])).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let reply = set_sources(&vta, READER, json!([source("general")])).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    let refused = vta
        .audit
        .0
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|r| r.action == "task.refused")
        .cloned()
        .expect("a task.refused row");
    assert_eq!(
        refused.resource.as_deref(),
        Some(uris::TASK_HCP_CONTEXT_SOURCES_SET_0_1)
    );
    assert!(
        vta.state
            .hcp
            .stores
            .context_sources()
            .await
            .unwrap()
            .is_none()
    );

    assert!(code(&set_sources(&vta, ADMIN, json!([source("general")])).await).is_none());
    let read = get_sources(&vta, OTHER_ADMIN).await;
    assert!(code(&read).is_none(), "{read}");
    assert_eq!(read["payload"]["sources"], json!([source("general")]));
    assert_eq!(
        code(&get_sources(&vta, READER).await),
        Some("permissionDenied")
    );
}

/// A memory put in `general`, recorded as written by `writer` (unknown when
/// `None`).
async fn put_as(vta: &Vta, key: &str, writer: Option<String>) {
    let (ks, locks) = (&vta.state.memory_ks, &vta.state.memory_locks);
    match writer {
        Some(w) => {
            crate::operations::memory::put_by(ks, locks, "general", key, "v", None, &w).await
        }
        None => crate::operations::memory::put(ks, locks, "general", key, "v", None).await,
    }
    .unwrap();
}

/// Design §4.2, §5: classification by the longest prefix, `credential/` never
/// an entry whatever the setting says (a provider exclusion, trust-tasks-tf
/// #1504), excluded prefixes left out, and only the
/// Management Client's writes disclosable (an agent's, and an unknown
/// writer's, withheld as model-inferred).
#[tokio::test]
async fn hcp_context_items_classify_and_withhold() {
    let vta = vta().await;
    with_contexts(&vta, &["general"]).await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    // No exclusion of `credential/` in the setting: the provider's applies.
    assert!(code(&set_sources(&vta, ADMIN, json!([source("general")])).await).is_none());
    put_as(&vta, "user/health/allergy", Some(did(ADMIN))).await;
    put_as(&vta, "user/tz", Some(did(AGENT))).await;
    put_as(&vta, "project/move", None).await;
    put_as(&vta, "credential/github", Some(did(ADMIN))).await;
    put_as(&vta, "archive/old", Some(did(ADMIN))).await;
    put_as(&vta, "misc", Some(did(ADMIN))).await;

    let items = crate::operations::hcp::context_items(
        &vta.state.memory_ks,
        &vta.state.hcp.stores,
        Some(&did(ADMIN)),
    )
    .await
    .unwrap();
    let by_key = |k: &str| items.iter().find(|i| i.key == k);
    assert!(by_key("credential/github").is_none());
    assert!(by_key("archive/old").is_none());
    let allergy = by_key("user/health/allergy").unwrap();
    assert_eq!(allergy.category, "health_context");
    assert!(allergy.disclosable());
    let tz = by_key("user/tz").unwrap();
    assert_eq!(tz.category, "general_preferences");
    assert!(!tz.disclosable(), "an agent's write is withheld");
    let project = by_key("project/move").unwrap();
    assert_eq!(project.category, "goals_and_constraints");
    assert!(!project.disclosable(), "an unknown writer is withheld");
    assert_eq!(by_key("misc").unwrap().category, "general_preferences");
    assert_eq!(items.len(), 4);
}

// ---- Management Client keys (question 82, trust-tasks-tf #1505) -----------------

/// A third admin unrestricted in scope.
const THIRD_ADMIN: u8 = 0xC6;

async fn management_client_change(vta: &Vta, seed: u8, payload: Value) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
        payload,
        None,
    );
    didcomm(vta, seed, &doc).await
}

/// Two keys on the list: ADMIN (primary, set by itself) and SECOND_ADMIN.
async fn two_keys(vta: &Vta) {
    seed_admin(vta, SECOND_ADMIN, Vec::new()).await;
    let set = management_client_set(vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    let added = management_client_change(
        vta,
        ADMIN,
        json!({ "action": "add", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(code(&added).is_none(), "{added}");
}

/// add, primary and remove over the wire, each refusal with its code; get
/// reports the keys and the key that left.
#[tokio::test]
async fn hcp_management_client_keys_add_primary_remove() {
    let vta = vta().await;
    two_keys(&vta).await;
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    let got = management_client_get(&vta, SECOND_ADMIN).await;
    let keys = got["payload"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "{got}");
    assert_eq!(keys[1]["addedBy"], did(ADMIN).as_str());
    assert_eq!(got["payload"]["managementClient"], did(ADMIN).as_str());

    // Only a listed key changes the list.
    let refused = management_client_change(
        &vta,
        THIRD_ADMIN,
        json!({ "action": "add", "did": did(THIRD_ADMIN) }),
    )
    .await;
    assert_eq!(
        code(&refused),
        Some("hcp/management-client/set:alreadySet"),
        "{refused}"
    );
    let refused = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "primary", "did": did(THIRD_ADMIN) }),
    )
    .await;
    assert_eq!(
        code(&refused),
        Some("hcp/management-client/set:notListed"),
        "{refused}"
    );
    let primary = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "primary", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert_eq!(
        primary["payload"]["managementClient"],
        did(SECOND_ADMIN).as_str()
    );
    // Removing another key is pending for the delay (#1506): the list is
    // unchanged and the response names the pending removal.
    let remove_admin = json!({ "action": "remove", "did": did(ADMIN) });
    let asked = management_client_change(&vta, SECOND_ADMIN, remove_admin.clone()).await;
    assert!(code(&asked).is_none(), "{asked}");
    assert_eq!(asked["payload"]["keys"].as_array().unwrap().len(), 2);
    assert!(asked["payload"].get("removed").is_none());
    assert_eq!(
        asked["payload"]["pendingRemovals"][0]["did"],
        did(ADMIN).as_str()
    );
    assert_eq!(
        asked["payload"]["pendingRemovals"][0]["requestedBy"],
        did(SECOND_ADMIN).as_str()
    );
    let again = management_client_change(&vta, SECOND_ADMIN, remove_admin.clone()).await;
    assert_eq!(
        code(&again),
        Some("hcp/management-client/set:removalPending"),
        "{again}"
    );
    assert_eq!(
        again["payload"]["details"]["effectiveAt"],
        asked["payload"]["pendingRemovals"][0]["effectiveAt"]
    );
    // SECOND leaving too would empty the list once ADMIN's removal applied.
    let last = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert_eq!(
        code(&last),
        Some("hcp/management-client/set:lastKey"),
        "{last}"
    );
    // The target cancels it; a second cancel finds nothing.
    let cancel = json!({ "action": "cancelRemoval", "did": did(ADMIN) });
    let cancelled = management_client_change(&vta, ADMIN, cancel.clone()).await;
    assert!(code(&cancelled).is_none(), "{cancelled}");
    assert!(cancelled["payload"].get("pendingRemovals").is_none());
    let none = management_client_change(&vta, ADMIN, cancel).await;
    assert_eq!(
        code(&none),
        Some("hcp/management-client/set:noPendingRemoval"),
        "{none}"
    );
    let asked = management_client_change(&vta, SECOND_ADMIN, remove_admin).await;
    assert!(code(&asked).is_none(), "{asked}");
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["removalDelaySeconds"], 86400, "{got}");
    assert_eq!(got["payload"]["maxPendingRemovals"], 8);
    assert_eq!(
        got["payload"]["pendingRemovals"][0]["did"],
        did(ADMIN).as_str()
    );
    settle_due(&vta).await;
    let got = management_client_get(&vta, SECOND_ADMIN).await;
    assert_eq!(got["payload"]["keys"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["payload"]["pendingRemovals"], json!([]));
    let former = &got["payload"]["formerKeys"][0];
    assert_eq!(former["did"], did(ADMIN).as_str(), "{got}");
    assert_eq!(former["removedBy"], did(SECOND_ADMIN).as_str());
    assert_eq!(former["compromised"], false);

    // A replacement may not take other keys off past the delay.
    let added = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "add", "did": did(THIRD_ADMIN) }),
    )
    .await;
    assert!(code(&added).is_none(), "{added}");
    let replace = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "did": did(THIRD_ADMIN), "replace": true }),
    )
    .await;
    assert_eq!(
        code(&replace),
        Some("hcp/management-client/set:otherKeysListed"),
        "{replace}"
    );
    let malformed = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "add", "did": did(THIRD_ADMIN), "replace": true }),
    )
    .await;
    assert_eq!(code(&malformed), Some("malformedRequest"), "{malformed}");

    let rows = vta.audit.0.lock().unwrap().clone();
    let audited: Vec<&str> = rows
        .iter()
        .filter(|r| r.action == vta_hcp::management_client::SET_ACTION)
        .map(|r| r.outcome.as_str())
        .collect();
    assert_eq!(
        audited,
        [
            "set",
            "added",
            "primary",
            "removalRequested",
            "removalCancelled",
            "removalRequested",
            "removalApplied",
            "added"
        ],
        "{rows:?}"
    );
}

/// Run the sweep's removal pass a day and a minute from now, past the default
/// removal delay, so every removal pending is due.
async fn settle_due(vta: &Vta) {
    crate::operations::hcp::apply_due_removals(
        &vta.state,
        crate::clock::now()
            + std::time::Duration::from_hours(24)
            + std::time::Duration::from_mins(1),
    )
    .await;
}

/// While `[hcp] management_client` names the Management Client, the sweep
/// holds a due removal and `get` still lists it; once the configuration is
/// gone, the removal waits a fresh delay from that pass, then applies.
#[tokio::test]
async fn hcp_management_client_removals_are_held_under_config() {
    let vta = vta().await;
    two_keys(&vta).await;
    let asked = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(ADMIN) }),
    )
    .await;
    assert!(code(&asked).is_none(), "{asked}");
    let stored_at = asked["payload"]["pendingRemovals"][0]["effectiveAt"].clone();

    vta.state.config.write().await.hcp.management_client = Some(did(SECOND_ADMIN));
    settle_due(&vta).await;
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["source"], "config", "{got}");
    assert_eq!(
        got["payload"]["pendingRemovals"][0]["did"],
        did(ADMIN).as_str(),
        "{got}"
    );
    assert_eq!(
        got["payload"]["pendingRemovals"][0]["effectiveAt"],
        stored_at
    );

    vta.state.config.write().await.hcp.management_client = None;
    let released = crate::clock::now() + std::time::Duration::from_hours(48);
    crate::operations::hcp::apply_due_removals(&vta.state, released).await;
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(got["payload"]["source"], "store", "{got}");
    assert_eq!(got["payload"]["keys"].as_array().unwrap().len(), 2, "{got}");
    assert_eq!(
        got["payload"]["pendingRemovals"][0]["effectiveAt"],
        crate::clock::rfc3339_secs(released + std::time::Duration::from_hours(24))
    );
    crate::operations::hcp::apply_due_removals(
        &vta.state,
        released + std::time::Duration::from_hours(24) + std::time::Duration::from_mins(1),
    )
    .await;
    let got = management_client_get(&vta, SECOND_ADMIN).await;
    assert_eq!(got["payload"]["keys"].as_array().unwrap().len(), 1, "{got}");
    assert_eq!(got["payload"]["pendingRemovals"], json!([]));

    let rows = vta.audit.0.lock().unwrap().clone();
    let audited: Vec<&str> = rows
        .iter()
        .filter(|r| r.action == vta_hcp::management_client::SET_ACTION)
        .map(|r| r.outcome.as_str())
        .skip(2)
        .collect();
    assert_eq!(
        audited,
        [
            "removalRequested",
            "removalHeld",
            "removalResumed",
            "removalApplied"
        ],
        "{rows:?}"
    );
}

/// With several unrestricted admins and none set (`none`), `remove`,
/// `primary` and `cancelRemoval` are `notListed`.
#[tokio::test]
async fn hcp_management_client_acts_under_none_are_not_listed() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    for action in ["remove", "primary", "cancelRemoval"] {
        let refused = management_client_change(
            &vta,
            ADMIN,
            json!({ "action": action, "did": did(SECOND_ADMIN) }),
        )
        .await;
        assert_eq!(
            code(&refused),
            Some("hcp/management-client/set:notListed"),
            "{action}: {refused}"
        );
    }
}

/// At most `maxPendingRemovals` removals pending at once:
/// `tooManyPendingRemovals` with `details.maxPendingRemovals`.
#[tokio::test]
async fn hcp_management_client_too_many_pending_removals() {
    let vta = vta().await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    let max = vta_hcp::management_client::MAX_KEYS as u8;
    // Two former keys (0xE0, 0xE1), each added and then leaving by itself.
    for former in [0xE0u8, 0xE1] {
        seed_admin(&vta, former, Vec::new()).await;
        let added =
            management_client_change(&vta, ADMIN, json!({ "action": "add", "did": did(former) }))
                .await;
        assert!(code(&added).is_none(), "{added}");
        let left = management_client_change(
            &vta,
            former,
            json!({ "action": "remove", "did": did(former) }),
        )
        .await;
        assert!(code(&left).is_none(), "{left}");
    }
    for seed in 1..max {
        seed_admin(&vta, 0xD0 + seed, Vec::new()).await;
        let added = management_client_change(
            &vta,
            ADMIN,
            json!({ "action": "add", "did": did(0xD0 + seed) }),
        )
        .await;
        assert!(code(&added).is_none(), "{added}");
    }
    for seed in 1..max {
        let asked = management_client_change(
            &vta,
            ADMIN,
            json!({ "action": "remove", "did": did(0xD0 + seed) }),
        )
        .await;
        assert!(code(&asked).is_none(), "{asked}");
    }
    let mark = |seed: u8| json!({ "action": "remove", "did": did(seed), "compromised": true });
    let eighth = management_client_change(&vta, ADMIN, mark(0xE0)).await;
    assert!(code(&eighth).is_none(), "{eighth}");
    let ninth = management_client_change(&vta, ADMIN, mark(0xE1)).await;
    assert_eq!(
        code(&ninth),
        Some("hcp/management-client/set:tooManyPendingRemovals"),
        "{ninth}"
    );
    assert_eq!(
        ninth["payload"]["details"],
        json!({ "maxPendingRemovals": 8 })
    );
}

/// An add past `maxKeys` is `tooManyKeys` with `details.maxKeys`.
#[tokio::test]
async fn hcp_management_client_add_past_max_keys_is_too_many_keys() {
    let vta = vta().await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    for seed in 0..=vta_hcp::management_client::MAX_KEYS as u8 {
        seed_admin(&vta, 0xD0 + seed, Vec::new()).await;
    }
    for seed in 1..vta_hcp::management_client::MAX_KEYS as u8 {
        let added = management_client_change(
            &vta,
            ADMIN,
            json!({ "action": "add", "did": did(0xD0 + seed) }),
        )
        .await;
        assert!(code(&added).is_none(), "{added}");
    }
    let full =
        management_client_change(&vta, ADMIN, json!({ "action": "add", "did": did(0xD0) })).await;
    assert_eq!(
        code(&full),
        Some("hcp/management-client/set:tooManyKeys"),
        "{full}"
    );
    assert_eq!(full["payload"]["details"], json!({ "maxKeys": 8 }));
}

/// Any key on the list is the Management Client: the second key governs
/// (reads the audit log) and answers a grant request put to the primary.
#[tokio::test]
async fn hcp_any_listed_key_governs_and_answers_the_primarys_request() {
    let vta = vta().await;
    two_keys(&vta).await;
    let read = document(
        &vta,
        SECOND_ADMIN,
        uris::TASK_HCP_AUDIT_READ_0_1,
        json!({}),
        None,
    );
    let reply = didcomm(&vta, SECOND_ADMIN, &read).await;
    assert!(code(&reply).is_none(), "{reply}");

    let thread = "urn:uuid:thread-second-key";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    let (to, request) = consent_requests(&vta, thread).remove(0);
    assert_eq!(to, did(ADMIN), "put to the primary");
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uris::TASK_TASK_CONSENT_DECISION_0_2.parse().unwrap(),
        json!({
            "challenge": request["payload"]["challenge"],
            "payloadDigest": request["payload"]["payloadDigest"],
            "decision": "approve",
        }),
    );
    doc.issuer = Some(did(SECOND_ADMIN));
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    sign_as_for(SECOND_ADMIN, "assertionMethod", &mut doc);
    let decided = didcomm(&vta, SECOND_ADMIN, &doc).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");

    // A key that is not on the list governs nothing.
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    let read = document(
        &vta,
        THIRD_ADMIN,
        uris::TASK_HCP_AUDIT_READ_0_1,
        json!({}),
        None,
    );
    assert_eq!(
        code(&didcomm(&vta, THIRD_ADMIN, &read).await),
        Some("permissionDenied")
    );
}

async fn seen_entries(vta: &Vta, token: &str) -> usize {
    let q = document(
        vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(token),
        None,
    );
    tsp(vta, AGENT, &q).await["payload"]["entries"]
        .as_array()
        .map_or(0, Vec::len)
}

/// Provenance (question 82): an entry the second key wrote stays disclosed
/// after it leaves; marked compromised, it is withheld from the agent until
/// the person confirms it from a key that is not; the person's `subject.id`
/// is one whichever key writes.
#[tokio::test]
async fn hcp_a_compromised_keys_writes_are_withheld_until_confirmed() {
    let vta = vta().await;
    two_keys(&vta).await;
    let create = document(
        &vta,
        SECOND_ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let created = didcomm(&vta, SECOND_ADMIN, &create).await;
    assert!(code(&created).is_none(), "{created}");
    let id = created["payload"]["entry"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mine = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let mine = didcomm(&vta, ADMIN, &mine).await;
    assert_eq!(
        mine["payload"]["entry"]["subject"]["id"], created["payload"]["entry"]["subject"]["id"],
        "one person, whichever key writes"
    );

    let (token, _) = grant(&vta, "urn:uuid:thread-provenance").await;
    assert_eq!(seen_entries(&vta, &token).await, 2);
    // SECOND leaves by itself, at once.
    let removed = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(code(&removed).is_none(), "{removed}");
    assert_eq!(removed["payload"]["removed"], json!([did(SECOND_ADMIN)]));
    assert_eq!(
        seen_entries(&vta, &token).await,
        2,
        "a removed key's writes stay"
    );

    let marked = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN), "compromised": true }),
    )
    .await;
    assert!(code(&marked).is_none(), "{marked}");
    assert_eq!(marked["payload"]["changed"], true);
    assert_eq!(marked["payload"]["pendingRemovals"][0]["compromised"], true);
    assert_eq!(
        seen_entries(&vta, &token).await,
        2,
        "the mark waits the removal delay"
    );
    settle_due(&vta).await;
    assert_eq!(seen_entries(&vta, &token).await, 1, "withheld once marked");
    let got = management_client_get(&vta, ADMIN).await;
    assert_eq!(
        got["payload"]["formerKeys"][0]["compromised"], true,
        "{got}"
    );
    assert!(got["payload"]["formerKeys"][0]["compromisedSince"].is_string());

    let confirm = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CONFIRM_0_1,
        json!({ "entryId": id, "disposition": "confirmed", "expectedVersion": 1 }),
        None,
    );
    let confirmed = didcomm(&vta, ADMIN, &confirm).await;
    assert!(code(&confirmed).is_none(), "{confirmed}");
    assert_eq!(
        seen_entries(&vta, &token).await,
        2,
        "settled by a key that is not compromised"
    );
}

/// Context-sources provenance follows the key history (#1505): any listed
/// key writes for the person; a key that left, or one marked compromised
/// from before its write, does not; an admin never listed does not either.
#[tokio::test]
async fn hcp_context_items_provenance_follows_the_key_history() {
    let vta = vta().await;
    with_contexts(&vta, &["general"]).await;
    two_keys(&vta).await;
    let reply = set_sources(&vta, SECOND_ADMIN, json!([source("general")])).await;
    assert!(
        code(&reply).is_none(),
        "any listed key sets the sources: {reply}"
    );
    put_as(&vta, "user/a", Some(did(ADMIN))).await;
    put_as(&vta, "user/b", Some(did(SECOND_ADMIN))).await;
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    put_as(&vta, "user/c", Some(did(THIRD_ADMIN))).await;
    let declared = |items: &[crate::operations::hcp::ContextItem], k: &str| {
        items.iter().find(|i| i.key == k).unwrap().disclosable()
    };
    let items =
        crate::operations::hcp::context_items(&vta.state.memory_ks, &vta.state.hcp.stores, None)
            .await
            .unwrap();
    assert!(declared(&items, "user/a") && declared(&items, "user/b"));
    assert!(!declared(&items, "user/c"), "never listed");

    let removed = management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(code(&removed).is_none(), "{removed}");
    put_as(&vta, "user/d", Some(did(SECOND_ADMIN))).await;
    let items =
        crate::operations::hcp::context_items(&vta.state.memory_ks, &vta.state.hcp.stores, None)
            .await
            .unwrap();
    assert!(declared(&items, "user/b"), "written while listed");
    assert!(!declared(&items, "user/d"), "written after it left");

    let marked = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN), "compromised": true }),
    )
    .await;
    assert!(code(&marked).is_none(), "{marked}");
    settle_due(&vta).await;
    let items =
        crate::operations::hcp::context_items(&vta.state.memory_ks, &vta.state.hcp.stores, None)
            .await
            .unwrap();
    assert!(
        !declared(&items, "user/b"),
        "compromised from before the write"
    );
    assert!(declared(&items, "user/a"));
}

// ---- the one store (hcp-memory-one-store.md §9 phase 2) ------------------------

/// Design §3.4, §5: one item, read from both surfaces. What the person writes
/// through `vta/memory` into the source is an entry a granted query finds;
/// what another identity writes there is withheld from it and from the export,
/// and the Management Client's get marks it `model-inferred`; Keyring's
/// `hcp/entries/create` lands as a memory item under `hcp/<entryId>`; a
/// `vta/memory` overwrite is a new HCP version, a delete a withdrawal.
#[tokio::test]
async fn hcp_one_store_memory_and_hcp_read_one_item() {
    let vta = vta().await;
    let mut sources = default_sources();
    sources.sources[0].default_category = "preferences".into();
    vta.state
        .hcp
        .stores
        .put_context_sources(&sources)
        .await
        .unwrap();
    let store = crate::operations::hcp::one_store(&vta.state);

    let person = hcp::memory_writer(&vta.state, &did(ADMIN)).await;
    assert!(person.person, "the sole admin is the Management Client");
    store
        .memory_put(
            "general",
            "user/seat",
            "Prefers a window seat",
            None,
            &person,
        )
        .await
        .unwrap();
    let agent = hcp::memory_writer(&vta.state, &did(READER)).await;
    assert!(!agent.person);
    store
        .memory_put("general", "user/meal", "Window seat meals", None, &agent)
        .await
        .unwrap();

    let (token, _) = grant(&vta, "urn:uuid:thread-one-store").await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        query(&token),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    let entries = reply["payload"]["entries"].as_array().cloned().unwrap();
    assert_eq!(entries.len(), 1, "only the person's: {reply}");
    assert_eq!(entries[0]["content"]["value"], "Prefers a window seat");

    // The agent's write: in the Management Client's view, marked.
    let hidden = vta
        .state
        .hcp
        .stores
        .entries_managed()
        .await
        .unwrap()
        .into_iter()
        .find(|e| matches!(e.author, vta_hcp::model::EntryAuthorRecord::Memory { .. }))
        .expect("the agent's write is held");
    let get = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_GET_0_2,
        json!({ "entryId": hidden.id.as_str(), "purpose": PURPOSE }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &get).await;
    assert!(code(&reply).is_none(), "get: {reply}");
    assert_eq!(
        reply["payload"]["entry"]["record"]["metadata"]["hiddenFromContextClients"],
        "model-inferred"
    );
    let export = document(&vta, ADMIN, uris::TASK_HCP_EXPORT_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &export).await;
    let exported = reply["payload"]["export"]["entries"]
        .as_array()
        .cloned()
        .unwrap_or_else(|| panic!("export: {reply}"));
    assert!(
        exported.iter().all(|e| e["id"] != hidden.id.as_str()),
        "withheld from the export: {reply}"
    );

    // Keyring's create is a memory item.
    let id = keyring_creates(&vta).await;
    let key = format!("hcp/{id}");
    let (found, _, _) = crate::operations::memory::get_many(
        &vta.state.memory_ks,
        "general",
        std::slice::from_ref(&key),
        false,
    )
    .await
    .unwrap();
    assert_eq!(found[0].value, Some(json!("Vegetarian")));

    // A memory overwrite is version 2; a delete withdraws, versions kept.
    store
        .memory_put("general", &key, "Vegan", None, &person)
        .await
        .unwrap();
    let eid = vta_hcp::model::EntryId::new(&id);
    let e = vta.state.hcp.stores.entry(&eid).await.unwrap().unwrap();
    assert_eq!(e.version.get(), 2);
    assert_eq!(
        vta.state
            .hcp
            .stores
            .entry_versions(&eid)
            .await
            .unwrap()
            .len(),
        1
    );
    let admin = did(ADMIN);
    store
        .memory_delete_with("general", &key, None, &admin, || {
            hcp::is_management_key(&vta.state, &admin)
        })
        .await
        .unwrap();
    let e = vta.state.hcp.stores.entry(&eid).await.unwrap().unwrap();
    assert!(!e.is_active());
    assert_eq!(
        serde_json::to_value(&e.write).unwrap()["content"]["value"],
        "Vegan",
        "the withdrawn content lives in the sidecar"
    );
}

/// `hcp/context-sources/set`, rule 6: with no source, `hcp/entries/create`
/// has nowhere to put an entry and is `permissionDenied`, nothing stored.
#[tokio::test]
async fn hcp_one_store_create_with_no_source_is_permission_denied() {
    let vta = vta().await;
    vta.state
        .hcp
        .stores
        .directives()
        .remove("ctxsrc:setting")
        .await
        .unwrap();
    let create = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &create).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert!(
        vta.state
            .hcp
            .stores
            .entries_managed()
            .await
            .unwrap()
            .is_empty()
    );
}

// ---- who withdraws through vta/memory (hcp-memory-one-store.md §10 item 22) ----

/// `vta/memory` put 0.1 of `value` at `key` in `general`, as `seed`.
async fn memory_put_as(vta: &Vta, seed: u8, key: &str, value: &str) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_VTA_MEMORY_PUT_0_1,
        json!({ "contextId": "general", "key": key, "value": value }),
        None,
    );
    didcomm(vta, seed, &doc).await
}

/// `vta/memory` delete 0.1 of `key` in `general`, as `seed`.
async fn memory_delete_as(vta: &Vta, seed: u8, key: &str) -> Value {
    let doc = document(
        vta,
        seed,
        uris::TASK_VTA_MEMORY_DELETE_0_1,
        json!({ "contextId": "general", "key": key }),
        None,
    );
    didcomm(vta, seed, &doc).await
}

/// The entry, in the Management Client's view, whose content is `value`.
async fn entry_holding(vta: &Vta, value: &str) -> vta_hcp::model::EntryRecord {
    vta.state
        .hcp
        .stores
        .entries_managed()
        .await
        .unwrap()
        .into_iter()
        .find(|e| serde_json::to_value(&e.write).unwrap()["content"]["value"] == value)
        .unwrap_or_else(|| panic!("an entry holding {value}"))
}

/// Whether `key` in `general` is a live memory item.
async fn item_live(vta: &Vta, key: &str) -> bool {
    let (found, _, _) = crate::operations::memory::get_many(
        &vta.state.memory_ks,
        "general",
        &[key.to_owned()],
        true,
    )
    .await
    .unwrap();
    found.first().is_some_and(|r| !r.deleted)
}

/// Design §10 item 22: a `vta/memory/delete` that would withdraw an HCP entry
/// is served only for the person's Management Client (any key of the list in
/// effect) or the entry's writer, its creator. Another admin is refused
/// `permissionDenied` with the one fixed message, the item and the entry
/// untouched, also after it overwrote the entry. A delete of
/// an item that is not an entry is unchanged.
#[tokio::test]
async fn hcp_one_store_a_memory_delete_withdraws_only_for_the_management_client_or_the_writer() {
    let vta = vta().await;
    const OTHER_ADMIN: u8 = 0xC3;
    const THIRD_ADMIN: u8 = 0xC5;
    seed_admin(&vta, OTHER_ADMIN, Vec::new()).await;
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));

    for (seed, key, value) in [
        (ADMIN, "user/a", "the person's"),
        (OTHER_ADMIN, "user/c", "the other admin's"),
        (OTHER_ADMIN, "user/d", "the other admin's, for the person"),
        // `credential/` is never an entry (a provider exclusion).
        (ADMIN, "credential/x", "a plain item"),
    ] {
        let reply = memory_put_as(&vta, seed, key, value).await;
        assert!(code(&reply).is_none(), "put {key}: {reply}");
    }
    let plain_is_entry = vta
        .state
        .hcp
        .stores
        .entries_managed()
        .await
        .unwrap()
        .iter()
        .any(|e| serde_json::to_value(&e.write).unwrap()["content"]["value"] == "a plain item");
    assert!(!plain_is_entry, "the plain item is not an entry");

    // Neither the Management Client nor the writer: refused, nothing changed.
    for seed in [THIRD_ADMIN, OTHER_ADMIN] {
        let reply = memory_delete_as(&vta, seed, "user/a").await;
        assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
        assert_eq!(
            reply["payload"]["message"],
            crate::operations::hcp_one_store::WITHDRAW_REFUSED
        );
        assert!(item_live(&vta, "user/a").await, "the item is still there");
        assert!(entry_holding(&vta, "the person's").await.is_active());
    }
    let reply = memory_delete_as(&vta, THIRD_ADMIN, "user/c").await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert!(entry_holding(&vta, "the other admin's").await.is_active());

    // Overwriting another's entry does not make the overwriter its writer:
    // the creator (version 1's author) is.
    let reply = memory_put_as(&vta, THIRD_ADMIN, "user/a", "overwritten").await;
    assert!(code(&reply).is_none(), "overwrite: {reply}");
    let reply = memory_delete_as(&vta, THIRD_ADMIN, "user/a").await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert_eq!(
        reply["payload"]["message"],
        crate::operations::hcp_one_store::WITHDRAW_REFUSED
    );
    assert!(item_live(&vta, "user/a").await, "the item is still there");
    let overwritten = entry_holding(&vta, "overwritten").await;
    assert!(overwritten.is_active(), "the entry stays");
    assert_eq!(overwritten.version.get(), 2);

    // A plain item: anyone with memory write deletes it, as before.
    let reply = memory_delete_as(&vta, THIRD_ADMIN, "credential/x").await;
    assert!(code(&reply).is_none(), "plain delete: {reply}");
    assert!(!item_live(&vta, "credential/x").await);

    // The writer withdraws its own entry.
    let reply = memory_delete_as(&vta, OTHER_ADMIN, "user/c").await;
    assert!(code(&reply).is_none(), "the writer: {reply}");
    assert!(!item_live(&vta, "user/c").await);
    assert!(!entry_holding(&vta, "the other admin's").await.is_active());

    // The Management Client withdraws its own entry and another's.
    for key in ["user/a", "user/d"] {
        let reply = memory_delete_as(&vta, ADMIN, key).await;
        assert!(
            code(&reply).is_none(),
            "the Management Client, {key}: {reply}"
        );
        assert!(!item_live(&vta, key).await);
    }
    assert!(!entry_holding(&vta, "overwritten").await.is_active());
    assert!(
        !entry_holding(&vta, "the other admin's, for the person")
            .await
            .is_active()
    );
}

/// Design §10 item 22: a Management Client key holds no creator's right. A
/// key that wrote an entry while listed, then removed from the stored list
/// (its admin ACL kept), is refused the withdrawal; a key the stored list
/// names (no `[hcp] management_client`) withdraws an entry another wrote.
#[tokio::test]
async fn hcp_one_store_a_removed_key_cannot_withdraw_what_it_wrote_while_listed() {
    let vta = vta().await;
    assert!(
        vta.state
            .config
            .read()
            .await
            .hcp
            .management_client
            .is_none()
    );
    two_keys(&vta).await;
    const OTHER_ADMIN: u8 = 0xC3;
    seed_admin(&vta, OTHER_ADMIN, Vec::new()).await;
    for (seed, key, value) in [
        (SECOND_ADMIN, "user/s", "written while listed"),
        (OTHER_ADMIN, "user/o", "an unlisted admin's"),
    ] {
        let reply = memory_put_as(&vta, seed, key, value).await;
        assert!(code(&reply).is_none(), "put {key}: {reply}");
    }
    assert!(matches!(
        entry_holding(&vta, "written while listed").await.author,
        vta_hcp::model::EntryAuthorRecord::Person { .. }
    ));

    // The stored list is the source: SECOND_ADMIN, listed there, withdraws
    // an entry another admin wrote.
    let reply = memory_delete_as(&vta, SECOND_ADMIN, "user/o").await;
    assert!(code(&reply).is_none(), "a stored-list key: {reply}");
    assert!(!entry_holding(&vta, "an unlisted admin's").await.is_active());

    // Removed from the list, admin ACL kept: its own entry is refused.
    let removed = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(code(&removed).is_none(), "{removed}");
    // The removal waits its delay (#1506); let it apply.
    settle_due(&vta).await;
    assert!(
        !hcp::is_management_key(&vta.state, &did(SECOND_ADMIN))
            .await
            .unwrap(),
        "off the list"
    );
    assert!(
        crate::acl::get_acl_entry(&vta.state.acl_ks, &did(SECOND_ADMIN))
            .await
            .unwrap()
            .is_some(),
        "the admin ACL is kept"
    );
    let reply = memory_delete_as(&vta, SECOND_ADMIN, "user/s").await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert_eq!(
        reply["payload"]["message"],
        crate::operations::hcp_one_store::WITHDRAW_REFUSED
    );
    assert!(item_live(&vta, "user/s").await);
    assert!(
        entry_holding(&vta, "written while listed")
            .await
            .is_active()
    );
    // The key still listed withdraws it.
    let reply = memory_delete_as(&vta, ADMIN, "user/s").await;
    assert!(code(&reply).is_none(), "{reply}");
    assert!(
        !entry_holding(&vta, "written while listed")
            .await
            .is_active()
    );
}

/// Design §10 item 22: where an entry's version 1 is not kept, its creator
/// is unknown, and only the Management Client withdraws it: the creator's
/// delete is refused and the entry stays.
#[tokio::test]
async fn hcp_one_store_a_creator_whose_first_version_is_gone_cannot_withdraw() {
    let vta = vta().await;
    vta.state.config.write().await.hcp.management_client = Some(did(ADMIN));
    const OTHER_ADMIN: u8 = 0xC3;
    seed_admin(&vta, OTHER_ADMIN, Vec::new()).await;
    for value in ["first", "second"] {
        let reply = memory_put_as(&vta, OTHER_ADMIN, "user/v", value).await;
        assert!(code(&reply).is_none(), "{reply}");
    }
    let e = entry_holding(&vta, "second").await;
    assert_eq!(e.version.get(), 2);
    vta.state
        .memory_ks
        .remove(crate::operations::hcp_one_store::version_key(
            "general", &e.id, 1,
        ))
        .await
        .unwrap();
    let reply = memory_delete_as(&vta, OTHER_ADMIN, "user/v").await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert!(item_live(&vta, "user/v").await);
    assert!(entry_holding(&vta, "second").await.is_active());
    let reply = memory_delete_as(&vta, ADMIN, "user/v").await;
    assert!(code(&reply).is_none(), "the Management Client: {reply}");
}

// ---- the agent's create under a write grant (hcp.md §4.3) -----------------------

/// A grant for the agent on `thread` with `actions` on `preferences`: its
/// token and the person's pairwise `subject.id` under it.
async fn grant_with_actions(vta: &Vta, thread: &str, actions: &[&str]) -> (String, String) {
    let mut payload = grant_request();
    payload["access"][0]["actions"] = json!(actions);
    let held = request_grant_at(
        vta,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        thread,
        payload.clone(),
    )
    .await;
    assert!(is_next_step(&held), "held: {held}");
    let mut asked = consent_requests(vta, thread);
    assert_eq!(asked.len(), 1, "the person is asked once");
    let (_, request) = asked.remove(0);
    let decided = decide(vta, &request, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    let reply = request_grant_at(vta, uris::TASK_HCP_GRANTS_REQUEST_0_1, thread, payload).await;
    let token = reply["payload"]["accessToken"]
        .as_str()
        .unwrap_or_else(|| panic!("a token: {reply}"))
        .to_owned();
    let subject = reply
        .pointer("/payload/grant/subject/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a subject: {reply}"))
        .to_owned();
    (token, subject)
}

/// The suite's `hcp/entries/create`, "Authorization": the agent, holding no
/// ACL entry, creates an entry under a grant that lets it write the
/// category; the entry is the client's. The provenance rule still holds: its
/// `model-inferred` create is refused (HCP 15.1).
#[tokio::test]
async fn hcp_5_2_3_the_agent_creates_under_a_write_grant_with_no_acl_entry() {
    let vta = vta().await;
    assert!(
        crate::acl::get_acl_entry(&vta.state.acl_ks, &did(AGENT))
            .await
            .unwrap()
            .is_none(),
        "the agent holds no ACL entry"
    );
    let (token, subject) =
        grant_with_actions(&vta, "urn:uuid:thread-agent-write", &["read", "write"]).await;

    let mut inferred = entry(Some(&token));
    inferred["subject"]["id"] = json!(subject);
    inferred["assertion"] = json!({ "declarationType": "model-inferred", "confidence": "low" });
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        inferred,
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("malformedRequest"), "{reply}");
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());

    let mut body = entry(Some(&token));
    body["subject"]["id"] = json!(subject);
    let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(code(&reply).is_none(), "create: {reply}");
    assert!(reply["payload"]["entry"]["ref"].is_string(), "{reply}");
    let stored = vta.state.hcp.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 1);
    assert!(
        matches!(
            stored[0].author,
            vta_hcp::model::EntryAuthorRecord::Client { .. }
        ),
        "the client's entry: {:?}",
        stored[0].author
    );

    // 0.2, under the grant's purpose, too.
    let mut body = entry(Some(&token));
    body["subject"]["id"] = json!(subject);
    body["content"]["value"] = json!("Pescatarian");
    body["purpose"] = json!(PURPOSE);
    let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_2, body, None);
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(code(&reply).is_none(), "create 0.2: {reply}");
    assert_eq!(vta.state.hcp.stores.entries().await.unwrap().len(), 2);
}

/// The agent's create with no grant (no `accessToken`: the Management
/// Client's form, which a zero-authority sender is not), or under a grant
/// that only reads, is `permissionDenied`, with a row and nothing stored.
#[tokio::test]
async fn hcp_5_2_3_the_agent_create_without_a_write_grant_is_permission_denied() {
    let vta = vta().await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        entry(None),
        None,
    );
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "no grant: {reply}");
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(NotManagementClient)")
    );
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());

    let (token, subject) = grant_with_actions(&vta, "urn:uuid:thread-agent-read", &["read"]).await;
    let mut body = entry(Some(&token));
    body["subject"]["id"] = json!(subject);
    let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = tsp(&vta, AGENT, &doc).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "read-only: {reply}");
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert!(
        row.event
            .refusal
            .as_deref()
            .is_some_and(|r| r.starts_with("OutsideGrant")),
        "{:?}",
        row.event.refusal
    );
    assert!(vta.state.hcp.stores.entries().await.unwrap().is_empty());
}

/// `vta`'s provider policy with the per-client entry cap at `max`, as
/// `[hcp] max_entries_per_client` sets it.
fn cap_entries(vta: &mut Vta, max: u64) {
    let mut policy = (*vta.state.hcp.policy).clone();
    policy.max_entries_per_client = max;
    vta.state.hcp.policy = Arc::new(policy);
}

/// The agent's create of `value` under `token`, for `subject`.
async fn agent_creates(vta: &Vta, token: &str, subject: &str, value: &str) -> Value {
    let mut body = entry(Some(token));
    body["subject"]["id"] = json!(subject);
    body["content"]["value"] = json!(value);
    let doc = document(vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    tsp(vta, AGENT, &doc).await
}

/// The per-client cap (`[hcp] max_entries_per_client`): at the cap the
/// agent's create is refused `unavailable` with `retryAfter` (the create
/// spec's "rate limited" row, HCP 5.5), with a denied `context.created` row
/// and nothing stored; withdrawing one of its entries frees a slot; the
/// Management Client's creates are not counted and never refused for it.
#[tokio::test]
async fn hcp_5_5_the_agent_is_refused_past_its_entry_cap_and_a_withdrawal_frees_a_slot() {
    let mut vta = vta().await;
    cap_entries(&mut vta, 2);
    let (token, subject) =
        grant_with_actions(&vta, "urn:uuid:thread-agent-cap", &["read", "write"]).await;

    let first = agent_creates(&vta, &token, &subject, "Vegetarian").await;
    assert!(code(&first).is_none(), "first: {first}");
    let second = agent_creates(&vta, &token, &subject, "Window seat").await;
    assert!(code(&second).is_none(), "second: {second}");

    let refused = agent_creates(&vta, &token, &subject, "Aisle seat").await;
    assert_eq!(code(&refused), Some("unavailable"), "{refused}");
    assert_eq!(
        refused.pointer("/payload/message").and_then(Value::as_str),
        Some(vta_hcp::error::ENTRY_LIMIT_MESSAGE)
    );
    assert_eq!(refused.pointer("/payload/retryable"), Some(&json!(true)));
    let retry_after = refused
        .pointer("/payload/retryAfter")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("retryAfter: {refused}"));
    assert!(
        affinidi_time::parse_rfc3339(retry_after).unwrap() > crate::clock::now(),
        "{retry_after}"
    );
    let row = denied_row(&vta, HcpEventKind::ContextCreated).await;
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("EntryLimitReached { max_entries: 2 }")
    );
    let stored = vta.state.hcp.stores.entries().await.unwrap();
    assert_eq!(stored.len(), 2, "nothing stored past the cap");
    assert!(
        stored
            .iter()
            .all(|e| serde_json::to_value(&e.write).unwrap()["content"]["value"] != "Aisle seat"),
        "the refused content is nowhere"
    );
    let created = index(&vta)
        .await
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::ContextCreated && r.event.outcome == EventOutcome::Success
        })
        .count();
    assert_eq!(created, 2, "no success row for the refused create");

    // The Management Client is not counted: it creates past the cap.
    for value in ["Keyring one", "Keyring two", "Keyring three"] {
        let mut body = entry(None);
        body["content"]["value"] = json!(value);
        let doc = document(&vta, ADMIN, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
        let reply = didcomm(&vta, ADMIN, &doc).await;
        assert!(code(&reply).is_none(), "the Management Client: {reply}");
    }
    let refused = agent_creates(&vta, &token, &subject, "Aisle seat").await;
    assert_eq!(
        code(&refused),
        Some("unavailable"),
        "still at the cap: {refused}"
    );

    // Withdrawing one of the agent's entries frees a slot.
    let r#ref = first
        .pointer("/payload/entry/ref")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a ref: {first}"));
    let withdraw = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_WITHDRAW_0_1,
        json!({ "ref": r#ref, "reason": "Out of date.", "accessToken": token }),
        None,
    );
    let reply = tsp(&vta, AGENT, &withdraw).await;
    assert!(code(&reply).is_none(), "withdraw: {reply}");
    let again = agent_creates(&vta, &token, &subject, "Aisle seat").await;
    assert!(code(&again).is_none(), "a slot is free: {again}");
    let refused = agent_creates(&vta, &token, &subject, "Exit row").await;
    assert_eq!(
        code(&refused),
        Some("unavailable"),
        "at the cap again: {refused}"
    );
}

// ---- VC Evidence through the one store (hcp-memory-one-store.md §10 item 12)

/// The agent's grant on `thread`, with the person's pairwise `subject.id`
/// under it (a content credential is about that subject, HCP 14.2).
async fn grant_with_subject(vta: &Vta, thread: &str) -> (String, String) {
    let (_, decided) = hold_and_decide(vta, thread, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided}");
    let reply = request_grant(vta, thread).await;
    let token = reply["payload"]["accessToken"].as_str().unwrap().to_owned();
    let subject = reply
        .pointer("/payload/grant/subject/id")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("a subject: {reply}"))
        .to_owned();
    (token, subject)
}

/// H3 with the one store: the agent, as a credential's issuer, creates a VC
/// Evidence entry under its grant; it is stored as a memory item of the
/// source, and Keyring's get returns the credential, which still verifies.
/// The issuer revises it with a new credential. A `vta/memory/put` on the
/// item, by the person, is `permissionDenied` and changes nothing; a hard
/// delete erases the item.
#[tokio::test]
async fn hcp_14_a_vc_evidence_entry_lives_in_the_one_store() {
    use crate::operations::hcp_one_store::vc_fixtures::{credential, signed, vc_write, verifies};
    let vta = vta().await;
    // A client that holds an ACL entry, so it reaches `hcp/entries/create`.
    seed_acl_entry(
        &vta.state.acl_ks,
        &did(AGENT),
        crate::acl::Role::Reader,
        Vec::new(),
    )
    .await;
    let (token, subject) = grant_with_subject(&vta, "urn:uuid:thread-vc").await;
    let now = crate::clock::now();
    let cred = signed(credential(AGENT, &subject, "Member", None, now), AGENT, now).await;
    let mut body = vc_write(&cred, &subject);
    body["accessToken"] = json!(token);
    let doc = document(&vta, AGENT, uris::TASK_HCP_ENTRIES_CREATE_0_1, body, None);
    let reply = tsp(&vta, AGENT, &doc).await;
    assert!(code(&reply).is_none(), "create: {reply}");
    let r#ref = reply["payload"]["entry"]["ref"].clone();
    let entries = vta.state.hcp.stores.entries().await.unwrap();
    assert_eq!(entries.len(), 1);
    let id = entries[0].id.as_str().to_owned();

    // Keyring's get: the credential as issued, verified, still verifying.
    let get = |vta: &Vta| {
        document(
            vta,
            ADMIN,
            uris::TASK_HCP_ENTRIES_GET_0_2,
            json!({ "entryId": id, "purpose": PURPOSE }),
            None,
        )
    };
    let reply = didcomm(&vta, ADMIN, &get(&vta)).await;
    assert!(code(&reply).is_none(), "get: {reply}");
    let e = &reply["payload"]["entry"];
    assert_eq!(
        e["content"]["profile"],
        vta_hcp::vc_evidence::VC_EVIDENCE_PROFILE
    );
    assert_eq!(e["assertion"]["declarationType"], "issuer-attested");
    assert_eq!(e["evidence"][0]["credential"], cred);
    assert_eq!(e["evidence"][0]["verification"]["result"], "verified");
    assert!(verifies(&e["evidence"][0]["credential"]).await);

    // The issuer revises it with a new credential.
    let now = crate::clock::now();
    let cred2 = signed(
        credential(AGENT, &subject, "Officer", None, now),
        AGENT,
        now,
    )
    .await;
    let revise = document(
        &vta,
        AGENT,
        uris::TASK_HCP_ENTRIES_REVISE_0_1,
        json!({
            "accessToken": token,
            "ref": r#ref,
            "expectedVersion": 1,
            "reason": "promoted",
            "content": { "profile": vta_hcp::vc_evidence::VC_EVIDENCE_PROFILE, "evidence": 0 },
            "evidence": [{ "role": "content", "type": "verifiable-credential", "credential": cred2 }],
        }),
        None,
    );
    let reply = tsp(&vta, AGENT, &revise).await;
    assert!(code(&reply).is_none(), "revise: {reply}");
    let reply = didcomm(&vta, ADMIN, &get(&vta)).await;
    let e = &reply["payload"]["entry"];
    assert_eq!(e["record"]["version"], 2, "{reply}");
    assert_eq!(e["evidence"][0]["credential"], cred2);
    assert!(verifies(&e["evidence"][0]["credential"]).await);

    // A `vta/memory/put` on the item, by the person: refused, nothing written.
    let key = format!("hcp/{id}");
    let item = |vta: &Vta| {
        let ks = vta.state.memory_ks.clone();
        let key = key.clone();
        async move {
            crate::operations::memory::get_many(&ks, "general", &[key], true)
                .await
                .unwrap()
                .0
                .remove(0)
        }
    };
    let before = item(&vta).await;
    assert_eq!(
        before.value,
        Some(Value::String(serde_json::to_string(&cred2).unwrap())),
        "the item holds the credential as verified"
    );
    let put = document(
        &vta,
        ADMIN,
        uris::TASK_VTA_MEMORY_PUT_0_1,
        json!({ "contextId": "general", "key": key, "value": "{\"forged\":true}" }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &put).await;
    assert_eq!(code(&reply), Some("permissionDenied"), "{reply}");
    assert_eq!(item(&vta).await.version, before.version);
    let reply = didcomm(&vta, ADMIN, &get(&vta)).await;
    assert_eq!(
        reply["payload"]["entry"]["evidence"][0]["credential"],
        cred2
    );

    // A hard delete erases it.
    let doc = document(
        &vta,
        ADMIN,
        uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
        json!({ "entryId": id }),
        None,
    );
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "hard-delete: {reply}");
    let gone = item(&vta).await;
    assert!(gone.deleted && gone.value.is_none());
    assert!(
        vta.state
            .hcp
            .stores
            .entries_managed()
            .await
            .unwrap()
            .is_empty()
    );
}

// ---- removal notices (`hcp/management-client/removal-notice`) --------------

/// The removal notices pushed since the last drain: `(recipient, document)`.
fn removal_notices(vta: &Vta) -> Vec<(String, Value)> {
    crate::messaging::push::take_pushes(&vta.state)
        .into_iter()
        .filter(|p| {
            p.body["type"] == uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
                || p.body["type"] == uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2
                || p.body["type"] == uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3
        })
        .map(|p| (p.recipient_did, p.body))
        .collect()
}

/// One event's notices: each recipient once, in any order, each a signed
/// document from the VTA on its own thread, all under one `noticeId`.
fn one_event(notices: &[(String, Value)], event: &str, to: &[String]) -> Value {
    let mut told: Vec<&str> = notices.iter().map(|(r, _)| r.as_str()).collect();
    told.sort_unstable();
    let mut want: Vec<&str> = to.iter().map(String::as_str).collect();
    want.sort_unstable();
    assert_eq!(told, want, "{notices:?}");
    let first = &notices[0].1;
    let mut threads = std::collections::HashSet::new();
    for (recipient, doc) in notices {
        assert_eq!(doc["payload"]["event"], event, "{doc}");
        assert_eq!(
            doc["type"],
            uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
            "a notice naming only short DIDs goes at 0.1: {doc}"
        );
        assert_eq!(doc["payload"]["noticeId"], first["payload"]["noticeId"]);
        assert_eq!(doc["recipient"], recipient.as_str());
        assert!(doc.get("proof").is_some(), "signed: {doc}");
        assert!(threads.insert(doc["threadId"].as_str().unwrap().to_owned()));
    }
    first["payload"].clone()
}

/// Each removal event (requested, cancelled, applied) is told to every
/// listed key and the target, though the push fails (no messaging session
/// here): the change stands, and each recipient's send is audited.
#[tokio::test]
async fn hcp_management_client_removal_events_are_told_to_every_key_and_the_target() {
    let vta = vta().await;
    two_keys(&vta).await;
    assert!(removal_notices(&vta).is_empty(), "an add is no removal");
    let both = [did(ADMIN), did(SECOND_ADMIN)];
    let remove_admin = json!({ "action": "remove", "did": did(ADMIN) });

    let asked = management_client_change(&vta, SECOND_ADMIN, remove_admin.clone()).await;
    assert!(code(&asked).is_none(), "{asked}");
    let p = one_event(&removal_notices(&vta), "requested", &both);
    assert_eq!(p["removal"]["did"], did(ADMIN).as_str());
    assert_eq!(p["removal"]["requestedBy"], did(SECOND_ADMIN).as_str());
    assert_eq!(
        p["removal"]["effectiveAt"],
        asked["payload"]["pendingRemovals"][0]["effectiveAt"]
    );

    let cancelled = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "cancelRemoval", "did": did(ADMIN) }),
    )
    .await;
    assert!(code(&cancelled).is_none(), "{cancelled}");
    let p = one_event(&removal_notices(&vta), "cancelled", &both);
    assert_eq!(p["cancelledBy"], did(ADMIN).as_str());

    // A refusal records nothing and tells no one.
    let none = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "cancelRemoval", "did": did(ADMIN) }),
    )
    .await;
    assert!(code(&none).is_some(), "{none}");
    assert!(removal_notices(&vta).is_empty());

    management_client_change(&vta, SECOND_ADMIN, remove_admin).await;
    removal_notices(&vta);
    settle_due(&vta).await;
    one_event(&removal_notices(&vta), "applied", &both);
    let got = management_client_get(&vta, SECOND_ADMIN).await;
    assert_eq!(got["payload"]["keys"].as_array().unwrap().len(), 1, "{got}");

    let rows = vta.audit.0.lock().unwrap().clone();
    let sent: Vec<&str> = rows
        .iter()
        .filter(|r| r.action == vta_hcp::management_client::NOTICE_ACTION)
        .map(|r| r.outcome.as_str())
        .collect();
    // requested, cancelled, requested, applied: two recipients each.
    assert_eq!(sent.len(), 8, "{rows:?}");
    assert!(sent.iter().all(|o| *o == "notQueued"), "{sent:?}");
    let set: Vec<&str> = rows
        .iter()
        .filter(|r| r.action == vta_hcp::management_client::SET_ACTION)
        .map(|r| r.outcome.as_str())
        .skip(2)
        .collect();
    assert_eq!(
        set,
        [
            "removalRequested",
            "removalCancelled",
            "removalRequested",
            "removalApplied"
        ],
        "every change recorded though no notice was queued"
    );
}

/// Held under config: told to the configured key, the stored keys and the
/// target; resumed once the configuration is gone.
#[tokio::test]
async fn hcp_management_client_held_and_resumed_removals_are_told() {
    let vta = vta().await;
    two_keys(&vta).await;
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(ADMIN) }),
    )
    .await;
    removal_notices(&vta);
    vta.state.config.write().await.hcp.management_client = Some(did(THIRD_ADMIN));
    settle_due(&vta).await;
    one_event(
        &removal_notices(&vta),
        "held",
        &[did(THIRD_ADMIN), did(ADMIN), did(SECOND_ADMIN)],
    );
    vta.state.config.write().await.hcp.management_client = None;
    crate::operations::hcp::apply_due_removals(
        &vta.state,
        crate::clock::now() + std::time::Duration::from_hours(48),
    )
    .await;
    one_event(
        &removal_notices(&vta),
        "resumed",
        &[did(ADMIN), did(SECOND_ADMIN)],
    );
}

/// The recipient's acknowledgement ends delivery to it; another key's is
/// ignored; a non-retryable error ends it too, a retryable one does not.
#[tokio::test]
async fn hcp_management_client_removal_notice_is_settled_by_its_recipient() {
    let vta = vta().await;
    two_keys(&vta).await;
    management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(ADMIN) }),
    )
    .await;
    let notices = removal_notices(&vta);
    let to = |seed: u8| {
        notices
            .iter()
            .find(|(r, _)| *r == did(seed))
            .map(|(_, d)| d.clone())
            .unwrap()
    };
    let (to_admin, to_second) = (to(ADMIN), to(SECOND_ADMIN));
    let owed = |doc: Value| {
        let state = vta.state.clone();
        async move { hcp::notice_still_owed(&state, &doc).await }
    };
    assert!(owed(to_admin.clone()).await && owed(to_second.clone()).await);

    let ack = format!(
        "{}#response",
        uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
    );
    // SECOND answers on ADMIN's thread: ignored.
    answer_notice(&vta, SECOND_ADMIN, &to_admin, &ack, json!({})).await;
    assert!(owed(to_admin.clone()).await);
    answer_notice(&vta, ADMIN, &to_admin, &ack, json!({})).await;
    assert!(!owed(to_admin).await, "acknowledged");

    let error_type = "https://trusttasks.org/spec/trust-task-error/0.5";
    answer_notice(
        &vta,
        SECOND_ADMIN,
        &to_second,
        error_type,
        json!({ "code": "unavailable", "message": "busy", "retryable": true }),
    )
    .await;
    assert!(owed(to_second.clone()).await, "retried");
    let refusal = json!({ "code": "permissionDenied", "message": "no", "retryable": false });
    // An error the key did not sign ends nothing: the notice stays owed.
    for (what, error) in unproven_errors(&vta, SECOND_ADMIN, ADMIN, &to_second, &refusal) {
        assert!(
            receive_from(&vta, SECOND_ADMIN, &error).await.is_empty(),
            "an error is not answered: {what}"
        );
        assert!(owed(to_second.clone()).await, "{what}");
    }
    answer_notice(&vta, SECOND_ADMIN, &to_second, error_type, refusal).await;
    assert!(!owed(to_second).await, "refused");
}

/// A removal notice whose first attempt could not be queued (no messaging
/// session here) is queued again by the push sweep, once past the requeue
/// grace, as a fresh signed attempt on the same thread with the same
/// payload; the recipient's acknowledgement ends it, and nothing is queued
/// after.
#[tokio::test]
async fn hcp_management_client_removal_notice_not_queued_is_queued_again_and_acknowledged() {
    let vta = vta().await;
    two_keys(&vta).await;
    management_client_change(
        &vta,
        SECOND_ADMIN,
        json!({ "action": "remove", "did": did(ADMIN) }),
    )
    .await;
    let first = removal_notices(&vta)
        .into_iter()
        .find(|(r, _)| *r == did(ADMIN))
        .map(|(_, d)| d)
        .unwrap();
    let thread = first["threadId"].as_str().unwrap().to_owned();
    assert!(
        vti_common::trust_task_push::unsettled_threads(&vta.state.trust_task_pushes_ks)
            .await
            .unwrap()
            .is_empty(),
        "the first attempt was never queued"
    );
    crate::operations::hcp::requeue_removal_notices(&vta.state).await;
    assert!(
        removal_notices(&vta).is_empty(),
        "not while the first attempt may still be queueing"
    );

    // Both deliveries' first attempts were five minutes ago.
    for mut row in vta.state.hcp.stores.removal_notices().await.unwrap() {
        row.first_attempt_at -= std::time::Duration::from_secs(5 * 60);
        vta.state.hcp.stores.put_removal_notice(&row).await.unwrap();
    }
    crate::operations::hcp::requeue_removal_notices(&vta.state).await;
    let again = removal_notices(&vta);
    assert_eq!(again.len(), 2, "each recipient queued again: {again:?}");
    let (_, again) = again.into_iter().find(|(r, _)| *r == did(ADMIN)).unwrap();
    assert_ne!(again["id"], first["id"], "a fresh attempt");
    assert_eq!(again["threadId"], first["threadId"]);
    assert_eq!(again["payload"], first["payload"]);
    assert!(again.get("proof").is_some(), "signed");

    let ack = format!(
        "{}#response",
        uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1
    );
    answer_notice(&vta, ADMIN, &again, &ack, json!({})).await;
    assert!(
        !hcp::notice_still_owed(&vta.state, &again).await,
        "acknowledged"
    );
    crate::operations::hcp::requeue_removal_notices(&vta.state).await;
    let after: Vec<String> = removal_notices(&vta)
        .into_iter()
        .map(|(_, d)| d["threadId"].as_str().unwrap().to_owned())
        .collect();
    assert!(
        !after.contains(&thread),
        "nothing after the acknowledgement"
    );
}

// ---- post-quantum keys (trust-tasks-tf #1543) ---------------------------------

/// An ML-DSA-87 `did:key`: 3,552 characters, past 0.1's 2,048 and within
/// 0.2's 4,096.
fn ml_dsa_87_did_key() -> String {
    use vta_signing::Signer as _;
    let did =
        vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa87, &[0x87; 32])
            .expect("ML-DSA-87 key")
            .public_key()
            .to_did_key();
    assert!(did.len() > 2_048 && did.len() <= 4_096, "{}", did.len());
    did
}

async fn management_client_at(vta: &Vta, seed: u8, uri: &str, payload: Value) -> Value {
    let doc = document(vta, seed, uri, payload, None);
    didcomm(vta, seed, &doc).await
}

/// `hcp/management-client/{get,set}/0.2` carry an ML-DSA-87 `did:key` as a
/// Management Client key; 0.1 refuses to name one (`malformedRequest`) and
/// refuses to answer a list holding one rather than leave it out
/// (`taskFailed`). Removing it tells it at `removal-notice/0.2`, and a
/// notice naming only short DIDs still goes at 0.1.
#[tokio::test]
async fn hcp_management_client_keys_carry_an_ml_dsa_87_did_key_from_0_2() {
    let vta = vta().await;
    let pq = ml_dsa_87_did_key();
    seed_acl_entry(&vta.state.acl_ks, &pq, crate::acl::Role::Admin, Vec::new()).await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");

    let add = json!({ "action": "add", "did": pq });
    let at_0_1 = management_client_at(
        &vta,
        ADMIN,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_1,
        add.clone(),
    )
    .await;
    assert_eq!(code(&at_0_1), Some("malformedRequest"), "{at_0_1}");

    let at_0_2 =
        management_client_at(&vta, ADMIN, uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2, add).await;
    assert!(code(&at_0_2).is_none(), "{at_0_2}");
    assert_eq!(at_0_2["payload"]["keys"][1]["did"], pq.as_str());

    let got = management_client_at(
        &vta,
        ADMIN,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_2,
        json!({}),
    )
    .await;
    assert!(code(&got).is_none(), "{got}");
    assert_eq!(got["payload"]["keys"][1]["did"], pq.as_str());
    let refused = management_client_at(
        &vta,
        ADMIN,
        uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1,
        json!({}),
    )
    .await;
    assert_eq!(code(&refused), Some("taskFailed"), "{refused}");

    removal_notices(&vta);
    let removed = management_client_at(
        &vta,
        ADMIN,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
        json!({ "action": "remove", "did": pq }),
    )
    .await;
    assert!(code(&removed).is_none(), "{removed}");
    let notices = removal_notices(&vta);
    assert!(!notices.is_empty(), "the removal is told");
    for (_, doc) in &notices {
        assert_eq!(
            doc["type"],
            uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
            "a notice naming the ML-DSA key goes at 0.2: {doc}"
        );
    }
}

/// A removal notice naming only DIDs 0.1 carries is sent at 0.1, which
/// every Management Client reads; one naming a longer DID at the first version
/// that carries it.
#[test]
fn a_removal_notice_goes_at_0_1_unless_it_names_a_longer_did() {
    let mut payload = json!({
        "noticeId": "urn:uuid:0d5e4b8a-3c2f-4a1e-9b7d-6f8e0a2c4d1b",
        "event": "requested",
        "occurredAt": "2026-07-29T03:00:00Z",
        "removal": {
            "did": did(ADMIN),
            "requestedBy": did(SECOND_ADMIN),
            "requestedAt": "2026-07-29T03:00:00Z",
            "effectiveAt": "2026-07-30T03:00:00Z",
            "compromised": false,
        },
    });
    let short = crate::operations::hcp::removal_notice_type(&payload);
    payload["removal"]["did"] = json!(ml_dsa_87_did_key());
    let long = crate::operations::hcp::removal_notice_type(&payload);
    payload["removal"]["requestedBy"] = json!(format!("did:peer:2.Vz6Mk{}", "k".repeat(5_084)));
    let longer = crate::operations::hcp::removal_notice_type(&payload);
    assert_eq!(
        (short, long, longer),
        (
            uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_1,
            uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_2,
            uris::TASK_HCP_MANAGEMENT_CLIENT_REMOVAL_NOTICE_0_3
        )
    );
}

// ---- the longest DIDs in the list and its answers ----------------------------

/// The versions a current client sends.
const MANAGEMENT_CLIENT_SET: &str = uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_3;
const MANAGEMENT_CLIENT_GET: &str = uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_3;

/// A post-quantum client identity as `pnm auth upgrade-pq` mints it, an
/// administrator unrestricted in scope: over 4,096 characters, the bound of
/// `hcp/management-client/{get,set}/0.2`.
async fn long_admin(vta: &Vta) -> vta_sdk::did_secrets::DidSecretsBundle {
    let peer = vta_sdk::did_peer::mint_pq_client_peer(Some("did:web:mediator.example")).unwrap();
    assert!(
        peer.did.len() > 4_096 && peer.did.len() <= 8_192,
        "{}",
        peer.did.len()
    );
    seed_acl_entry(
        &vta.state.acl_ks,
        &peer.did,
        crate::acl::Role::Admin,
        Vec::new(),
    )
    .await;
    peer
}

/// `payload` at `uri` from `peer`, signed as it signs and delivered by it.
async fn from_peer(
    vta: &Vta,
    peer: &vta_sdk::did_secrets::DidSecretsBundle,
    uri: &str,
    payload: Value,
) -> Value {
    let mut doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uri.parse().unwrap(),
        payload,
    );
    doc.issuer = Some(peer.did.clone());
    doc.recipient = Some(vta.vta_did.clone());
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    let key = vta_sdk::did_peer::pq_client_holder_key(peer).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
        .await
        .unwrap();
    let outcome = transport::with_binding(
        "didcomm",
        accept_from_proven_sender(
            &vta.state,
            &peer.did,
            &bytes(&doc),
            TransportConfidentiality::EndToEnd,
        ),
    )
    .await;
    serde_json::from_slice(&outcome.body).unwrap_or(Value::Null)
}

/// Whether the list as recorded holds a removal of `target` asked for by `by`.
async fn removal_recorded(vta: &Vta, target: &str, by: &str) -> bool {
    let stores = &vta.state.hcp.stores;
    let read = stores.management_client_for_update().await.unwrap();
    read.is_some_and(|r| {
        r.record
            .pending
            .iter()
            .any(|p| p.did.as_str() == target && p.requested_by.as_str() == by)
    })
}

/// Every notice of one event reached exactly `to`, and each is a document its
/// own type admits.
fn told(notices: &[(String, Value)], event: &str, to: &[String]) {
    let mut got: Vec<&str> = notices.iter().map(|(r, _)| r.as_str()).collect();
    got.sort_unstable();
    let mut want: Vec<&str> = to.iter().map(String::as_str).collect();
    want.sort_unstable();
    assert_eq!(got, want, "who is told of `{event}`");
    for (_, doc) in notices {
        assert_eq!(doc["payload"]["event"], event);
        let uri = doc["type"].as_str().unwrap();
        let schema = vti_specs::schema_index::schema_for(uri).expect("a pinned type");
        vta_sdk::schema_cache::check(schema, &doc["payload"])
            .unwrap_or_else(|e| panic!("the notice is not a {uri}: {e}"));
    }
}

/// The sole unrestricted administrator, with a long DID, marks a former key
/// compromised. The change is recorded, so the key and the target are told.
#[tokio::test]
async fn hcp_a_recorded_removal_is_told_when_its_requester_has_a_long_did() {
    let vta = vta().await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    seed_admin(&vta, ADMIN, vec!["ctx-a".into()]).await;
    let peer = long_admin(&vta).await;
    removal_notices(&vta);

    let asked = from_peer(
        &vta,
        &peer,
        MANAGEMENT_CLIENT_SET,
        json!({ "action": "remove", "did": did(ADMIN), "compromised": true }),
    )
    .await;
    assert!(removal_recorded(&vta, &did(ADMIN), &peer.did).await);
    told(
        &removal_notices(&vta),
        "requested",
        &[peer.did.clone(), did(ADMIN)],
    );
    assert!(code(&asked).is_none(), "{asked}");
    assert_eq!(
        asked["payload"]["keys"],
        json!([{ "did": peer.did, "addedAt": null, "addedBy": null }]),
        "no key is stored, so the sole administrator is the list: {asked}"
    );
    assert_eq!(
        asked["payload"]["pendingRemovals"][0]["requestedBy"],
        peer.did.as_str(),
        "{asked}"
    );
}

/// A listed key was added by an administrator with a long DID. A removal a
/// key with a short DID then asks for is told to both keys.
#[tokio::test]
async fn hcp_a_recorded_removal_is_told_when_a_listed_key_was_added_by_a_long_did() {
    let vta = vta().await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    let peer = long_admin(&vta).await;
    let set = from_peer(
        &vta,
        &peer,
        MANAGEMENT_CLIENT_SET,
        json!({ "did": did(ADMIN) }),
    )
    .await;
    let added = management_client_at(
        &vta,
        ADMIN,
        MANAGEMENT_CLIENT_SET,
        json!({ "action": "add", "did": did(SECOND_ADMIN) }),
    )
    .await;
    removal_notices(&vta);

    let asked = management_client_at(
        &vta,
        SECOND_ADMIN,
        MANAGEMENT_CLIENT_SET,
        json!({ "action": "remove", "did": did(ADMIN) }),
    )
    .await;
    assert!(removal_recorded(&vta, &did(ADMIN), &did(SECOND_ADMIN)).await);
    told(
        &removal_notices(&vta),
        "requested",
        &[did(ADMIN), did(SECOND_ADMIN)],
    );
    for reply in [&set, &added, &asked] {
        assert!(code(reply).is_none(), "{reply}");
        assert_eq!(reply["payload"]["keys"][0]["addedBy"], peer.did.as_str());
    }
    let got = management_client_at(&vta, SECOND_ADMIN, MANAGEMENT_CLIENT_GET, json!({})).await;
    assert!(code(&got).is_none(), "{got}");
    assert_eq!(got["payload"]["keys"][0]["addedBy"], peer.did.as_str());

    // At a version that cannot carry that DID the answer says which one can;
    // the change stands and is told all the same.
    let earlier = management_client_at(
        &vta,
        ADMIN,
        uris::TASK_HCP_MANAGEMENT_CLIENT_SET_0_2,
        json!({ "action": "cancelRemoval", "did": did(ADMIN) }),
    )
    .await;
    assert!(!removal_recorded(&vta, &did(ADMIN), &did(SECOND_ADMIN)).await);
    told(
        &removal_notices(&vta),
        "cancelled",
        &[did(ADMIN), did(SECOND_ADMIN)],
    );
    assert_eq!(code(&earlier), Some("taskFailed"), "{earlier}");
    let text = earlier.to_string();
    assert!(text.contains("the change is recorded"), "{text}");
    assert!(
        text.contains("hcp/management-client/get/0.3"),
        "where to read the list: {text}"
    );
}

/// A removal asked for by a long DID is pending. One that a key with a short
/// DID then asks for is told all the same, and `get` lists both.
#[tokio::test]
async fn hcp_a_recorded_removal_is_told_while_a_long_dids_removal_is_pending() {
    let vta = vta().await;
    let set = management_client_set(&vta, ADMIN, ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
    seed_admin(&vta, ADMIN, vec!["ctx-a".into()]).await;
    let peer = long_admin(&vta).await;
    from_peer(
        &vta,
        &peer,
        MANAGEMENT_CLIENT_SET,
        json!({ "action": "remove", "did": did(ADMIN), "compromised": true }),
    )
    .await;
    seed_admin(&vta, SECOND_ADMIN, Vec::new()).await;
    seed_admin(&vta, THIRD_ADMIN, Vec::new()).await;
    for payload in [
        json!({ "did": did(SECOND_ADMIN) }),
        json!({ "action": "add", "did": did(THIRD_ADMIN) }),
    ] {
        management_client_at(&vta, SECOND_ADMIN, MANAGEMENT_CLIENT_SET, payload).await;
    }
    removal_notices(&vta);

    let asked = management_client_at(
        &vta,
        THIRD_ADMIN,
        MANAGEMENT_CLIENT_SET,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(removal_recorded(&vta, &did(SECOND_ADMIN), &did(THIRD_ADMIN)).await);
    told(
        &removal_notices(&vta),
        "requested",
        &[did(SECOND_ADMIN), did(THIRD_ADMIN)],
    );
    assert!(code(&asked).is_none(), "{asked}");
    let got = management_client_at(&vta, THIRD_ADMIN, MANAGEMENT_CLIENT_GET, json!({})).await;
    assert!(code(&got).is_none(), "{got}");
    assert_eq!(
        got["payload"]["pendingRemovals"].as_array().unwrap().len(),
        2,
        "{got}"
    );
}

/// A document acts for the party that delivered it: one signed as the
/// Management Client and delivered by another DID is refused, whichever `hcp/*`
/// task it is and whichever transport carried it.
#[tokio::test]
async fn hcp_4_2_a_document_is_refused_from_any_sender_but_its_signer() {
    let vta = vta().await;
    let keyring_entry = keyring_creates(&vta).await;
    let requests = [
        (uris::TASK_HCP_GRANTS_LIST_0_1, json!({})),
        (uris::TASK_HCP_AUDIT_READ_0_1, json!({})),
        (uris::TASK_HCP_MANAGEMENT_CLIENT_GET_0_1, json!({})),
        (uris::TASK_HCP_DIRECTIVES_LIST_0_1, json!({})),
        (uris::TASK_HCP_RULES_LIST_0_1, json!({})),
        (uris::TASK_HCP_CONTEXT_SOURCES_GET_0_1, json!({})),
        (uris::TASK_HCP_EXPORT_0_1, json!({})),
        (uris::TASK_HCP_ENTRIES_CREATE_0_1, entry(None)),
        (
            uris::TASK_HCP_ENTRIES_GET_0_3,
            json!({ "entryId": keyring_entry }),
        ),
        (
            uris::TASK_HCP_ENTRIES_HARD_DELETE_0_1,
            json!({ "entryId": keyring_entry }),
        ),
        (
            uris::TASK_HCP_IMPORT_0_1,
            json!({ "format": "hcp-json", "data": {} }),
        ),
    ];
    let claims = crate::auth::AuthClaims {
        did: did(READER),
        role: crate::acl::Role::Reader,
        ..crate::test_support::super_admin_claims()
    };
    for (uri, payload) in requests {
        for binding in ["didcomm", "tsp"] {
            let doc = document(&vta, ADMIN, uri, payload.clone(), None);
            let reply = over(&vta, binding, READER, &bytes(&doc)).await;
            assert_eq!(
                code(&reply),
                Some("identityMismatch"),
                "{uri} over {binding}: {reply}"
            );
        }
        let doc = document(&vta, ADMIN, uri, payload.clone(), None);
        let outcome = transport::with_binding(
            "https",
            dispatch_trust_task_core(
                &vta.state,
                &claims,
                &bytes(&doc),
                TransportConfidentiality::HopByHop,
            ),
        )
        .await;
        assert!(!outcome.status.is_success(), "{uri} over https");
        let reply: Value = serde_json::from_slice(&outcome.body).unwrap();
        // `malformedRequest` where the payload is refused before the sender is.
        assert!(
            matches!(code(&reply), Some("identityMismatch" | "malformedRequest")),
            "{uri} over https: {reply}"
        );
    }
    // The same request from the Management Client itself is answered.
    let doc = document(&vta, ADMIN, uris::TASK_HCP_GRANTS_LIST_0_1, json!({}), None);
    let reply = didcomm(&vta, ADMIN, &doc).await;
    assert!(code(&reply).is_none(), "{reply}");
}

/// The rule over every task served, not the `hcp/*` ones alone: over a
/// messaging transport by its sender, over HTTPS by its session, and with no
/// session at all.
#[tokio::test]
async fn every_served_task_is_refused_from_any_sender_but_its_signer() {
    let vta = vta().await;
    let claims = crate::auth::AuthClaims {
        did: did(READER),
        ..crate::test_support::super_admin_claims()
    };
    for uri in dispatched_uris() {
        let doc = document(&vta, ADMIN, uri, json!({}), None);
        let refused = bind_document_to_sender(&vta.state, &did(READER), &bytes(&doc)).await;
        assert!(
            matches!(refused, Err(RejectReason::IdentityMismatch(_))),
            "{uri} over a messaging transport"
        );
        for auth in [&claims, &anonymous_claims()] {
            let outcome = dispatch_trust_task_core(
                &vta.state,
                auth,
                &bytes(&document(&vta, ADMIN, uri, json!({}), None)),
                TransportConfidentiality::HopByHop,
            )
            .await;
            assert!(!outcome.status.is_success(), "{uri} over https");
        }
    }
}

// ---- a Management Client key that rotates (VTI-CLT-025) -------------------------

/// The key Keyring keeps, once it has connected with the owner code it showed.
const LONG_TERM: u8 = 0xC8;

fn move_proof(vta: &Vta, to: u8) -> String {
    vta_sdk::protocols::acl_management::swap::build_swap_presentation(
        &ed25519_dalek::SigningKey::from_bytes(&[to; 32]),
        &did(to),
        &vta.vta_did,
        crate::clock::now_secs_u64(),
        300,
        None,
    )
}

/// `acl/swap-key` as a client sends it: by `from`, with `to`'s consent.
async fn swap_key(vta: &Vta, from: u8, to: u8) {
    let doc = document(
        vta,
        from,
        uris::TASK_ACL_SWAP_KEY_0_1,
        json!({
            "currentSubject": did(from),
            "newSubject": did(to),
            "linkProof": move_proof(vta, to),
        }),
        None,
    );
    let reply = didcomm(vta, from, &doc).await;
    assert!(code(&reply).is_none(), "{reply}");
    assert_eq!(reply["payload"]["entry"]["subject"], did(to), "{reply}");
}

/// The ACL's half of a swap alone: the process ended before the list followed.
async fn swap_key_and_stop(vta: &Vta, from: u8, to: u8) {
    crate::operations::acl::swap_acl(
        &vta.state.acl_ks,
        &vta.state.audit_sink,
        &vta.state.keys_ks,
        &AuthClaims {
            did: did(from),
            ..crate::operations::internal_authority::claims_everywhere("internal:test")
        },
        &move_proof(vta, to),
        vta.state.did_resolver.as_ref().unwrap(),
        &vta.vta_did,
        "test",
    )
    .await
    .unwrap();
}

async fn stored_list(vta: &Vta) -> vta_hcp::model::ManagementClientRecord {
    let stores = &vta.state.hcp.stores;
    let read = stores.management_client_for_update().await.unwrap();
    read.unwrap().record
}

fn listed(record: &vta_hcp::model::ManagementClientRecord) -> Vec<String> {
    record.keys.iter().map(|k| k.did.to_string()).collect()
}

/// SECOND_ADMIN named as the Management Client by ADMIN, as an operator names
/// Keyring by the owner code it first shows.
async fn named_by_its_first_did(vta: &Vta) {
    seed_admin(vta, SECOND_ADMIN, Vec::new()).await;
    let set = management_client_set(vta, ADMIN, SECOND_ADMIN, false).await;
    assert!(code(&set).is_none(), "{set}");
}

/// The lab's trap: Keyring, named by its owner code, connects and moves to its
/// long-term key. The next grant request is put to that key, which governs.
#[tokio::test]
async fn vti_clt_025_a_management_client_named_by_its_owner_code_survives_the_swap() {
    let vta = vta().await;
    named_by_its_first_did(&vta).await;
    swap_key(&vta, SECOND_ADMIN, LONG_TERM).await;

    let got = management_client_get(&vta, LONG_TERM).await;
    assert_eq!(got["payload"]["source"], "store", "{got}");
    assert_eq!(got["payload"]["managementClient"], did(LONG_TERM).as_str());
    assert_eq!(got["payload"]["keys"].as_array().unwrap().len(), 1);
    assert_eq!(
        got["payload"]["formerKeys"][0]["did"],
        did(SECOND_ADMIN).as_str()
    );
    let thread = "urn:uuid:thread-after-swap";
    assert!(is_next_step(&request_grant(&vta, thread).await));
    let asked = consent_requests(&vta, thread);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, did(LONG_TERM));

    let rows = vta.audit.0.lock().unwrap().clone();
    let rotated: Vec<_> = rows.iter().filter(|r| r.outcome == "rotated").collect();
    assert_eq!(rotated.len(), 1, "{rows:?}");
    assert_eq!(rotated[0].actor, did(SECOND_ADMIN));
    assert_eq!(rotated[0].resource, Some(did(LONG_TERM)));
}

/// The ACL and the list are two keyspaces: a process that ended between the
/// two follows the rotation on whichever path writes the list next, and never
/// drops the key instead.
#[tokio::test]
async fn vti_clt_025_a_swap_cut_short_is_followed_by_the_next_writer() {
    for writer in ["request", "set", "sweep"] {
        let vta = vta().await;
        named_by_its_first_did(&vta).await;
        swap_key_and_stop(&vta, SECOND_ADMIN, LONG_TERM).await;
        assert_eq!(listed(&stored_list(&vta).await), [did(SECOND_ADMIN)]);
        match writer {
            "request" => {
                let reply = request_grant(&vta, "urn:uuid:thread-cut-short").await;
                assert!(is_next_step(&reply), "{reply}");
            }
            "set" => {
                // ADMIN is on no list, and cannot take the place meanwhile.
                let reply = management_client_set(&vta, ADMIN, ADMIN, false).await;
                assert_eq!(
                    code(&reply),
                    Some("hcp/management-client/set:alreadySet"),
                    "{reply}"
                );
            }
            _ => {
                crate::operations::hcp::apply_due_removals(&vta.state, crate::clock::now()).await;
            }
        }
        assert_eq!(
            listed(&stored_list(&vta).await),
            [did(LONG_TERM)],
            "{writer}"
        );
    }
}

/// VTI-HCP-021: only the listed key's own rotation is followed. Another
/// admin's gains it nothing, and a new entry that replaces the listed key's
/// does not take its place.
#[tokio::test]
async fn vti_hcp_021_no_other_admin_takes_the_place_of_a_listed_key() {
    let vta = vta().await;
    named_by_its_first_did(&vta).await;
    swap_key(&vta, ADMIN, THIRD_ADMIN).await;
    assert_eq!(listed(&stored_list(&vta).await), [did(SECOND_ADMIN)]);

    // SECOND_ADMIN's entry is replaced by one for LONG_TERM.
    let acl = &vta.state.acl_ks;
    crate::operations::acl_move::record_replacement(
        acl,
        &did(SECOND_ADMIN),
        &did(LONG_TERM),
        crate::clock::now_secs_u64(),
    )
    .await
    .unwrap();
    seed_admin(&vta, LONG_TERM, Vec::new()).await;
    vti_common::acl::delete_acl_entry(acl, &did(SECOND_ADMIN))
        .await
        .unwrap();
    let reply = request_grant(&vta, "urn:uuid:thread-replaced").await;
    assert_eq!(code(&reply), Some("unavailable"), "{reply}");
    assert!(stored_list(&vta).await.keys.is_empty());
}

/// VTI-HCP-023: a rotation changes neither the configured Management Client nor
/// the stored list under it, which follows once the configuration is gone.
#[tokio::test]
async fn vti_hcp_023_a_swap_waits_for_the_configuration_to_be_lifted() {
    let vta = vta().await;
    named_by_its_first_did(&vta).await;
    vta.state.config.write().await.hcp.management_client = Some(did(SECOND_ADMIN));
    swap_key(&vta, SECOND_ADMIN, LONG_TERM).await;
    let got = management_client_get(&vta, LONG_TERM).await;
    assert_eq!(got["payload"]["source"], "config", "{got}");
    assert_eq!(
        got["payload"]["managementClient"],
        did(SECOND_ADMIN).as_str()
    );
    assert_eq!(listed(&stored_list(&vta).await), [did(SECOND_ADMIN)]);

    vta.state.config.write().await.hcp.management_client = None;
    assert!(is_next_step(
        &request_grant(&vta, "urn:uuid:thread-lifted").await
    ));
    assert_eq!(listed(&stored_list(&vta).await), [did(LONG_TERM)]);
}

/// VTI-HCP-022: a key asked to leave is still asked to after it rotates, and
/// every key is told of the removal under the new DID.
#[tokio::test]
async fn vti_hcp_022_a_swap_does_not_escape_a_pending_removal() {
    let vta = vta().await;
    two_keys(&vta).await;
    let asked = management_client_change(
        &vta,
        ADMIN,
        json!({ "action": "remove", "did": did(SECOND_ADMIN) }),
    )
    .await;
    assert!(code(&asked).is_none(), "{asked}");
    removal_notices(&vta);
    swap_key(&vta, SECOND_ADMIN, LONG_TERM).await;
    let told = one_event(
        &removal_notices(&vta),
        "requested",
        &[did(ADMIN), did(LONG_TERM)],
    );
    assert_eq!(told["removal"]["did"], did(LONG_TERM).as_str());
    assert_eq!(
        told["removal"]["effectiveAt"],
        asked["payload"]["pendingRemovals"][0]["effectiveAt"]
    );
    settle_due(&vta).await;
    assert_eq!(listed(&stored_list(&vta).await), [did(ADMIN)]);
}

/// Swaps, sweeps and grant requests at once: the key is followed, never
/// dropped for having moved under another writer's eyes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn vti_clt_025_a_swap_racing_other_writers_is_followed() {
    for _ in 0..10 {
        let vta = Arc::new(vta().await);
        named_by_its_first_did(&vta).await;
        let mut writers = tokio::task::JoinSet::new();
        for _ in 0..4 {
            let vta = vta.clone();
            writers.spawn(async move {
                for _ in 0..10 {
                    crate::operations::hcp::apply_due_removals(&vta.state, crate::clock::now())
                        .await;
                    let _ = hcp::enrolled(&vta.state).await;
                }
            });
        }
        swap_key(&vta, SECOND_ADMIN, LONG_TERM).await;
        while let Some(done) = writers.join_next().await {
            done.unwrap();
        }
        let record = stored_list(&vta).await;
        assert_eq!(listed(&record), [did(LONG_TERM)]);
        assert_eq!(record.history.len(), 2);
    }
}

/// A writer of the list that has read the candidates finishes before a swap
/// changes the list under it: it would take the new key, which those
/// candidates do not have, for one that is no longer an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vti_clt_025_a_swap_waits_for_a_writer_that_has_read_the_candidates() {
    let vta = Arc::new(vta().await);
    named_by_its_first_did(&vta).await;
    let writer = crate::operations::hcp::ListWrite::begin().await;
    writer.candidates(&vta.state).await.unwrap();
    let swap = tokio::spawn({
        let vta = vta.clone();
        async move { swap_key(&vta, SECOND_ADMIN, LONG_TERM).await }
    });
    let acl = &vta.state.acl_ks;
    while crate::operations::acl_move::rotated_to(acl, &did(SECOND_ADMIN))
        .await
        .unwrap()
        .is_none()
    {
        assert!(!swap.is_finished(), "the swap moves the entry");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(listed(&stored_list(&vta).await), [did(SECOND_ADMIN)]);
    drop(writer);
    swap.await.unwrap();
    assert_eq!(listed(&stored_list(&vta).await), [did(LONG_TERM)]);
}
