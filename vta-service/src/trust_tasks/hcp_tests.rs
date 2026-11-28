//! The `hcp/*` tasks through the real spine (task A8): admission, refusals,
//! the Management Client, re-delivery, and the token-retention census.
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
    let audit = Arc::new(Recording::default());
    let (state, dir) = build_signing_test_app_state_with_sink(Some(audit.clone())).await;
    seed_acl_entry(
        &state.acl_ks,
        &did_for_seed(READER).0,
        crate::acl::Role::Reader,
        Vec::new(),
    )
    .await;
    let vta_did = state.config.read().await.vta_did.clone().unwrap();
    Vta {
        state,
        _dir: dir,
        audit,
        vta_did,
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
    doc.issued_at = Some(chrono::SubsecRound::trunc_subsecs(chrono::Utc::now(), 0));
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

/// A grant for the agent on `thread`: the response's token and grant id.
async fn grant(vta: &Vta, thread: &str) -> (String, String) {
    let doc = document(
        vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some(thread),
    );
    let reply = tsp(vta, AGENT, &doc).await;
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

/// hcp.md §9.4, decision 26: discovery advertises the six served `hcp/*` tasks,
/// and never `hcp/grants/revoked`, which the VTA sends.
#[test]
fn hcp_9_4_discovery_lists_the_six_served_hcp_tasks() {
    let served: Vec<&str> = dispatched_uris()
        .into_iter()
        .filter(|u| u.starts_with("https://trusttasks.org/spec/hcp/"))
        .collect();
    let mut expected = vec![
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        uris::TASK_HCP_GRANTS_REVOKE_0_1,
        uris::TASK_HCP_ENTRIES_QUERY_0_1,
        uris::TASK_HCP_ENTRIES_CREATE_0_1,
        uris::TASK_HCP_AUDIT_READ_0_1,
        uris::TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ];
    let mut served_sorted = served.clone();
    served_sorted.sort_unstable();
    expected.sort_unstable();
    assert_eq!(served_sorted, expected);
    assert!(!served.contains(&uris::TASK_HCP_GRANTS_REVOKED_0_1));
    assert!(KNOWN_FEATURE_GATED_URIS.contains(&uris::TASK_HCP_GRANTS_REVOKED_0_1));
}

// ---- admission -----------------------------------------------------------------

/// hcp.md §4.3: exactly the agent-sent tasks are admitted with no ACL entry —
/// `grants/request`, `entries/query` and the notice's acknowledgement.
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
            format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1),
            uris::TASK_HCP_ENTRIES_QUERY_0_1.to_string(),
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
/// `permissionDenied`, revealing nothing else, and is a security alert.
#[tokio::test]
async fn hcp_question_49_another_vids_token_is_permission_denied_and_an_alert() {
    let vta = vta().await;
    let (token, _) = grant(&vta, "urn:uuid:thread-stolen").await;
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

// ---- re-delivery and the notice acknowledgement ----------------------------------

/// hcp.md §5.2: a re-delivered `hcp/grants/request` (the same `id`) reaches the
/// handler again and is answered with a newly minted token for the same grant;
/// the duplicate-execution record holds no response for it.
#[tokio::test]
async fn hcp_5_2_a_redelivered_grant_request_gets_a_new_token_for_the_same_grant() {
    let vta = vta().await;
    let doc = document(
        &vta,
        AGENT,
        uris::TASK_HCP_GRANTS_REQUEST_0_1,
        grant_request(),
        Some("urn:uuid:thread-redelivery"),
    );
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

/// hcp.md §8: the client's acknowledgement of a notice, from a sender with no
/// ACL entry, reaches the provider (which records `revocation.notified`) and
/// is answered with nothing.
#[tokio::test]
async fn hcp_8_the_notice_acknowledgement_is_admitted_and_recorded() {
    let vta = vta().await;
    let ack = document(
        &vta,
        AGENT,
        &format!("{}#response", uris::TASK_HCP_GRANTS_REVOKED_0_1),
        json!({}),
        Some("urn:uuid:notice-1"),
    );
    let outcome = transport::with_binding(
        "tsp",
        accept_from_proven_sender(
            &vta.state,
            &did(AGENT),
            &bytes(&ack),
            TransportConfidentiality::EndToEnd,
        ),
    )
    .await;
    assert!(
        outcome.body.is_empty(),
        "{}",
        String::from_utf8_lossy(&outcome.body)
    );
    let row = index(&vta)
        .await
        .into_iter()
        .find(|r| r.event.kind == HcpEventKind::RevocationNotified)
        .expect("revocation.notified");
    assert_eq!(row.event.outcome, EventOutcome::Delivered);
    assert_eq!(
        row.event.notice_id.as_ref().map(|n| n.as_str()),
        Some("urn:uuid:notice-1")
    );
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
        assert!(carries_token(uri), "{uri} carries a token");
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
}
