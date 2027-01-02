use super::*;
use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;

use vta_sdk::error::VtaError;

use crate::config::ClientSecrets;
use crate::observe::{MemNoticeLog, NoticeLog};

const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";
const GRANT_ID: &str = "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f";

/// A fresh `did:key` and its multibase seed.
fn did_key() -> (String, String) {
    let (did, key, _) = vta_sdk::did_key::generate_did_key().expect("did:key");
    (did, key)
}

fn holder((did, key): &(String, String)) -> HolderKey {
    HolderKey::from_did_key(did, key.clone()).unwrap()
}

/// A VTA that answers from a script and records what it was sent.
struct FakeVta {
    did: String,
    key: (String, String),
    replies: StdMutex<VecDeque<Result<Value, VtaError>>>,
    sent: StdMutex<Vec<Value>>,
    acks: StdMutex<Vec<Value>>,
    /// One-way sends fail while this is set (a lost acknowledgement).
    failing_sends: std::sync::atomic::AtomicBool,
    /// Answers go out without a proof while this is set.
    unsigned_replies: std::sync::atomic::AtomicBool,
}

impl FakeVta {
    fn new() -> Arc<Self> {
        let key = did_key();
        Self::named(key.0.clone(), key)
    }

    /// A VTA at `did`.
    fn named(did: String, key: (String, String)) -> Arc<Self> {
        Arc::new(Self {
            did,
            key,
            replies: StdMutex::default(),
            sent: StdMutex::default(),
            acks: StdMutex::default(),
            failing_sends: std::sync::atomic::AtomicBool::new(false),
            unsigned_replies: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn script(&self, replies: impl IntoIterator<Item = Value>) {
        self.replies
            .lock()
            .unwrap()
            .extend(replies.into_iter().map(Ok));
    }

    fn sent(&self) -> Vec<Value> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl HcpWire for FakeVta {
    async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
        // Thread each scripted answer to what was sent, as the VTA does
        // (SPEC §4.9), unless the script set a thread of its own.
        let thread = document
            .get("threadId")
            .or_else(|| document.get("id"))
            .cloned()
            .unwrap_or(Value::Null);
        self.sent.lock().unwrap().push(document);
        let mut answer = self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("a scripted reply");
        if let Ok(reply) = answer.as_mut()
            && reply.get("threadId").is_none()
        {
            reply["threadId"] = thread;
        }
        if let Ok(reply) = answer.as_mut()
            && reply.get("proof").is_none()
            && !self
                .unsigned_replies
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            *reply = signed_as(&self.key, reply.clone()).await;
        }
        answer
    }
    async fn send(&self, document: Value) -> Result<(), VtaError> {
        if self.failing_sends.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(VtaError::DidcommTransport("the socket is gone".into()));
        }
        self.acks.lock().unwrap().push(document);
        Ok(())
    }
    async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
        Ok(None)
    }
}

/// `doc`, signed by `key`.
async fn signed_as(key: &(String, String), mut doc: Value) -> Value {
    doc["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
    doc["issuedAt"] = json!("2026-12-01T00:00:00Z");
    let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &holder(key))
        .await
        .unwrap();
    serde_json::to_value(&doc).unwrap()
}

/// Records every event.
#[derive(Default)]
struct Recorder(StdMutex<Vec<HcpEvent>>);

impl crate::observe::HcpObserver for Recorder {
    fn on_event(&self, event: &HcpEvent) {
        self.0.lock().unwrap().push(event.clone());
    }
}

impl Recorder {
    fn events(&self) -> Vec<HcpEvent> {
        self.0.lock().unwrap().clone()
    }
}

fn config(vta: &FakeVta) -> HcpConfig {
    let me = did_key();
    HcpConfig::new(ClientSecrets::did_key(me.0, me.1), vta.did.clone())
}

fn client(vta: &Arc<FakeVta>) -> Arc<HcpClient> {
    HcpClient::with_wire(config(vta), vta.clone()).unwrap()
}

fn observed(vta: &Arc<FakeVta>) -> (Arc<HcpClient>, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let c = HcpClient::with_wire(config(vta).with_observer(recorder.clone()), vta.clone()).unwrap();
    (c, recorder)
}

fn request() -> Value {
    json!({
        "access": [{
            "type": "https://hcp.example/spec/authorization/context-access",
            "actions": ["read"],
            "categories": ["preferences"],
            "purposes": [{ "code": PURPOSE, "description": "Book travel the way you like it" }],
        }],
    })
}

fn reply(vta: &str, typ: &str, payload: Value) -> Value {
    json!({ "type": typ, "issuer": vta, "payload": payload })
}

fn held(vta: &str, retry_after: u64) -> Value {
    reply(
        vta,
        "https://trusttasks.org/spec/trust-task-next-step/0.1",
        json!({
            "continuation": "resubmit",
            "expects": [{ "typeUri": format!("{REQUEST}#request"), "hint": { "retryAfter": retry_after } }],
        }),
    )
}

fn granted(vta: &str) -> Value {
    reply(
        vta,
        &format!("{REQUEST}#response"),
        json!({
            "accessToken": TOKEN,
            "grant": {
                "grantId": GRANT_ID,
                "expiresAt": "2099-01-01T00:00:00Z",
                "access": request()["access"],
                // A provider echoing the token somewhere it should not.
                "note": format!("token {TOKEN}"),
            },
            "tokenExpiresAt": "2099-01-01T00:00:00Z",
        }),
    )
}

/// A query's answer, echoing `presented` — the token the query carried —
/// where a provider should not.
fn query_answer_echoing(vta: &str, presented: &str) -> Value {
    reply(
        vta,
        &format!("{QUERY}#response"),
        json!({
            "entries": [{ "entryId": "urn:uuid:1", "content": "aisle seat" }],
            "directives": [{ "action": "answers-others", "effect": "permit", "note": format!("x {presented}") }],
            "accessToken": presented,
        }),
    )
}

fn query_answer(vta: &str) -> Value {
    query_answer_echoing(vta, TOKEN)
}

fn refused(vta: &str, code: &str, message: &str) -> Value {
    reply(
        vta,
        "https://trusttasks.org/spec/trust-task-error/0.1",
        json!({ "code": code, "message": message }),
    )
}

fn query_args() -> QueryArgs {
    QueryArgs::new("seat", PURPOSE)
}

async fn granted_handle(c: &Arc<HcpClient>) -> String {
    c.request_access(request())
        .await
        .unwrap()
        .handle()
        .to_string()
}

fn text_of(status: &GrantStatus) -> String {
    format!("{status:?}")
}

/// A signed revocation notice for `GRANT_ID`, issued as `signer`.
async fn notice(
    vta: &FakeVta,
    client: &HcpClient,
    notice_id: &str,
    signer: &(String, String),
) -> Value {
    let mut notice: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": REVOKED,
        "issuer": vta.did,
        "recipient": client.did(),
        "threadId": notice_id,
        "issuedAt": "2026-12-01T00:00:00Z",
        "payload": {
            "noticeId": notice_id,
            "grantId": GRANT_ID,
            "revokedAt": "2026-12-01T00:00:00Z",
        },
    }))
    .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut notice, &holder(signer))
        .await
        .unwrap();
    serde_json::to_value(&notice).unwrap()
}

// ─── Ported from vta-mcp ──────────────────────────────────────────────────

/// A next step is read as `vta-sdk` reads it: `retryAfter` only from the
/// entry naming this request, and a next step that does not ask for this
/// request again is not a hold to wait out.
#[tokio::test]
async fn a_next_step_is_read_by_the_sdks_reader() {
    let vta = FakeVta::new();
    let vta_did = vta.did.clone();
    let c = client(&vta);

    // The hint on another task's entry is not this request's.
    let mut other = reply(
        &vta_did,
        "https://trusttasks.org/spec/trust-task-next-step/0.1",
        json!({
            "continuation": "resubmit",
            "expects": [
                { "typeUri": "https://trusttasks.org/spec/task-consent/decision/0.2", "hint": { "retryAfter": 3000 } },
                { "typeUri": format!("{REQUEST}#request"), "hint": { "retryAfter": 7 } },
            ],
        }),
    );
    other["threadId"] = json!("urn:uuid:t");
    match c.read_reply(&other, REQUEST, "urn:uuid:t").unwrap() {
        Reply::Held { retry_after } => assert_eq!(retry_after, 7),
        _ => panic!("a resubmit next step is a hold"),
    }

    // `proceed` does not ask for the request again.
    let mut proceed = reply(
        &vta_did,
        "https://trusttasks.org/spec/trust-task-next-step/0.1",
        json!({ "continuation": "proceed", "expects": [{ "typeUri": "https://trusttasks.org/spec/task-consent/decision/0.2" }] }),
    );
    proceed["threadId"] = json!("urn:uuid:t");
    let err = c
        .read_reply(&proceed, REQUEST, "urn:uuid:t")
        .err()
        .expect("not a hold");
    assert!(matches!(err, HcpError::UnexpectedReply(_)), "{err}");
}

/// HCP 10.5: from the first request to the query's answer, nothing the
/// caller is handed carries the token — and only the query document sent to
/// the VTA does.
#[tokio::test]
async fn hcp_10_5_the_token_never_reaches_the_caller() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([held(&v, 1), granted(&v), query_answer(&v)]);
    let c = client(&vta);

    let first = c.request_access(request()).await.unwrap();
    let GrantStatus::Pending {
        handle, thread_id, ..
    } = &first
    else {
        panic!("held: {first:?}")
    };
    let handle = handle.clone();

    // Not before retryAfter: nothing is sent.
    let early = c.access_status(&handle).await.unwrap();
    assert!(matches!(early, GrantStatus::Pending { .. }));
    assert_eq!(vta.sent().len(), 1);

    tokio::time::sleep(Duration::from_millis(1100)).await;
    let approved = c.access_status(&handle).await.unwrap();
    let GrantStatus::Granted(info) = &approved else {
        panic!("granted: {approved:?}")
    };
    assert_eq!(&info.thread_id, thread_id);
    assert_eq!(info.grant_id(), Some(GRANT_ID));

    let answer = c.query(&handle, query_args()).await.unwrap();
    assert_eq!(answer.handle, handle);
    assert_eq!(answer.payload["entries"][0]["content"], "aisle seat");

    let listed = c.grants().await;
    let shown = format!(
        "{}{}{}{}{listed:?}",
        text_of(&first),
        text_of(&early),
        text_of(&approved),
        answer.payload
    );
    assert!(
        !shown.contains(TOKEN),
        "the token reached a caller: {shown}"
    );
    assert!(!shown.contains("accessToken"), "{shown}");

    // The resubmission is the same request on the same thread; only the
    // query carries the token, and every document is signed.
    let sent = vta.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0]["threadId"], sent[1]["threadId"]);
    assert_eq!(sent[0]["payload"], sent[1]["payload"]);
    assert_ne!(sent[0]["id"], sent[1]["id"]);
    assert!(!sent[0].to_string().contains(TOKEN));
    assert!(!sent[1].to_string().contains(TOKEN));
    assert_eq!(sent[2]["type"], QUERY);
    assert_eq!(sent[2]["payload"]["accessToken"], TOKEN);
    for doc in &sent {
        assert_eq!(doc["recipient"], v.as_str());
        assert!(doc.get("proof").is_some(), "{doc}");
    }
}

/// A persistent grant whose token has run out, as the VTA answers it.
fn granted_persistent(vta: &str, token_expires_at: &str) -> Value {
    reply(
        vta,
        &format!("{REQUEST}#response"),
        json!({
            "accessToken": TOKEN,
            "election": "persistent",
            "grant": { "grantId": GRANT_ID, "grantType": "persistent", "expiresAt": null },
            "tokenExpiresAt": token_expires_at,
        }),
    )
}

/// HCP 13.4, 13.6: a persistent grant whose token has run out is renewed
/// before the query, under the client's own signature and presenting no
/// token; the query carries the new token, and neither reaches the caller.
#[tokio::test]
async fn hcp_13_4_a_persistent_grant_is_renewed_before_the_query() {
    const RENEWED: &str = "hcp_at_renewed_00112233445566778899aabbccdd";
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted_persistent(&v, "2000-01-01T00:00:00Z"),
        reply(
            &v,
            &format!("{RENEW}#response"),
            json!({
                "accessToken": RENEWED,
                "tokenExpiresAt": "2099-01-01T00:00:00Z",
                "renewableUntil": "2099-01-31T00:00:00Z",
            }),
        ),
        query_answer_echoing(&v, RENEWED),
    ]);
    let (c, events) = observed(&vta);
    let status = c.request_access(request()).await.unwrap();
    let GrantStatus::Granted(info) = &status else {
        panic!("granted: {status:?}")
    };
    assert!(info.persistent);
    assert!(
        !info.token_expired(),
        "a persistent grant never shows expired"
    );
    let handle = info.handle.clone();

    let answer = c.query(&handle, query_args()).await.unwrap();
    assert_eq!(answer.payload["entries"][0]["content"], "aisle seat");
    let shown = format!("{:?}{:?}{:?}", answer, c.grants().await, events.events());
    assert!(
        !shown.contains(RENEWED) && !shown.contains(TOKEN),
        "{shown}"
    );

    let sent = vta.sent();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[1]["type"], RENEW);
    assert_eq!(sent[1]["payload"], json!({ "grantId": GRANT_ID }));
    assert!(sent[1].get("proof").is_some());
    assert!(!sent[1].to_string().contains(TOKEN));
    assert_eq!(sent[2]["payload"]["accessToken"], RENEWED);
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Renewed { grant_id, token_expires_at, .. }
            if grant_id == GRANT_ID && token_expires_at == "2099-01-01T00:00:00Z"
    )));

    // The renewed token is kept: a second query renews nothing.
    vta.script([query_answer_echoing(&v, RENEWED)]);
    c.query(&handle, query_args()).await.unwrap();
    let sent = vta.sent();
    assert_eq!(sent.len(), 4);
    assert_eq!(sent[3]["type"], QUERY);
}

/// A refused renewal ends the handle: nothing more is sent under it.
#[tokio::test]
async fn a_refused_renewal_ends_the_handle() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted_persistent(&v, "2000-01-01T00:00:00Z"),
        refused(&v, "hcp/grants/renew:grantRevoked", "revoked"),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.expect_err("refused");
    let HcpError::Refused {
        operation, code, ..
    } = &err
    else {
        panic!("{err}")
    };
    assert_eq!(*operation, Operation::Renew);
    assert!(code.contains("grantRevoked"), "{code}");
    let status = c.access_status(&handle).await.unwrap();
    assert!(
        matches!(
            &status,
            GrantStatus::Ended {
                reason: EndReason::RenewalRefused { .. },
                ..
            }
        ),
        "{status:?}"
    );
    assert!(c.query(&handle, query_args()).await.is_err());
    assert_eq!(vta.sent().len(), 2);
}

/// A refusal names no token either, even when the VTA's message quotes one.
#[tokio::test]
async fn a_refusal_carries_no_token() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        refused(&v, "permissionDenied", &format!("bad {TOKEN}")),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    let HcpError::Refused {
        operation, message, ..
    } = &err
    else {
        panic!("{err}")
    };
    assert_eq!(*operation, Operation::Query);
    assert!(!message.contains(TOKEN), "{message}");
    assert!(!err.to_string().contains(TOKEN));
}

#[tokio::test]
async fn a_reply_from_anyone_but_the_vta_is_refused() {
    let vta = FakeVta::new();
    vta.script([granted("did:key:z6MkSomeoneElse")]);
    let c = client(&vta);
    let err = c.request_access(request()).await.unwrap_err();
    assert!(matches!(err, HcpError::UnexpectedReply(_)), "{err}");
}

#[tokio::test]
async fn a_malformed_request_never_leaves_the_client() {
    let vta = FakeVta::new();
    let c = client(&vta);
    let err = c.request_access(json!({ "nope": true })).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::InvalidRequest {
                task: "hcp/grants/request/0.3",
                ..
            }
        ),
        "{err}"
    );
    let err = c.request_access(json!([])).await.unwrap_err();
    assert!(matches!(err, HcpError::InvalidArguments(_)), "{err}");
    assert!(vta.sent().is_empty());
}

/// A notice signed by the VTA ends the grant (its token forgotten) once per
/// `noticeId`, every attempt is acknowledged on the notice's thread, and the
/// host is told once, after the acknowledgement.
#[tokio::test]
async fn a_revocation_notice_purges_the_grant_and_is_acknowledged() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let (c, events) = observed(&vta);
    let handle = granted_handle(&c).await;

    let notice_id = "urn:uuid:4e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b";
    let notice = notice(&vta, &c, notice_id, &vta.key).await;
    c.handle_inbound(notice.clone()).await;
    c.handle_inbound(notice.clone()).await;

    let status = c.access_status(&handle).await.unwrap();
    assert!(
        matches!(&status, GrantStatus::Ended { reason: EndReason::Revoked, grant_id: Some(g), .. } if g == GRANT_ID),
        "{status:?}"
    );
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::GrantEnded {
                reason: EndReason::Revoked,
                ..
            }
        ),
        "{err}"
    );

    let acks = vta.acks.lock().unwrap().clone();
    assert_eq!(acks.len(), 2, "every attempt is acknowledged");
    for ack in &acks {
        assert_eq!(ack["type"], format!("{REVOKED}#response"));
        assert_eq!(ack["threadId"], notice_id);
        assert_eq!(ack["payload"], json!({}));
    }
    let revoked: Vec<_> = events
        .events()
        .into_iter()
        .filter(|e| matches!(e, HcpEvent::Revoked { .. }))
        .collect();
    assert_eq!(
        revoked,
        vec![HcpEvent::Revoked {
            notice_id: notice_id.into(),
            grant_id: GRANT_ID.into(),
            handles: vec![handle],
        }],
        "told once"
    );
}

/// A notice that is not the VTA's own changes nothing and is not answered.
#[tokio::test]
async fn a_forged_notice_is_ignored() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let (c, events) = observed(&vta);
    let handle = granted_handle(&c).await;

    // Claims the VTA as issuer, signed by another key.
    let forged = notice(
        &vta,
        &c,
        "urn:uuid:5e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b",
        &did_key(),
    )
    .await;
    c.handle_inbound(forged).await;

    assert!(matches!(
        c.access_status(&handle).await.unwrap(),
        GrantStatus::Granted(_)
    ));
    assert!(vta.acks.lock().unwrap().is_empty());
    assert!(
        events
            .events()
            .iter()
            .any(|e| matches!(e, HcpEvent::NoticeIgnored { .. })),
        "{:?}",
        events.events()
    );
}

/// HCP 10.5 across the context plane: each operation adds the grant's token
/// to the document it sends and to nothing else, and its answer comes back
/// scrubbed. Relinquishing ends the handle and forgets the token.
#[tokio::test]
async fn hcp_10_5_the_context_plane_keeps_the_token() {
    const ENTRY: &str = "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301";
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let echo = |uri: &str, extra: Value| {
        let mut payload = json!({ "note": format!("echo {TOKEN}"), "accessToken": TOKEN });
        payload
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        reply(&v, &format!("{uri}#response"), payload)
    };
    vta.script([
        granted(&v),
        echo(ENTRIES_GET, json!({ "entry": { "id": ENTRY } })),
        echo(ENTRIES_REVISE, json!({ "entry": { "id": ENTRY } })),
        echo(ENTRIES_WITHDRAW, json!({ "status": "withdrawn" })),
        echo(SHARES_REPORT, json!({})),
        echo(GRANTS_READ_OWN, json!({ "grant": {}, "directives": [] })),
        echo(GRANTS_RELINQUISH, json!({})),
    ]);
    let (c, events) = observed(&vta);
    let handle = granted_handle(&c).await;

    let answers = [
        c.get_entry(&handle, json!({ "entryId": ENTRY, "purpose": PURPOSE }))
            .await
            .unwrap(),
        c.revise_entry(
            &handle,
            json!({
                "entryId": ENTRY, "expectedVersion": 1, "purpose": PURPOSE, "reason": "moved",
                "content": { "profile": "https://hcp.example/spec/profiles/general-context/2.0", "value": "window seat" },
            }),
        )
        .await
        .unwrap(),
        c.withdraw_entry(&handle, json!({ "entryId": ENTRY, "purpose": PURPOSE, "reason": "stale" }))
            .await
            .unwrap(),
        c.report_share(
            &handle,
            json!({
                "purpose": PURPOSE, "refs": ["r1"], "sharedAt": "2026-12-05T00:00:00Z",
                "recipient": { "domain": "airline.example", "name": "Airline" },
            }),
        )
        .await
        .unwrap(),
        c.read_grant(&handle).await.unwrap(),
        c.relinquish(&handle).await.unwrap(),
    ];
    for a in &answers {
        assert_eq!(a.handle, handle);
        let text = a.payload.to_string();
        assert!(
            !text.contains(TOKEN) && !text.contains("accessToken"),
            "{text}"
        );
    }

    let sent = vta.sent();
    let types: Vec<&str> = sent.iter().map(|d| d["type"].as_str().unwrap()).collect();
    assert_eq!(
        types,
        [
            REQUEST,
            ENTRIES_GET,
            ENTRIES_REVISE,
            ENTRIES_WITHDRAW,
            SHARES_REPORT,
            GRANTS_READ_OWN,
            GRANTS_RELINQUISH
        ]
    );
    for doc in &sent[1..] {
        assert_eq!(doc["payload"]["accessToken"], TOKEN, "{}", doc["type"]);
        assert!(doc.get("proof").is_some());
    }
    assert_eq!(sent[6]["payload"]["grantId"], GRANT_ID);

    // Relinquished: the handle has ended and nothing more is sent under it.
    assert!(matches!(
        &c.grants().await[0],
        GrantStatus::Ended {
            reason: EndReason::Relinquished,
            ..
        }
    ));
    let err = c.read_grant(&handle).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err}");
    assert_eq!(vta.sent().len(), 7);
    assert!(events.events().contains(&HcpEvent::Ended {
        handle: handle.clone(),
        grant_id: Some(GRANT_ID.into()),
        reason: EndReason::Relinquished,
    }));
}

/// A request naming its own token, or one that fails the pinned schema,
/// is refused before anything is sent, and the refusal never quotes the
/// grant's token.
#[tokio::test]
async fn a_bad_context_plane_request_is_refused_locally() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;

    let own = c
        .get_entry(
            &handle,
            json!({ "accessToken": "mine", "purpose": PURPOSE }),
        )
        .await
        .unwrap_err();
    assert!(matches!(own, HcpError::TokenInRequest), "{own}");
    let bad = c
        .withdraw_entry(&handle, json!({ "entryId": "not-a-urn", "reason": "x" }))
        .await
        .unwrap_err();
    assert!(matches!(bad, HcpError::InvalidRequest { .. }), "{bad}");
    assert!(!bad.to_string().contains(TOKEN), "{bad}");
    assert_eq!(vta.sent().len(), 1, "only the grant request");

    let unknown = c.read_grant("hcp-nope").await.unwrap_err();
    assert!(
        matches!(unknown, HcpError::UnknownHandle { .. }),
        "{unknown}"
    );
}

fn create_request() -> Value {
    json!({
        "schema": "https://hcp.example/spec/entry/2.0",
        "subject": { "id": "urn:uuid:5f0e4c1a-8b2d-4e6f-9a3c-7d1b2e4f6a80" },
        "content": {
            "profile": "https://hcp.example/spec/profiles/general-context/2.0",
            "value": "Prefers a window seat",
        },
        "assertion": { "declarationType": "person-declared" },
        "classification": { "categories": ["preferences"] },
        "record": { "provenance": { "source": "person-input" } },
        "purpose": PURPOSE,
    })
}

/// Step 6: a create goes out as `hcp/entries/create/0.2`, signed, with the
/// grant's token in the payload and the idempotency key as a top-level member
/// the proof covers; the answer comes back without the token.
#[tokio::test]
async fn a_create_is_sent_keyed_and_its_answer_is_scrubbed() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        reply(
            &v,
            &format!("{ENTRIES_CREATE}#response"),
            json!({ "entry": { "id": "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301" }, "echo": TOKEN }),
        ),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let answer = c
        .create_entry(&handle, create_request(), "create-seat-1")
        .await
        .unwrap();
    assert!(
        !answer.payload.to_string().contains(TOKEN),
        "{}",
        answer.payload
    );
    let sent = vta.sent();
    let doc = &sent[1];
    assert_eq!(doc["type"], ENTRIES_CREATE);
    assert_eq!(doc["idempotencyKey"], "create-seat-1");
    assert_eq!(doc["payload"]["accessToken"], TOKEN);
    assert!(doc.get("proof").is_some());
    assert!(doc["payload"].get("idempotencyKey").is_none());
}

/// The same key is sent again on a repeat (the VTA dedups on it); and a lost
/// answer is returned, never resent by the client.
#[tokio::test]
async fn a_lost_create_answer_is_returned_not_resent() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted(&v)]);
    vta.replies
        .lock()
        .unwrap()
        .push_back(Err(VtaError::DidcommTransport("socket closed".into())));
    vta.script([reply(
        &v,
        &format!("{ENTRIES_CREATE}#response"),
        json!({ "entry": { "id": "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301" } }),
    )]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c
        .create_entry(&handle, create_request(), "k-1")
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::NoAnswer(_)), "{err}");
    assert_eq!(vta.sent().len(), 2, "sent once, not resent");
    c.create_entry(&handle, create_request(), "k-1")
        .await
        .unwrap();
    let sent = vta.sent();
    assert_eq!(sent[1]["idempotencyKey"], sent[2]["idempotencyKey"]);
    assert_eq!(
        sent[1]["threadId"], sent[2]["threadId"],
        "one thread per key"
    );
    assert_ne!(sent[1]["id"], sent[2]["id"], "a new document, the same key");
}

/// A refusal of the write is typed with the operation, keeps the handle
/// (a missing `write` does not end the grant) and carries no token.
#[tokio::test]
async fn a_refused_create_keeps_the_grant() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        refused(&v, "permissionDenied", &format!("no write {TOKEN}")),
        query_answer(&v),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c
        .create_entry(&handle, create_request(), "k-2")
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HcpError::Refused { operation: Operation::CreateEntry, code, .. } if code == "permissionDenied"),
        "{err}"
    );
    assert!(!err.to_string().contains(TOKEN), "{err}");
    c.query(&handle, query_args())
        .await
        .expect("the grant still works");
}

/// Nothing leaves for an unusable key, a key in the request, a token in the
/// request or a payload that fails the pinned schema.
#[tokio::test]
async fn a_bad_create_never_leaves_the_client() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    for key in ["", "   ", &"k".repeat(256)] {
        let e = c
            .create_entry(&handle, create_request(), key)
            .await
            .unwrap_err();
        assert!(matches!(e, HcpError::InvalidArguments(_)), "{e}");
    }
    let mut keyed = create_request();
    keyed["idempotencyKey"] = json!("x");
    let e = c.create_entry(&handle, keyed, "k").await.unwrap_err();
    assert!(matches!(e, HcpError::InvalidArguments(_)), "{e}");
    let mut own = create_request();
    own["accessToken"] = json!("mine");
    let e = c.create_entry(&handle, own, "k").await.unwrap_err();
    assert!(matches!(e, HcpError::TokenInRequest), "{e}");
    let mut bad = create_request();
    bad["schema"] = json!("https://hcp.example/spec/entry/1.0");
    let e = c.create_entry(&handle, bad, "k").await.unwrap_err();
    assert!(matches!(e, HcpError::InvalidRequest { .. }), "{e}");
    assert!(!e.to_string().contains(TOKEN));
    assert_eq!(vta.sent().len(), 1, "only the grant request");
}

// ─── What a host outside vta-mcp needs ────────────────────────────────────

/// The host hears each decision as it is made — held, then granted — with
/// the thread and grant id it binds its own records to, and the directives
/// that came with a query, scrubbed. No event carries the token.
#[tokio::test]
async fn the_observer_hears_decisions_and_directives_without_the_token() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([held(&v, 1), granted(&v), query_answer(&v)]);
    let (c, events) = observed(&vta);
    let handle = c
        .request_access(request())
        .await
        .unwrap()
        .handle()
        .to_string();
    c.ready_now(&handle).await;
    c.access_status(&handle).await.unwrap();
    c.query(&handle, query_args()).await.unwrap();

    let events = events.events();
    assert_eq!(events.len(), 3, "{events:?}");
    let HcpEvent::Held {
        thread_id,
        retry_after,
        ..
    } = &events[0]
    else {
        panic!("{events:?}")
    };
    assert_eq!(*retry_after, Duration::from_secs(1));
    assert!(matches!(
        &events[1],
        HcpEvent::Granted { thread_id: t, grant_id: Some(g), persistent: false, .. }
            if t == thread_id && g == GRANT_ID
    ));
    let HcpEvent::Directives {
        handle: h,
        grant_id,
        directives,
    } = &events[2]
    else {
        panic!("{events:?}")
    };
    assert_eq!(h, &handle);
    assert_eq!(grant_id.as_deref(), Some(GRANT_ID));
    assert_eq!(directives[0]["effect"], "permit");
    assert!(!format!("{events:?}").contains(TOKEN));
}

/// A request refused or declined ends the handle and tells the host why.
#[tokio::test]
async fn a_declined_request_ends_the_handle_and_is_reported() {
    let vta = FakeVta::new();
    vta.script([refused(&vta.did, "permissionDenied", "declined")]);
    let (c, events) = observed(&vta);
    let err = c.request_access(request()).await.unwrap_err();
    assert!(
        matches!(&err, HcpError::Refused { operation: Operation::Request, code, .. } if code == "permissionDenied"),
        "{err}"
    );
    let grants = c.grants().await;
    assert!(matches!(
        &grants[0],
        GrantStatus::Ended { reason: EndReason::Refused { code }, .. } if code == "permissionDenied"
    ));
    assert!(matches!(
        &events.events()[0],
        HcpEvent::Ended {
            reason: EndReason::Refused { .. },
            grant_id: None,
            ..
        }
    ));
}

/// A notice already in a durable log (handled before a restart) is
/// acknowledged — that is what stops the VTA repeating it — but not handled
/// or reported again.
#[tokio::test]
async fn a_notice_in_the_log_is_acknowledged_but_not_handled_again() {
    let vta = FakeVta::new();
    let notice_id = "urn:uuid:6e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b";
    let log = Arc::new(MemNoticeLog::default());
    log.record(notice_id, GRANT_ID);
    let recorder = Arc::new(Recorder::default());
    let c = HcpClient::with_wire(
        config(&vta)
            .with_observer(recorder.clone())
            .with_notice_log(log.clone()),
        vta.clone(),
    )
    .unwrap();
    let n = notice(&vta, &c, notice_id, &vta.key).await;
    c.handle_inbound(n).await;
    assert_eq!(vta.acks.lock().unwrap().len(), 1);
    assert!(recorder.events().is_empty(), "{:?}", recorder.events());

    // A new notice is recorded in the host's log.
    let other = "urn:uuid:7e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b";
    let n = notice(&vta, &c, other, &vta.key).await;
    c.handle_inbound(n).await;
    assert!(log.seen(other));
    assert!(matches!(
        &recorder.events()[0],
        HcpEvent::Revoked { handles, .. } if handles.is_empty()
    ));
}

/// The host may choose the thread (to show the person something derived from
/// it before the request goes); a thread already carrying a request is
/// refused before anything is sent.
#[tokio::test]
async fn a_request_goes_on_the_thread_the_host_chose() {
    let vta = FakeVta::new();
    vta.script([held(&vta.did, 5)]);
    let c = client(&vta);
    let thread = "urn:uuid:11111111-2222-4333-8444-555555555555";
    let status = c.request_access_on(request(), thread).await.unwrap();
    assert!(matches!(&status, GrantStatus::Pending { thread_id, .. } if thread_id == thread));
    assert_eq!(vta.sent()[0]["threadId"], thread);

    let err = c.request_access_on(request(), thread).await.unwrap_err();
    assert!(matches!(err, HcpError::ThreadInUse { .. }), "{err}");
    assert_eq!(vta.sent().len(), 1);
}

/// `wait_for_grant` follows the hold: it waits the next step's `retryAfter`,
/// resubmits on the same thread, and answers the grant.
#[tokio::test]
async fn wait_for_grant_follows_the_hold() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([held(&v, 1), granted(&v)]);
    let c = client(&vta);
    let handle = c
        .request_access(request())
        .await
        .unwrap()
        .handle()
        .to_string();
    let started = Instant::now();
    let status = c
        .wait_for_grant(&handle, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(matches!(status, GrantStatus::Granted(_)), "{status:?}");
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "not before retryAfter"
    );
    let sent = vta.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0]["threadId"], sent[1]["threadId"]);
}

/// A wait shorter than the hold answers `Pending` without sending again.
#[tokio::test]
async fn wait_for_grant_never_resubmits_early() {
    let vta = FakeVta::new();
    vta.script([held(&vta.did, 30)]);
    let c = client(&vta);
    let handle = c
        .request_access(request())
        .await
        .unwrap()
        .handle()
        .to_string();
    let status = c
        .wait_for_grant(&handle, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(matches!(status, GrantStatus::Pending { .. }), "{status:?}");
    assert_eq!(vta.sent().len(), 1);
}

/// A transport failure is returned, never resent (retry has one owner), and
/// its text never quotes the token.
#[tokio::test]
async fn a_transport_failure_is_not_retried_and_carries_no_token() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    vta.replies
        .lock()
        .unwrap()
        .push_back(Err(VtaError::DidcommTransport(format!(
            "socket closed sending {TOKEN}"
        ))));
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::NoAnswer(_)), "{err}");
    assert!(!err.to_string().contains(TOKEN), "{err}");
    assert_eq!(vta.sent().len(), 2, "one query, not resent");
    // The grant is still held: a failed exchange ends nothing.
    assert!(matches!(
        c.status(&handle).await,
        Some(GrantStatus::Granted(_))
    ));
}

/// A host picks the grant for a request by what it permits.
#[tokio::test]
async fn grant_covering_finds_a_grant_by_what_it_permits() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;

    let found = c
        .grant_covering("read", &["preferences"], PURPOSE)
        .await
        .expect("covered");
    assert_eq!(found.handle, handle);
    assert!(
        c.grant_covering("write", &["preferences"], PURPOSE)
            .await
            .is_none()
    );
    assert!(
        c.grant_covering("read", &["health"], PURPOSE)
            .await
            .is_none()
    );
    assert!(
        c.grant_covering("read", &["preferences"], "https://other.example/purpose")
            .await
            .is_none()
    );
}

/// A reply is the VTA's only when it names the VTA as issuer, answers the
/// thread that was sent, and is this request's response, an error or a next
/// step. On the TSP leg nothing below the client checks the sender, so a
/// forged grant must be refused here.
#[tokio::test]
async fn a_reply_not_bound_to_the_request_is_refused() {
    let forged: Vec<(&str, Box<dyn Fn(&str) -> Value>)> = vec![
        (
            "no issuer",
            Box::new(|vta: &str| {
                let mut r = granted(vta);
                r.as_object_mut().unwrap().remove("issuer");
                r
            }),
        ),
        (
            "another issuer",
            Box::new(|_vta: &str| granted("did:key:z6MkOther")),
        ),
        (
            "another thread",
            Box::new(|vta: &str| {
                let mut r = granted(vta);
                r["threadId"] = json!("urn:uuid:not-the-request");
                r
            }),
        ),
        (
            "another request's response",
            Box::new(|vta: &str| {
                let mut r = granted(vta);
                r["type"] = json!(format!("{QUERY}#response"));
                r
            }),
        ),
    ];
    for (what, make) in forged {
        let vta = FakeVta::new();
        let reply = make(&vta.did);
        vta.script([reply]);
        let c = client(&vta);
        let err = c.request_access(request()).await.unwrap_err();
        assert!(
            matches!(err, HcpError::UnexpectedReply(_)),
            "{what}: {err:?}"
        );
    }
}

/// A thread is reserved before its request goes, and never used again once
/// a request on it has ended, so a refused request's thread cannot carry
/// another one.
#[tokio::test]
async fn an_ended_thread_is_not_used_again() {
    let vta = FakeVta::new();
    vta.script([refused(&vta.did, "access_denied", "no")]);
    let c = client(&vta);
    let _ = c.request_access_on(request(), "urn:uuid:shown").await;
    let err = c
        .request_access_on(request(), "urn:uuid:shown")
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::ThreadInUse { .. }), "{err:?}");
    assert_eq!(vta.sent().len(), 1, "the second request never left");
}

/// An answer the VTA did not sign gives nothing: no hold, no grant, no entry.
/// Neither does one signed by another party or for another client.
#[tokio::test]
async fn an_answer_the_vta_did_not_sign_gives_nothing() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let c = client(&vta);
    let unsigned = |on: bool| {
        vta.unsigned_replies
            .store(on, std::sync::atomic::Ordering::SeqCst);
    };
    let counts_for_nothing = |err: HcpError| {
        assert!(matches!(err, HcpError::UnexpectedReply(_)), "{err:?}");
        assert!(!err.to_string().contains(TOKEN), "{err}");
    };
    let thread = "urn:uuid:shown";

    unsigned(true);
    for answer in [held(&v, 1), granted(&v)] {
        vta.script([answer]);
        counts_for_nothing(c.request_access_on(request(), thread).await.unwrap_err());
    }
    unsigned(false);
    let stranger = did_key();
    let mut anothers = granted(&v);
    anothers["issuer"] = json!(stranger.0);
    let mut anothers = signed_as(&stranger, anothers).await;
    anothers["issuer"] = json!(v);
    let mut elsewhere = granted(&v);
    elsewhere["recipient"] = json!(stranger.0);
    for answer in [anothers, elsewhere] {
        vta.script([answer]);
        counts_for_nothing(c.request_access_on(request(), thread).await.unwrap_err());
    }

    // The signed one is the grant.
    vta.script([granted(&v)]);
    let status = c.request_access_on(request(), thread).await.unwrap();
    assert!(matches!(status, GrantStatus::Granted(_)));
    let handle = status.handle().to_string();
    unsigned(true);
    vta.script([query_answer(&v)]);
    counts_for_nothing(c.query(&handle, query_args()).await.unwrap_err());
    unsigned(false);
    vta.script([query_answer(&v)]);
    c.query(&handle, query_args()).await.unwrap();
}

/// While the VTA's key cannot be looked up its reply is not checked, and the
/// error says so. The same request asked again takes the grant already made: on
/// the thread the error names, or, once held, under its handle.
#[tokio::test]
async fn a_reply_whose_key_cannot_be_looked_up_can_be_asked_for_again() {
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};

    let (key_did, seed) = did_key();
    // A loopback host: refused by the resolver before anything is sent.
    let web = "did:web:127.0.0.1".to_string();
    let key = HolderKey::new(format!("{web}#key-1"), &seed).unwrap();
    let signed_by_web = |thread: String, doc: Value| {
        let key = key.clone();
        async move {
            let mut doc = doc;
            doc["id"] = json!(format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            doc["issuedAt"] = json!("2026-12-01T00:00:00Z");
            doc["threadId"] = json!(thread);
            let mut doc: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
            vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &key)
                .await
                .unwrap();
            serde_json::to_value(&doc).unwrap()
        }
    };
    let document = json!({
        "id": web,
        "verificationMethod": [{
            "id": format!("{web}#key-1"),
            "type": "Multikey",
            "controller": web,
            "publicKeyMultibase": key_did.strip_prefix("did:key:").unwrap(),
        }],
        "authentication": [format!("{web}#key-1")],
    });

    for held_first in [false, true] {
        let vta = FakeVta::new();
        let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let known = serde_json::from_value(document.clone()).unwrap();
        let me = did_key();
        let config = HcpConfig::new(ClientSecrets::did_key(me.0, me.1), web.clone());
        let c =
            HcpClient::with_open_wire(config, vta.clone(), TrustTaskVmResolver::new(cache.clone()))
                .unwrap();
        let thread = "urn:uuid:shown".to_string();
        let grant = || signed_by_web(thread.clone(), granted(&web));

        let status = if held_first {
            cache.add_did_document(&web, known).await;
            vta.script([signed_by_web(thread.clone(), held(&web, 1)).await]);
            let handle = c
                .request_access_on(request(), thread.clone())
                .await
                .unwrap()
                .handle()
                .to_string();
            let known = cache.remove(&web).await.expect("the document is held");
            c.ready_now(&handle).await;
            vta.script([grant().await]);
            let err = c.access_status(&handle).await.unwrap_err();
            assert!(matches!(err, HcpError::NotChecked { .. }), "{err:?}");
            cache.add_did_document(&web, known).await;
            vta.script([grant().await]);
            c.access_status(&handle).await.unwrap()
        } else {
            vta.script([grant().await]);
            let err = c
                .request_access_on(request(), thread.clone())
                .await
                .unwrap_err();
            let HcpError::NotChecked { thread_id } = err else {
                panic!("{err:?}")
            };
            assert_eq!(thread_id, thread);
            cache.add_did_document(&web, known).await;
            vta.script([grant().await]);
            c.request_access_on(request(), thread_id).await.unwrap()
        };
        let GrantStatus::Granted(info) = &status else {
            panic!("{status:?}")
        };
        assert!(format!("{info:?}").contains(GRANT_ID), "{info:?}");

        let sent = vta.sent();
        let [.., first, again] = sent.as_slice() else {
            panic!("two requests")
        };
        assert_eq!(first["threadId"], again["threadId"]);
        assert_eq!(first["payload"], again["payload"]);
        assert_ne!(first["id"], again["id"]);
    }
}

/// A first request the VTA could not answer yet may go on its thread again;
/// one it refused may not.
#[tokio::test]
async fn a_thread_is_free_again_when_the_vta_could_not_answer_yet() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let refused = |code: &str| {
        reply(
            &v,
            "https://trusttasks.org/spec/trust-task-error/0.5",
            json!({ "code": code, "message": "x" }),
        )
    };
    let c = client(&vta);
    for (code, free) in [("unavailable", true), ("permissionDenied", false)] {
        let thread = format!("urn:uuid:{code}");
        vta.script([refused(code)]);
        let e = c
            .request_access_on(request(), thread.clone())
            .await
            .unwrap_err();
        assert!(matches!(e, HcpError::Refused { .. }), "{e:?}");
        if free {
            vta.script([held(&v, 1)]);
        }
        let again = c.request_access_on(request(), thread).await;
        match again {
            Ok(GrantStatus::Pending { .. }) => assert!(free, "{code}"),
            Err(HcpError::ThreadInUse { .. }) => assert!(!free, "{code}"),
            other => panic!("{other:?}"),
        }
    }
}

/// A share reported again goes under the same idempotency key on the same
/// thread, whatever the order of its members, so the VTA records it once. A
/// share at another time is another report.
#[tokio::test]
async fn a_share_reported_again_goes_under_the_same_key() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let done = || reply(&v, &format!("{SHARES_REPORT}#response"), json!({}));
    vta.script([granted(&v)]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    vta.replies
        .lock()
        .unwrap()
        .push_back(Err(VtaError::DidcommTransport("no answer".into())));
    vta.script([done(), done()]);

    let report = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    let first = report(
        r#"{"purpose":"PURPOSE","refs":["r1"],"sharedAt":"2026-12-05T00:00:00Z",
            "recipient":{"domain":"airline.example","name":"Airline"}}"#,
    );
    let reordered = report(
        r#"{"recipient":{"name":"Airline","domain":"airline.example"},
            "sharedAt":"2026-12-05T00:00:00Z","refs":["r1"],"purpose":"PURPOSE"}"#,
    );
    let mut later = first.clone();
    later["sharedAt"] = json!("2026-12-06T00:00:00Z");
    let named = |mut r: Value| {
        r["purpose"] = json!(PURPOSE);
        r
    };

    let e = c.report_share(&handle, named(first)).await.unwrap_err();
    assert!(matches!(e, HcpError::NoAnswer(_)), "{e:?}");
    c.report_share(&handle, named(reordered)).await.unwrap();
    c.report_share(&handle, named(later)).await.unwrap();

    let sent = vta.sent();
    let [_, first, again, later] = sent.as_slice() else {
        panic!("a request and three reports")
    };
    assert!(first["idempotencyKey"].is_string(), "{first}");
    assert_eq!(first["idempotencyKey"], again["idempotencyKey"]);
    assert_eq!(first["threadId"], again["threadId"]);
    assert_ne!(first["idempotencyKey"], later["idempotencyKey"]);
    assert!(!first["idempotencyKey"].to_string().contains(TOKEN));
}

/// A refusal the VTA did not sign ends nothing: neither a request the person
/// is deciding, nor a renewal, nor a grant whose token it calls invalid. The
/// call fails and says so, without the token, and the VTA's next answer counts.
#[tokio::test]
async fn a_refusal_the_vta_did_not_sign_ends_nothing() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let c = client(&vta);
    let unsigned = |on: bool| {
        vta.unsigned_replies
            .store(on, std::sync::atomic::Ordering::SeqCst);
    };
    let counts_for_nothing = |err: HcpError| {
        assert!(matches!(err, HcpError::UnexpectedReply(_)), "{err:?}");
        assert!(!err.to_string().contains(TOKEN), "{err}");
    };

    // A held request, asked again.
    vta.script([held(&v, 1)]);
    let handle = granted_handle(&c).await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    unsigned(true);
    vta.script([refused(&v, "permissionDenied", "declined")]);
    counts_for_nothing(c.access_status(&handle).await.unwrap_err());
    unsigned(false);
    vta.script([granted_persistent(&v, "2000-01-01T00:00:00Z")]);
    assert!(matches!(
        c.access_status(&handle).await.unwrap(),
        GrantStatus::Granted(_)
    ));

    // The renewal its use needs.
    unsigned(true);
    vta.script([refused(&v, "hcp/grants/renew:grantRevoked", "revoked")]);
    counts_for_nothing(c.query(&handle, query_args()).await.unwrap_err());
    unsigned(false);
    // Its token, called invalid. The renewal before it is signed.
    let mut invalid = refused(&v, "hcp:invalidToken", &format!("bad {TOKEN}"));
    invalid["proof"] = Value::Null;
    vta.script([
        reply(
            &v,
            &format!("{RENEW}#response"),
            json!({ "accessToken": TOKEN, "tokenExpiresAt": "2099-01-01T00:00:00Z" }),
        ),
        invalid,
    ]);
    counts_for_nothing(c.query(&handle, query_args()).await.unwrap_err());

    // Nor does one signed by someone else, or for another client.
    let stranger = did_key();
    let mut anothers = refused(&v, "hcp:invalidToken", "no");
    anothers["issuer"] = json!(stranger.0);
    let mut anothers = signed_as(&stranger, anothers).await;
    anothers["issuer"] = json!(v);
    let mut elsewhere = refused(&v, "hcp:invalidToken", "no");
    elsewhere["recipient"] = json!(stranger.0);
    for refusal in [anothers, elsewhere] {
        vta.script([refusal]);
        counts_for_nothing(c.query(&handle, query_args()).await.unwrap_err());
    }

    vta.script([query_answer(&v)]);
    c.query(&handle, query_args()).await.unwrap();

    // The same refusal, signed, ends the grant.
    vta.script([refused(&v, "hcp:invalidToken", "revoked")]);
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::Refused { .. }), "{err:?}");
    assert!(matches!(
        c.access_status(&handle).await.unwrap(),
        GrantStatus::Ended {
            reason: EndReason::TokenRefused { .. },
            ..
        }
    ));
}

#[tokio::test]
async fn a_thread_with_a_control_character_is_refused() {
    let vta = FakeVta::new();
    let c = client(&vta);
    let err = c
        .request_access_on(request(), "urn:uuid:a\nb")
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::InvalidArguments(_)), "{err:?}");
    assert!(vta.sent().is_empty());
}

/// A wait too long to add to the clock is a wait with no deadline, not a
/// panic.
#[tokio::test]
async fn an_unbounded_wait_does_not_panic() {
    let vta = FakeVta::new();
    vta.script([granted(&vta.did)]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let status = c.wait_for_grant(&handle, Duration::MAX).await.unwrap();
    assert!(matches!(status, GrantStatus::Granted(_)), "{status:?}");
}

// ─── Cases settled by the vta-agent-memory HCP client ─────────────────────
//
// Ported from the grant, notice and `read-own`/`relinquish` cases Brendan A.
// Miller and Alberto Leon wrote against a fake VTA in vta-agent-memory
// (`tests/hcp_a9.rs` and `tests/hcp_v1.rs` on its `integration/agent-connect`
// branch, 78dfc30; archived at the tag
// `archive/agent-connect-with-hcp-2026-12-06` on bmiller59/vta-agent-memory).
// Each test names the case it came from.

fn granted_until(vta: &str, expires_at: &str, token_expires_at: &str) -> Value {
    let mut r = granted(vta);
    r["payload"]["grant"]["expiresAt"] = json!(expires_at);
    r["payload"]["tokenExpiresAt"] = json!(token_expires_at);
    r
}

fn ended_by(status: &Option<GrantStatus>) -> Option<EndReason> {
    match status {
        Some(GrantStatus::Ended { reason, .. }) => Some(reason.clone()),
        _ => None,
    }
}

/// From `a_grant_answer_after_its_revocation_notice_is_refused_and_its_token_not_used`.
#[tokio::test]
async fn a_grant_answer_after_its_revocation_notice_is_refused() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([held(&v, 1)]);
    let c = client(&vta);
    let handle = c
        .request_access(request())
        .await
        .unwrap()
        .handle()
        .to_string();

    // The person approves and revokes before the resubmission is answered.
    let notice = notice(
        &vta,
        &c,
        "urn:uuid:7a1b2c3d-0000-4000-8000-000000000001",
        &vta.key,
    )
    .await;
    c.handle_inbound(notice).await;
    c.ready_now(&handle).await;
    vta.script([granted(&v)]);

    let err = c.access_status(&handle).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::GrantEnded {
                reason: EndReason::Revoked,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(ended_by(&c.status(&handle).await), Some(EndReason::Revoked));
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err:?}");
    assert_eq!(
        vta.sent().len(),
        2,
        "the revoked grant's token was never sent"
    );
}

/// From `a_token_past_its_token_expires_at_is_not_presented_the_host_resubmits_for_a_fresh_one`.
#[tokio::test]
async fn a_token_past_its_token_expires_at_is_not_presented() {
    let vta = FakeVta::new();
    vta.script([granted_until(
        &vta.did,
        "2099-01-01T00:00:00Z",
        "2000-01-01T00:00:00Z",
    )]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::GrantEnded {
                reason: EndReason::Expired,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(vta.sent().len(), 1, "nothing was sent under the dead token");
}

/// From `a_grant_is_not_used_at_its_expires_at_d42`.
#[tokio::test]
async fn a_grant_is_not_used_at_its_expires_at() {
    let vta = FakeVta::new();
    vta.script([granted_until(
        &vta.did,
        "2000-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
    )]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::GrantEnded {
                reason: EndReason::Expired,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(vta.sent().len(), 1);
}

/// Expiry fails closed: a grant whose `expiresAt` or `tokenExpiresAt` is
/// present but unreadable, whose `expiresAt` is missing (it is required) or
/// `null` on a temporary grant, or whose `tokenExpiresAt` is missing (every
/// grant response carries it), is never presented under.
#[tokio::test]
async fn an_unreadable_or_missing_expiry_counts_as_passed() {
    let unreadable_grant = |v: &str| granted_until(v, "not a time", "2099-01-01T00:00:00Z");
    let wrong_type = |v: &str| {
        let mut r = granted(v);
        r["payload"]["grant"]["expiresAt"] = json!(4_102_444_800_u64);
        r
    };
    let unreadable_token = |v: &str| granted_until(v, "2099-01-01T00:00:00Z", "soon");
    let missing_token = |v: &str| {
        let mut r = granted(v);
        r["payload"]
            .as_object_mut()
            .unwrap()
            .remove("tokenExpiresAt");
        r
    };
    // `null` means no expiry only for a persistent grant.
    let null_on_temporary = |v: &str| {
        let mut r = granted(v);
        r["payload"]["grant"]["expiresAt"] = Value::Null;
        r
    };
    let missing_expiry = |v: &str| {
        let mut r = granted(v);
        r["payload"]["grant"]
            .as_object_mut()
            .unwrap()
            .remove("expiresAt");
        r
    };
    // The case, the answer, and whether the token itself shows expired.
    let cases: [(&str, &dyn Fn(&str) -> Value, bool); 6] = [
        ("an unreadable expiresAt", &unreadable_grant, false),
        ("an expiresAt that is not a string", &wrong_type, false),
        (
            "a temporary grant's null expiresAt",
            &null_on_temporary,
            false,
        ),
        ("no expiresAt", &missing_expiry, false),
        ("an unreadable tokenExpiresAt", &unreadable_token, true),
        ("no tokenExpiresAt", &missing_token, true),
    ];
    for (case, answer, token_shows_expired) in cases {
        let vta = FakeVta::new();
        vta.script([answer(&vta.did)]);
        let c = client(&vta);
        let status = c.request_access(request()).await.unwrap();
        let GrantStatus::Granted(info) = &status else {
            panic!("{case}: granted: {status:?}")
        };
        assert_eq!(info.token_expired(), token_shows_expired, "{case}");
        assert!(
            c.grant_covering("read", &["preferences"], PURPOSE)
                .await
                .is_none(),
            "{case}: not offered for a query"
        );
        let err = c.query(status.handle(), query_args()).await.unwrap_err();
        assert!(
            matches!(
                err,
                HcpError::GrantEnded {
                    reason: EndReason::Expired,
                    ..
                }
            ),
            "{case}: {err:?}"
        );
        assert_eq!(vta.sent().len(), 1, "{case}: nothing sent under it");
    }
}

/// A persistent grant's `expiresAt` is `null` (HCP 6.1.4, 6.1.5), and that
/// is no expiry: the grant is used. Absent is not the same: it is refused. A missing or unreadable `tokenExpiresAt` on it is renewed before the
/// query, not treated as the grant's end.
#[tokio::test]
async fn a_persistent_grant_with_a_null_expiry_is_used_and_an_unreadable_token_end_renewed() {
    const RENEWED: &str = "hcp_at_renewed_ffeeddccbbaa99887766554433221100";
    let renewed = |v: &str| {
        reply(
            v,
            &format!("{RENEW}#response"),
            json!({
                "accessToken": RENEWED,
                "tokenExpiresAt": "2099-01-01T00:00:00Z",
                "renewableUntil": "2099-01-31T00:00:00Z",
            }),
        )
    };

    // `expiresAt: null` and a readable token end: used as it is.
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted_persistent(&v, "2099-01-01T00:00:00Z"),
        query_answer(&v),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    c.query(&handle, query_args()).await.unwrap();
    assert_eq!(vta.sent()[1]["type"], QUERY);

    // `expiresAt` absent: it is required (null for a persistent grant), so a
    // grant without it is not used, persistent or not.
    let vta = FakeVta::new();
    let v = vta.did.clone();
    let mut answer = granted_persistent(&v, "2099-01-01T00:00:00Z");
    answer["payload"]["grant"]
        .as_object_mut()
        .unwrap()
        .remove("expiresAt");
    vta.script([answer]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(
        matches!(
            err,
            HcpError::GrantEnded {
                reason: EndReason::Expired,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(vta.sent().len(), 1, "nothing sent under it");

    // An unreadable or missing token end on a persistent grant: renewed first.
    for token_end in [Some("soon"), None] {
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let mut answer = granted_persistent(&v, "x");
        match token_end {
            Some(t) => answer["payload"]["tokenExpiresAt"] = json!(t),
            None => {
                answer["payload"]
                    .as_object_mut()
                    .unwrap()
                    .remove("tokenExpiresAt");
            }
        }
        vta.script([answer, renewed(&v), query_answer_echoing(&v, RENEWED)]);
        let c = client(&vta);
        let status = c.request_access(request()).await.unwrap();
        let GrantStatus::Granted(info) = &status else {
            panic!("granted: {status:?}")
        };
        assert!(
            !info.token_expired(),
            "{token_end:?}: a persistent token is renewed, not expired"
        );
        c.query(status.handle(), query_args()).await.unwrap();
        let sent = vta.sent();
        assert_eq!(sent[1]["type"], RENEW, "{token_end:?}");
        assert_eq!(sent[2]["payload"]["accessToken"], RENEWED, "{token_end:?}");
    }
}

/// From `a_revoked_grants_token_is_hcp_invalid_token_and_the_client_forgets_the_grant_at_once`.
#[tokio::test]
async fn an_invalid_token_answer_forgets_the_grant_at_once() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        refused(&v, "hcp:invalidToken", "no such token"),
    ]);
    let (c, events) = observed(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::Refused { .. }), "{err:?}");
    assert!(!err.to_string().contains(TOKEN));
    assert!(
        matches!(ended_by(&c.status(&handle).await), Some(EndReason::TokenRefused { code }) if code == "hcp:invalidToken")
    );
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::GrantEnded { .. }), "{err:?}");
    assert_eq!(vta.sent().len(), 2, "the forgotten token is not sent again");
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Ended {
            reason: EndReason::TokenRefused { .. },
            ..
        }
    )));
}

/// From `refused_a_purpose_the_grant_does_not_cover_is_permission_denied_the_grant_is_kept`.
#[tokio::test]
async fn a_refused_purpose_keeps_the_grant() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        refused(&v, "permissionDenied", "not for that purpose"),
        query_answer(&v),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert!(matches!(err, HcpError::Refused { .. }), "{err:?}");
    assert!(matches!(
        c.status(&handle).await,
        Some(GrantStatus::Granted(_))
    ));
    c.query(&handle, query_args()).await.unwrap();
}

/// From `read_own_of_a_revoked_grant_is_invalid_token_and_the_grant_is_forgotten`.
#[tokio::test]
async fn read_own_of_a_revoked_grant_forgets_it() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted(&v), refused(&v, "hcp:invalidToken", "revoked")]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    c.read_grant(&handle).await.unwrap_err();
    assert!(matches!(
        ended_by(&c.status(&handle).await),
        Some(EndReason::TokenRefused { .. })
    ));
}

/// From `relinquish_ends_the_grant_at_the_vta_forgets_it_here_and_sends_no_notice`.
#[tokio::test]
async fn relinquish_ends_the_grant_and_forgets_it() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted(&v),
        reply(
            &v,
            &format!("{GRANTS_RELINQUISH}#response"),
            json!({ "grantId": GRANT_ID }),
        ),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    c.relinquish(&handle).await.unwrap();
    assert_eq!(
        ended_by(&c.status(&handle).await),
        Some(EndReason::Relinquished)
    );
    assert_eq!(vta.sent()[1]["payload"]["grantId"], GRANT_ID);
    assert!(
        vta.acks.lock().unwrap().is_empty(),
        "no notice, no acknowledgement"
    );
}

/// From `an_unavailable_relinquish_is_retryable_not_a_refusal_and_keeps_the_grant`.
#[tokio::test]
async fn an_unavailable_relinquish_keeps_the_grant() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([granted(&v), refused(&v, "unavailable", "try later")]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    c.relinquish(&handle).await.unwrap_err();
    assert!(matches!(
        c.status(&handle).await,
        Some(GrantStatus::Granted(_))
    ));
}

/// A held request asked again while the VTA cannot answer stays held: the
/// person's decision is not lost, and the request is not sent before the wait
/// is over.
#[tokio::test]
async fn a_held_request_refused_for_now_stays_held() {
    for (code, retryable) in [
        ("unavailable", None),
        ("unavailable", Some(false)),
        ("internalError", None),
        ("indeterminate", None),
        ("taskFailed", Some(true)),
        ("hcp/grants/request:somethingNew", Some(true)),
    ] {
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let mut answer = refused(&v, code, "not now");
        if let Some(retryable) = retryable {
            answer["payload"]["retryable"] = json!(retryable);
        }
        vta.script([held(&v, 1), answer]);
        let (c, events) = observed(&vta);
        let handle = granted_handle(&c).await;
        c.ready_now(&handle).await;
        let err = c.access_status(&handle).await.unwrap_err();
        assert!(
            matches!(&err, HcpError::PutOff { operation: Operation::Request, code: c, .. } if c == code),
            "{code}: {err:?}"
        );
        let status = c.access_status(&handle).await.unwrap();
        assert!(matches!(status, GrantStatus::Pending { .. }), "{status:?}");
        assert_eq!(vta.sent().len(), 2, "not before the wait is over");
        assert!(
            !events
                .events()
                .iter()
                .any(|e| matches!(e, HcpEvent::Ended { .. }))
        );

        c.ready_now(&handle).await;
        vta.script([granted(&v)]);
        let status = c.access_status(&handle).await.unwrap();
        assert!(matches!(status, GrantStatus::Granted(_)), "{status:?}");
        let sent = vta.sent();
        assert_eq!(sent[2]["threadId"], sent[0]["threadId"]);
    }
}

/// Any other refusal of a held request ends it: the person declined or was
/// asked too long ago (`permissionDenied`), or the request can never succeed.
#[tokio::test]
async fn a_held_request_refused_for_good_ends() {
    for code in [
        "permissionDenied",
        "malformedRequest",
        "hcp/grants/request:managementClientNotConfigured",
        "unsupportedVersion",
        "taskFailed",
        "hcp/grants/request:somethingNew",
    ] {
        let vta = FakeVta::new();
        let v = vta.did.clone();
        let mut answer = refused(&v, code, "no");
        answer["payload"]["retryable"] = json!(false);
        vta.script([held(&v, 1), answer]);
        let c = client(&vta);
        let handle = granted_handle(&c).await;
        c.ready_now(&handle).await;
        let err = c.access_status(&handle).await.unwrap_err();
        assert!(
            matches!(&err, HcpError::Refused { operation: Operation::Request, code: c, .. } if c == code),
            "{code}: {err:?}"
        );
        assert!(
            matches!(
                c.status(&handle).await,
                Some(GrantStatus::Ended { reason: EndReason::Refused { code: c }, .. }) if c == code
            ),
            "{code}"
        );
    }
}

// ─── One-scan: the offer, the fetch, the push ─────────────────────────────
//
// Ported from the one-scan cases Brendan A. Miller and Alberto Leon wrote
// against a fake VTA in vta-agent-memory (`tests/hcp_await_fetch.rs` on its
// `integration/agent-connect` branch, 78dfc30; archived at the tag
// `archive/agent-connect-with-hcp-2026-12-06` on bmiller59/vta-agent-memory).
// Each test names the case it came from.

const MEDIATOR: &str = "did:web:mediator.example.org";

/// A one-scan site on `vta`: a fresh did:peer naming the mediator for TSP.
fn site(vta: &Arc<FakeVta>) -> (Arc<HcpClient>, Arc<Recorder>) {
    let recorder = Arc::new(Recorder::default());
    let config = HcpConfig::new(ClientSecrets::mint_site(MEDIATOR).unwrap(), vta.did.clone())
        .with_observer(recorder.clone());
    (HcpClient::with_wire(config, vta.clone()).unwrap(), recorder)
}

fn now_text() -> String {
    affinidi_time::format_rfc3339_secs(affinidi_time::now()).unwrap()
}

async fn signed(doc: Value, by: &(String, String)) -> Value {
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &holder(by))
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// The VTA's fetch of `request_id` from `site`.
async fn fetch(vta: &FakeVta, site: &HcpClient, request_id: &str) -> Value {
    signed(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": FETCH_REQUEST,
            "issuer": vta.did,
            "recipient": site.did(),
            "threadId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "issuedAt": now_text(),
            "payload": { "requestId": request_id },
        }),
        &vta.key,
    )
    .await
}

/// The VTA's grant response to the request on `thread`, issued at `issued`,
/// signed by `by` as `issuer`.
async fn grant_response(
    site: &HcpClient,
    thread: &str,
    issuer: &str,
    by: &(String, String),
    issued: &str,
) -> Value {
    let mut granted = granted(issuer)["payload"].clone();
    granted["grant"]["client"] = json!({ "id": site.did() });
    signed(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": format!("{REQUEST}#response"),
            "issuer": issuer,
            "recipient": site.did(),
            "threadId": thread,
            "issuedAt": issued,
            "payload": granted,
        }),
        by,
    )
    .await
}

/// A push of `payload` to `site` on a fresh push thread, signed by `by` as `issuer`.
async fn push(site: &HcpClient, issuer: &str, by: &(String, String), payload: Value) -> Value {
    signed(
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ISSUED,
            "issuer": issuer,
            "recipient": site.did(),
            "threadId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "issuedAt": now_text(),
            "payload": payload,
        }),
        by,
    )
    .await
}

fn acks(vta: &FakeVta) -> Vec<Value> {
    vta.acks.lock().unwrap().clone()
}

async fn verifies_as(doc: &Value, did: &str) {
    let resolver = TrustTaskVmResolver::did_key_only();
    let signer = vta_sdk::trust_task_proof::verify_trust_task_issuer(doc, &resolver)
        .await
        .unwrap_or_else(|e| panic!("{e}: {doc}"));
    assert_eq!(signer, did);
}

/// An offer, fetched and handed over: the site, the VTA, the handle, and the
/// request's thread.
async fn handed_over() -> (Arc<FakeVta>, Arc<HcpClient>, Arc<Recorder>, String, String) {
    let vta = FakeVta::new();
    let (site, events) = site(&vta);
    let offer = site
        .offer_by_code(request(), "Test site", Duration::from_secs(600))
        .await
        .unwrap();
    site.handle_inbound(fetch(&vta, &site, &offer.code.request_id).await)
        .await;
    let Some(GrantStatus::Offered {
        thread_id,
        fetched: true,
        ..
    }) = site.status(&offer.handle).await
    else {
        panic!("handed over: {:?}", site.status(&offer.handle).await)
    };
    (vta, site, events, offer.handle, thread_id)
}

/// From `the_peer_identity_signs_as_itself_and_names_its_mediator_for_tsp`:
/// the site's code names its own did:peer, and what it hands over is signed
/// as that did:peer.
#[tokio::test]
async fn the_peer_identity_signs_as_itself_and_names_its_mediator_for_tsp() {
    let vta = FakeVta::new();
    let (site, _) = site(&vta);
    assert!(site.did().starts_with("did:peer:2"));
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(offer.code.site_did, site.did());
    assert_eq!(
        crate::FetchCode::parse(&offer.code.link().unwrap()).unwrap(),
        offer.code
    );
    site.handle_inbound(fetch(&vta, &site, &offer.code.request_id).await)
        .await;
    let answer = &acks(&vta)[0];
    verifies_as(answer, site.did()).await;
    assert!(
        answer["proof"]["verificationMethod"]
            .as_str()
            .unwrap()
            .ends_with("#key-1")
    );

    // A client that is not a did:peer cannot offer by code.
    let err = client(&vta)
        .offer_by_code(request(), "", Duration::from_secs(60))
        .await
        .unwrap_err();
    assert!(matches!(err, HcpError::Identity(_)), "{err:?}");
}

/// From `a_fetch_hands_the_request_over_and_the_pushed_grant_is_acknowledged_and_used`:
/// the code, the VTA's fetch, the request handed over (signed by the site,
/// addressed to the VTA, on the offer's thread), the push recorded and
/// acknowledged, and reads under the grant as after any grant.
#[tokio::test]
async fn a_fetch_hands_the_request_over_and_the_pushed_grant_is_acknowledged_and_used() {
    let vta = FakeVta::new();
    let (site, events) = site(&vta);
    let offer = site
        .offer_by_code(request(), "Test site", Duration::from_secs(600))
        .await
        .unwrap();
    assert!(matches!(
        site.status(&offer.handle).await,
        Some(GrantStatus::Offered { fetched: false, .. })
    ));
    // Nothing is sent to the VTA before it fetches; and nothing is presented.
    assert!(vta.sent().is_empty() && acks(&vta).is_empty());
    assert!(matches!(
        site.query(&offer.handle, query_args()).await,
        Err(HcpError::NotGranted { .. })
    ));

    let leg_b = fetch(&vta, &site, &offer.code.request_id).await;
    site.handle_inbound(leg_b.clone()).await;
    let answers = acks(&vta);
    assert_eq!(answers.len(), 1);
    let answer = &answers[0];
    verifies_as(answer, site.did()).await;
    assert_eq!(answer["type"], format!("{FETCH_REQUEST}#response"));
    assert_eq!(answer["threadId"], leg_b["threadId"]);
    assert_eq!(answer["recipient"], json!(vta.did));
    let request_doc = &answer["payload"]["request"];
    verifies_as(request_doc, site.did()).await;
    assert_eq!(request_doc["type"], REQUEST);
    assert_eq!(request_doc["recipient"], json!(vta.did));
    assert_eq!(request_doc["payload"], request());
    let thread = request_doc["threadId"].as_str().unwrap().to_string();
    assert_ne!(
        json!(thread),
        leg_b["threadId"],
        "the request has its own thread"
    );
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::HandedOver { handle, thread_id } if *handle == offer.handle && *thread_id == thread
    )));

    // A second fetch while the code is valid (an answer may have been lost)
    // is answered again, on the same request thread.
    site.handle_inbound(fetch(&vta, &site, &offer.code.request_id).await)
        .await;
    let answers = acks(&vta);
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[1]["payload"]["request"]["threadId"], json!(thread));
    vta.acks.lock().unwrap().pop();

    // The push: recorded, then acknowledged on the push's own thread.
    let waiting = {
        let (site, handle) = (site.clone(), offer.handle.clone());
        tokio::spawn(async move {
            site.wait_for_pushed_grant(&handle, Duration::from_secs(30))
                .await
        })
    };
    let response = grant_response(&site, &thread, &vta.did, &vta.key, &now_text()).await;
    let pushed = push(&site, &vta.did, &vta.key, json!({ "response": response })).await;
    site.handle_inbound(pushed.clone()).await;
    let answers = acks(&vta);
    assert_eq!(answers.len(), 2);
    let ack = &answers[1];
    verifies_as(ack, site.did()).await;
    assert_eq!(ack["type"], format!("{ISSUED}#response"));
    assert_eq!(ack["threadId"], pushed["threadId"]);
    assert_eq!(ack["payload"], json!({ "grantId": GRANT_ID }));

    let status = waiting.await.unwrap().unwrap();
    let GrantStatus::Granted(info) = &status else {
        panic!("granted: {status:?}")
    };
    assert_eq!(info.thread_id, thread);
    assert_eq!(info.grant_id(), Some(GRANT_ID));

    // A normal handle: a query carries the pushed token; nothing shows it.
    vta.script([query_answer(&vta.did)]);
    site.query(&offer.handle, query_args()).await.unwrap();
    assert_eq!(vta.sent()[0]["payload"]["accessToken"], TOKEN);
    vta.script([reply(
        &vta.did,
        &format!("{GRANTS_RELINQUISH}#response"),
        json!({ "grantId": GRANT_ID }),
    )]);
    site.relinquish(&offer.handle).await.unwrap();
    let shown = format!("{status:?}{:?}{:?}", site.grants().await, events.events());
    assert!(!shown.contains(TOKEN), "{shown}");
}

/// `doc`, signed by `key` in place of whoever signed it.
async fn signed_again(mut doc: Value, key: &HolderKey) -> Value {
    doc.as_object_mut().unwrap().remove("proof");
    let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, key)
        .await
        .unwrap();
    serde_json::to_value(&typed).unwrap()
}

/// A VTA with an Ed25519 and an ML-DSA key signs the grant it pushes with both.
/// It sends the fetch and the push with both or with the first alone, as the
/// site needs. Either way the grant is used; with one proof of the grant's set
/// broken, or under an unknown suite, it is not.
#[tokio::test]
async fn a_grant_pushed_by_a_vta_with_two_keys_is_used() {
    for push_with_both in [false, true] {
        let bundle = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap();
        let both = vta_sdk::did_peer::pq_client_holder_key(&bundle).unwrap();
        let first = &bundle.secrets[0];
        assert_eq!(first.key_id, both.verification_method());
        let one = HolderKey::new(&first.key_id, &first.private_key_multibase).unwrap();
        let sender = if push_with_both { &both } else { &one };

        let vta = FakeVta::named(bundle.did.clone(), did_key());
        let (site, _) = site(&vta);
        let offer = site
            .offer_by_code(request(), "Test site", Duration::from_secs(600))
            .await
            .unwrap();
        let ask = fetch(&vta, &site, &offer.code.request_id).await;
        site.handle_inbound(signed_again(ask, sender).await).await;
        let Some(GrantStatus::Offered {
            thread_id,
            fetched: true,
            ..
        }) = site.status(&offer.handle).await
        else {
            panic!("handed over: {:?}", site.status(&offer.handle).await)
        };

        let response = async || {
            let doc = grant_response(&site, &thread_id, &vta.did, &vta.key, &now_text()).await;
            signed_again(doc, &both).await
        };
        let pushed = async |response: Value| {
            let doc = push(&site, &vta.did, &vta.key, json!({ "response": response })).await;
            site.handle_inbound(signed_again(doc, sender).await).await;
        };
        let good = response().await;
        assert_eq!(good["proof"].as_array().map(Vec::len), Some(2));

        // A proof of the same key over another document: well formed, and wrong.
        let elsewhere = response().await;
        for i in 0..2 {
            let mut broken = good.clone();
            broken["proof"][i] = elsewhere["proof"][i].clone();
            let mut unknown = good.clone();
            unknown["proof"][i]["cryptosuite"] = json!("made-up-2099");
            for bad in [broken, unknown] {
                pushed(bad).await;
                let answer = acks(&vta).pop().unwrap();
                assert_eq!(
                    answer["payload"]["code"],
                    "hcp/grants/issued:unknownRequest"
                );
                assert!(matches!(
                    site.status(&offer.handle).await,
                    Some(GrantStatus::Offered { fetched: true, .. })
                ));
            }
        }

        pushed(good).await;
        let answer = acks(&vta).pop().unwrap();
        assert_eq!(answer["type"], format!("{ISSUED}#response"));
        assert_eq!(answer["payload"], json!({ "grantId": GRANT_ID }));
        assert!(matches!(
            site.status(&offer.handle).await,
            Some(GrantStatus::Granted(_))
        ));
    }
}

/// From `a_push_for_no_request_of_ours_is_refused_and_not_used`: a push
/// answering no request of the site's is refused
/// `hcp/grants/issued:unknownRequest`; one whose payload is not
/// `{ response }` is `malformedRequest`. One not provably from the VTA is
/// ignored with no answer (the plugin answered `permissionDenied`; the site
/// signs nothing for an unproven sender). None is taken into use.
#[tokio::test]
async fn a_push_for_no_request_of_ours_is_refused_and_not_used() {
    let (vta, site, _, handle, _) = handed_over().await;
    let base = acks(&vta).len();

    let foreign = grant_response(&site, "urn:uuid:not-ours", &vta.did, &vta.key, &now_text()).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": foreign })).await)
        .await;
    let malformed = push(&site, &vta.did, &vta.key, json!({})).await;
    site.handle_inbound(malformed.clone()).await;
    // Claiming the VTA, signed by another key; and another issuer signing as
    // itself. Neither is provable, so neither is answered: a forged push
    // cannot make the site sign anything.
    let other = did_key();
    let forged = push(&site, &vta.did, &other, json!({ "response": {} })).await;
    site.handle_inbound(forged).await;
    let elsewhere = push(&site, &other.0, &other, json!({ "response": {} })).await;
    site.handle_inbound(elsewhere).await;

    let answers = &acks(&vta)[base..];
    assert_eq!(answers.len(), 2);
    assert_eq!(
        answers[0]["payload"]["code"],
        "hcp/grants/issued:unknownRequest"
    );
    assert_eq!(answers[0]["payload"]["retryable"], false);
    assert!(answers[0].get("proof").is_some());
    assert_eq!(answers[1]["payload"]["code"], "malformedRequest");
    assert_eq!(answers[1]["threadId"], malformed["threadId"]);
    assert_eq!(answers[1]["payload"]["inResponseTo"]["typeUri"], ISSUED);
    for a in answers {
        assert!(
            a["type"]
                .as_str()
                .unwrap()
                .starts_with("https://trusttasks.org/spec/trust-task-error/")
        );
        assert_eq!(a["recipient"], json!(vta.did));
    }
    assert!(matches!(
        site.status(&handle).await,
        Some(GrantStatus::Offered { fetched: true, .. })
    ));

    // A push addressed to someone else is not answered at all.
    let mut elsewhere = push(&site, &vta.did, &vta.key, json!({ "response": {} })).await;
    elsewhere["recipient"] = json!("did:peer:2.someone-else");
    site.handle_inbound(elsewhere).await;
    assert_eq!(acks(&vta).len(), base + 2);
}

/// From `a_declined_fetch_pushes_nothing_and_the_wait_ends_not_approved`: a
/// decline pushes nothing, so the wait runs out with the offer still
/// fetched and nothing held.
#[tokio::test]
async fn a_declined_fetch_pushes_nothing_and_the_wait_ends_not_approved() {
    let (_vta, site, _, handle, _) = handed_over().await;
    let status = site
        .wait_for_pushed_grant(&handle, Duration::from_millis(50))
        .await
        .unwrap();
    assert!(
        matches!(status, GrantStatus::Offered { fetched: true, .. }),
        "{status:?}"
    );
    assert!(
        site.grant_covering("read", &["preferences"], PURPOSE)
            .await
            .is_none()
    );
}

/// From `a_fetch_for_another_request_is_refused_and_silence_expires_the_code`:
/// a fetch for another request id is refused `permissionDenied` with the one
/// fixed message, signed, while the wait goes on; with no fetch the code
/// expires and the handle ends. A fetch after the code expired is refused the
/// same way.
#[tokio::test]
async fn a_fetch_for_another_request_is_refused_and_silence_expires_the_code() {
    let vta = FakeVta::new();
    let (site, events) = site(&vta);
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(1))
        .await
        .unwrap();
    let wrong = fetch(&vta, &site, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").await;
    site.handle_inbound(wrong.clone()).await;
    let refused = &acks(&vta)[0];
    assert_eq!(refused["payload"]["code"], "permissionDenied");
    assert_eq!(
        refused["payload"]["message"],
        "No request is offered under that id."
    );
    assert_eq!(refused["threadId"], wrong["threadId"]);
    assert_eq!(refused["payload"]["inResponseTo"]["id"], wrong["id"]);
    verifies_as(refused, site.did()).await;

    let status = site
        .wait_for_pushed_grant(&offer.handle, Duration::from_secs(10))
        .await
        .unwrap();
    assert!(
        matches!(
            &status,
            GrantStatus::Ended {
                reason: EndReason::CodeExpired,
                ..
            }
        ),
        "{status:?}"
    );
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Ended {
            reason: EndReason::CodeExpired,
            ..
        }
    )));

    // A fetch of an expired offer: refused, nothing handed over.
    let vta = FakeVta::new();
    let (site, _) = self::site(&vta);
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(1))
        .await
        .unwrap();
    let late = fetch(&vta, &site, &offer.code.request_id).await;
    site.handle_inbound_as_of(late, affinidi_time::now() + Duration::from_secs(2))
        .await;
    assert_eq!(acks(&vta)[0]["payload"]["code"], "permissionDenied");
    assert_eq!(acks(&vta).len(), 1, "nothing handed over");
    assert_eq!(
        ended_by(&site.status(&offer.handle).await),
        Some(EndReason::CodeExpired)
    );
}

/// A fetch from the VTA whose payload is not exactly `{ requestId }` is
/// refused `malformedRequest`, unsigned; one that is not provably the VTA's
/// is not answered.
#[tokio::test]
async fn a_malformed_fetch_is_refused_unsigned_and_an_unprovable_one_ignored() {
    let vta = FakeVta::new();
    let (site, _) = site(&vta);
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(60))
        .await
        .unwrap();
    let mut doc = fetch(&vta, &site, &offer.code.request_id).await;
    doc.as_object_mut().unwrap().remove("proof");
    doc["payload"]["extra"] = json!(true);
    let doc = signed(doc, &vta.key).await;
    site.handle_inbound(doc).await;
    let refused = &acks(&vta)[0];
    assert_eq!(refused["payload"]["code"], "malformedRequest");
    assert!(refused.get("proof").is_none());

    let other = did_key();
    let mut forged = fetch(&vta, &site, &offer.code.request_id).await;
    forged.as_object_mut().unwrap().remove("proof");
    site.handle_inbound(signed(forged, &other).await).await;
    assert_eq!(acks(&vta).len(), 1, "an unprovable fetch is not answered");
    assert!(matches!(
        site.status(&offer.handle).await,
        Some(GrantStatus::Offered { fetched: false, .. })
    ));
}

/// From `a_failed_acknowledgement_keeps_the_grant_and_a_repush_is_acknowledged`:
/// the acknowledgement fails to send, the grant is kept and used, and the
/// VTA's re-push — the same document, or a later attempt with a fresh token —
/// is acknowledged again without replacing the grant held.
#[tokio::test]
async fn a_failed_acknowledgement_keeps_the_grant_and_a_repush_is_acknowledged() {
    let (vta, site, _, handle, thread) = handed_over().await;
    let base = acks(&vta).len();
    vta.failing_sends
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let response = grant_response(&site, &thread, &vta.did, &vta.key, &now_text()).await;
    let pushed = push(&site, &vta.did, &vta.key, json!({ "response": response })).await;
    site.handle_inbound(pushed.clone()).await;
    assert_eq!(acks(&vta).len(), base, "the acknowledgement was lost");
    assert!(matches!(
        site.status(&handle).await,
        Some(GrantStatus::Granted(_))
    ));

    vta.failing_sends
        .store(false, std::sync::atomic::Ordering::SeqCst);
    site.handle_inbound(pushed.clone()).await;
    let mut fresh = grant_response(&site, &thread, &vta.did, &vta.key, &now_text()).await;
    fresh.as_object_mut().unwrap().remove("proof");
    fresh["payload"]["accessToken"] = json!("hcp_at_a_later_attempt_0000000000000000");
    let fresh = signed(fresh, &vta.key).await;
    let later = push(&site, &vta.did, &vta.key, json!({ "response": fresh })).await;
    site.handle_inbound(later.clone()).await;
    let answers = &acks(&vta)[base..];
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0]["threadId"], pushed["threadId"]);
    assert_eq!(answers[1]["threadId"], later["threadId"]);
    for a in answers {
        assert_eq!(a["type"], format!("{ISSUED}#response"));
        assert_eq!(a["payload"], json!({ "grantId": GRANT_ID }));
    }
    vta.script([query_answer(&vta.did)]);
    site.query(&handle, query_args()).await.unwrap();
    assert_eq!(vta.sent()[0]["payload"]["accessToken"], TOKEN);
}

/// From `a_stale_or_wrong_issuer_response_on_a_handed_over_thread_is_refused`:
/// a carried response signed by the VTA but older than the hand-over, or one
/// that names another issuer, is refused `unknownRequest` and takes no grant.
#[tokio::test]
async fn a_stale_or_wrong_issuer_response_on_a_handed_over_thread_is_refused() {
    let (vta, site, _, handle, thread) = handed_over().await;
    let base = acks(&vta).len();
    let an_hour_ago =
        affinidi_time::format_rfc3339_secs(affinidi_time::now() - Duration::from_hours(1)).unwrap();
    let old = grant_response(&site, &thread, &vta.did, &vta.key, &an_hour_ago).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": old })).await)
        .await;
    let other = did_key();
    let foreign = grant_response(&site, &thread, &other.0, &other, &now_text()).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": foreign })).await)
        .await;
    // The VTA's issuer named, but signed by another key.
    let mut claimed = grant_response(&site, &thread, &vta.did, &vta.key, &now_text()).await;
    claimed.as_object_mut().unwrap().remove("proof");
    let claimed = signed(claimed, &other).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": claimed })).await)
        .await;

    let answers = &acks(&vta)[base..];
    assert_eq!(answers.len(), 3);
    for a in answers {
        assert_eq!(a["payload"]["code"], "hcp/grants/issued:unknownRequest");
    }
    assert!(matches!(
        site.status(&handle).await,
        Some(GrantStatus::Offered { fetched: true, .. })
    ));
}

/// A fetch of a handed-over offer after its code expired is not answered;
/// the offer still waits for its push.
#[tokio::test]
async fn a_fetch_after_the_code_expired_is_not_answered_once_handed_over() {
    let (vta, site, _, handle, _) = handed_over().await;
    let base = acks(&vta).len();
    let code = {
        let state = site.state.lock().await;
        match state.slots.get(&handle) {
            Some(Slot::Offered { request_id, .. }) => request_id.clone(),
            _ => panic!("offered"),
        }
    };
    let late = fetch(&vta, &site, &code).await;
    site.handle_inbound_as_of(late, affinidi_time::now() + Duration::from_secs(601))
        .await;
    assert_eq!(acks(&vta).len(), base, "not answered");
    assert!(matches!(
        site.status(&handle).await,
        Some(GrantStatus::Offered { fetched: true, .. })
    ));
}

/// A hand-over whose send fails stays handed over (the VTA may have had the
/// frame and may push); a fetch while the code is valid is answered again,
/// and a push on the thread is taken.
#[tokio::test]
async fn a_failed_hand_over_stays_handed_over_and_a_refetch_answers_again() {
    let vta = FakeVta::new();
    let (site, _) = site(&vta);
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(600))
        .await
        .unwrap();
    vta.failing_sends
        .store(true, std::sync::atomic::Ordering::SeqCst);
    site.handle_inbound(fetch(&vta, &site, &offer.code.request_id).await)
        .await;
    let Some(GrantStatus::Offered {
        fetched: true,
        thread_id,
        ..
    }) = site.status(&offer.handle).await
    else {
        panic!("still handed over")
    };
    assert!(acks(&vta).is_empty());

    vta.failing_sends
        .store(false, std::sync::atomic::Ordering::SeqCst);
    site.handle_inbound(fetch(&vta, &site, &offer.code.request_id).await)
        .await;
    let answers = acks(&vta);
    assert_eq!(answers.len(), 1);
    assert_eq!(
        answers[0]["payload"]["request"]["threadId"],
        json!(thread_id)
    );

    let response = grant_response(&site, &thread_id, &vta.did, &vta.key, &now_text()).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": response })).await)
        .await;
    assert!(matches!(
        site.status(&offer.handle).await,
        Some(GrantStatus::Granted(_))
    ));
}

/// A handed-over offer waits at most `HANDED_OVER_LIFETIME` for its push:
/// then the handle ends `NoPush`, a wait returns, its payload and thread
/// reservation are gone, and a late push answers no request of the site's.
/// A code that expires unfetched releases its thread the same way.
#[tokio::test]
async fn a_handed_over_offer_ends_when_no_push_comes_in_time() {
    let (vta, site, events, handle, thread) = handed_over().await;
    let later =
        affinidi_time::now() + crate::one_scan::HANDED_OVER_LIFETIME + Duration::from_secs(1);
    // Any inbound document, read at that time, sweeps the offers.
    site.handle_inbound_as_of(json!({ "type": "urn:example:nothing" }), later)
        .await;
    assert_eq!(
        ended_by(&site.status(&handle).await),
        Some(EndReason::NoPush)
    );
    assert!(!site.state.lock().await.threads.contains(&thread));
    assert!(events.events().iter().any(|e| matches!(
        e,
        HcpEvent::Ended {
            reason: EndReason::NoPush,
            ..
        }
    )));
    let status = site
        .wait_for_pushed_grant(&handle, Duration::from_secs(30))
        .await
        .unwrap();
    assert!(
        matches!(
            status,
            GrantStatus::Ended {
                reason: EndReason::NoPush,
                ..
            }
        ),
        "{status:?}"
    );

    let base = acks(&vta).len();
    let response = grant_response(&site, &thread, &vta.did, &vta.key, &now_text()).await;
    site.handle_inbound(push(&site, &vta.did, &vta.key, json!({ "response": response })).await)
        .await;
    assert_eq!(
        acks(&vta)[base]["payload"]["code"],
        "hcp/grants/issued:unknownRequest"
    );

    // Unfetched and expired: CodeExpired, and the thread is released.
    let offer = site
        .offer_by_code(request(), "", Duration::from_secs(1))
        .await
        .unwrap();
    let Some(GrantStatus::Offered { thread_id, .. }) = site.status(&offer.handle).await else {
        panic!("offered")
    };
    site.handle_inbound_as_of(
        json!({ "type": "urn:example:nothing" }),
        affinidi_time::now() + Duration::from_secs(2),
    )
    .await;
    assert_eq!(
        ended_by(&site.status(&offer.handle).await),
        Some(EndReason::CodeExpired)
    );
    assert!(!site.state.lock().await.threads.contains(&thread_id));
}

mod persistent;
mod restore;

/// A refusal of a new payload for `refused`, with `retryAfter` and
/// `details.reason` as given.
fn refused_with(vta: &str, code: &str, sent: Value) -> Value {
    let mut refusal = refused(vta, code, "no");
    for (name, value) in sent.as_object().unwrap() {
        refusal["payload"][name] = value.clone();
    }
    refusal
}

/// `retryAfter` 2030 is years away, so the wait left is long whenever this runs.
fn assert_refused_detail(err: &HcpError, operation: Operation, waits: bool, reason: Option<&str>) {
    let HcpError::Refused {
        operation: o,
        detail,
        ..
    } = err
    else {
        panic!("{err}")
    };
    assert_eq!(*o, operation);
    assert_eq!(
        detail.retry_after.is_some_and(|w| w.as_secs() > 3600),
        waits,
        "{detail:?}"
    );
    assert_eq!(detail.reason.as_deref(), reason);
}

/// A refusal keeps `retryAfter` and `details.reason`, so a host can tell "rate
/// limited, try then" from "unavailable"; anything not of that shape is dropped.
#[tokio::test]
async fn a_refusal_carries_retry_after_and_reason() {
    let ahead = "2030-01-01T00:00:00Z";
    for (code, sent, waits, reason) in [
        (
            "unavailable",
            json!({ "retryAfter": ahead, "details": { "reason": "denied" } }),
            true,
            Some("denied"),
        ),
        (
            "unavailable",
            json!({ "retryAfter": "soon", "details": { "reason": format!("bad {TOKEN}") } }),
            false,
            None,
        ),
        (
            "unavailable",
            json!({ "retryAfter": "2000-01-01T00:00:00Z" }),
            false,
            None,
        ),
        (
            "permissionDenied",
            json!({ "retryAfter": ahead }),
            false,
            None,
        ),
        ("unavailable", json!({}), false, None),
    ] {
        let vta = FakeVta::new();
        let v = vta.did.clone();
        vta.script([granted(&v), refused_with(&v, code, sent)]);
        let c = client(&vta);
        let handle = granted_handle(&c).await;
        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert_refused_detail(&err, Operation::Query, waits, reason);
    }
}

/// A refused request for a grant says when to ask again, too.
#[tokio::test]
async fn a_refused_request_carries_retry_after_and_reason() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([refused_with(
        &v,
        "unavailable",
        json!({ "retryAfter": "2030-01-01T00:00:00Z", "details": { "reason": "rate-limited" } }),
    )]);
    let c = client(&vta);
    let err = c.request_access(request()).await.unwrap_err();
    assert_refused_detail(&err, Operation::Request, true, Some("rate-limited"));
}

/// A renewal refused for good carries its reason.
#[tokio::test]
async fn a_final_renewal_refusal_carries_its_reason() {
    let vta = FakeVta::new();
    let v = vta.did.clone();
    vta.script([
        granted_persistent(&v, "2000-01-01T00:00:00Z"),
        refused_with(
            &v,
            "hcp/grants/renew:grantRevoked",
            json!({ "details": { "reason": "revoked" } }),
        ),
    ]);
    let c = client(&vta);
    let handle = granted_handle(&c).await;
    let err = c.query(&handle, query_args()).await.unwrap_err();
    assert_refused_detail(&err, Operation::Renew, false, Some("revoked"));
}

/// A token can have the shape of a reason: such a reason is dropped.
#[test]
fn a_reason_that_quotes_the_token_is_dropped() {
    let detail = RefusalDetail {
        retry_after: None,
        reason: Some("bad-secretword".into()),
    };
    let err = super::refusal(
        Operation::Query,
        "permissionDenied",
        "no",
        detail,
        Some("secretword"),
    );
    assert_refused_detail(&err, Operation::Query, false, None);
}
