//! The bridge's HCP Context Client: the `hcp_*` tools' side of
//! [`vta_hcp_client`], which asks the person's VTA for a grant, holds the
//! access token and queries under it — so the model never sees the token
//! (HCP 10.5; docs/05-design-notes/hcp.md §4.2, §9.4).
//!
//! # Why a dedicated client
//!
//! An HCP request carries the client's `accessToken`, a bearer secret. A
//! generic gateway such as `vta_call` takes its payload from the model, so it
//! would put the token in the model's context and in the tool result; that is
//! why the guard refuses `hcp/*` to every generic bridge
//! ([`vti_mcp_common::guard::never_bridged`]). The client library is the other
//! half: it builds, signs and sends each `hcp/*` document itself, keeps the
//! token in this process, and gives the model a **grant handle** in its place.
//!
//! What stays here is what is the bridge's alone: each answer as the JSON a
//! tool returns, with the `next` step the model should take, and each failure
//! as a [`ToolError`] whose kind the model can act on. The token rules, the
//! transport (TSP > DIDComm from the VTA's DID document, never REST), the
//! hold and its resubmission, renewal and revocation notices are the
//! library's (`vta-hcp-client`).
//!
//! The client runs under an identity of its own (`--hcp-client-did`/
//! `--hcp-client-key`, or `--hcp-client-secrets`), never the bridge's VTA
//! identity: the agent client holds no ACL entry (hcp.md §4.3). The bridge
//! resubmits a held request on the model's demand (`hcp_access_status`), never
//! through a waiting loop, so a tool call never blocks for the hold's lifetime.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Mutex;
use vta_hcp_client::{Answer, GrantStatus, HcpError, Operation};
use vti_mcp_common::tool_error::ToolError;

pub use vta_hcp_client::{
    ClientSecrets, ENTRIES_GET, ENTRIES_REVISE, ENTRIES_WITHDRAW, GRANTS_READ_OWN,
    GRANTS_RELINQUISH, HcpConfig, QUERY, QueryArgs, REQUEST, SHARES_REPORT,
};

/// What the model is told to do when the HCP client cannot be used at all.
const NEXT_UNAVAILABLE: &str = "only the operator can configure the bridge's HCP client \
                                (--hcp-client-did and --hcp-client-key, or --hcp-client-secrets, \
                                with --vta-did), and vta-mcp has to be restarted for it. Do not \
                                retry.";

/// The bridge's HCP Context Client. One per process; every MCP host on a
/// `--listen` bridge shares its grants.
pub struct HcpClient {
    inner: Arc<vta_hcp_client::HcpClient>,
    unanswered: Mutex<Unanswered>,
    /// Requests the person may still be deciding on, with their handles.
    held: Mutex<Vec<(Value, String)>>,
}

/// How long a request for access that got no usable answer keeps its thread:
/// the VTA answers a repeated request from its record for an hour.
const UNANSWERED_KEPT: Duration = Duration::from_secs(60 * 60);

/// The most unanswered requests remembered; the oldest gives way.
const UNANSWERED_MOST: usize = 32;

/// The threads of requests for access that got no usable answer yet, by
/// payload. The VTA knows a repeated request by its thread and payload, so the
/// same request made again goes on the same thread, and the person is asked
/// once.
#[derive(Default)]
struct Unanswered(Vec<(Value, String, Instant)>);

impl Unanswered {
    /// The thread `payload` goes on: the one it went on before, or a new one,
    /// which is kept from now on.
    fn thread_for(&mut self, payload: &Value, now: Instant) -> String {
        self.0
            .retain(|(_, _, since)| now.duration_since(*since) < UNANSWERED_KEPT);
        if let Some((_, thread, _)) = self.0.iter().find(|(p, _, _)| p == payload) {
            return thread.clone();
        }
        if self.0.len() >= UNANSWERED_MOST {
            self.0.remove(0);
        }
        let thread = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        self.0.push((payload.clone(), thread.clone(), now));
        thread
    }

    /// The request on `thread` is answered: the same payload is a new request
    /// from here on.
    fn answered(&mut self, thread: &str) {
        self.0.retain(|(_, t, _)| t != thread);
    }
}

/// Whether `result` leaves a request for access without an answer, so that the
/// same request has to go on the same thread.
fn still_unanswered(result: &Result<GrantStatus, HcpError>) -> bool {
    match result {
        Err(
            HcpError::NotChecked { .. }
            | HcpError::NoAnswer(_)
            | HcpError::UnexpectedReply(_)
            | HcpError::Connect(_)
            | HcpError::ThreadInUse { .. }
            | HcpError::Internal(_),
        ) => true,
        Err(HcpError::Refused { code, .. }) => could_not_answer(code),
        _ => false,
    }
}

/// Whether a refusal's code says the VTA could not answer for now (the
/// framework's codes for a failure on its own side), not that it said no.
fn could_not_answer(code: &str) -> bool {
    matches!(
        code.rsplit([':', '/']).next(),
        Some("unavailable" | "internalError" | "indeterminate")
    )
}

impl HcpClient {
    /// A client that connects on first use.
    pub fn new(config: HcpConfig) -> Result<Arc<Self>, String> {
        let inner = vta_hcp_client::HcpClient::new(config).map_err(|e| e.to_string())?;
        Ok(Self::over(inner))
    }

    fn over(inner: Arc<vta_hcp_client::HcpClient>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            unanswered: Mutex::default(),
            held: Mutex::default(),
        })
    }

    /// The client's DID.
    pub fn did(&self) -> &str {
        self.inner.did()
    }

    /// Let a held request be resubmitted now, whatever its `retryAfter` (tests
    /// that cannot wait the VTA's hint out).
    #[cfg(all(test, feature = "hcp-e2e"))]
    pub(crate) async fn ready_now(&self, handle: &str) {
        self.inner.ready_now(handle).await;
    }

    /// The library client itself, for an end-to-end test of an operation the
    /// bridge offers no tool for (`hcp/entries/create`).
    #[cfg(all(test, feature = "hcp-e2e"))]
    pub(crate) fn library(&self) -> &Arc<vta_hcp_client::HcpClient> {
        &self.inner
    }

    /// Close the connection and stop listening for notices.
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }

    /// Ask the person, through their VTA, for access (`hcp/grants/request`).
    /// The same request made again after no usable answer goes on its first
    /// thread ([`Unanswered`]). Made again while the person decides, it gives
    /// the pending handle, and they are not asked anew.
    pub async fn request_access(&self, payload: Value) -> Result<Value, ToolError> {
        if let Some(status) = self.held(&payload).await {
            return Ok(describe(&status));
        }
        let thread = self
            .unanswered
            .lock()
            .await
            .thread_for(&payload, Instant::now());
        let result = self
            .inner
            .request_access_on(payload.clone(), thread.clone())
            .await;
        if let Ok(GrantStatus::Pending { handle, .. }) = &result {
            self.held.lock().await.push((payload, handle.clone()));
        }
        if !still_unanswered(&result) {
            self.unanswered.lock().await.answered(&thread);
        }
        Ok(describe(&result.map_err(to_tool)?))
    }

    /// The state of an equal request that is still pending. Forgets those that
    /// no longer are.
    async fn held(&self, payload: &Value) -> Option<GrantStatus> {
        let mut held = self.held.lock().await;
        if held.is_empty() {
            return None;
        }
        let mut pending = self.inner.grants().await;
        pending.retain(|g| matches!(g, GrantStatus::Pending { .. }));
        held.retain(|(_, handle)| pending.iter().any(|g| g.handle() == handle));
        let (_, handle) = held.iter().find(|(p, _)| p == payload)?;
        pending.into_iter().find(|g| g.handle() == handle)
    }

    /// Where a request stands (`hcp_access_status`). A held one is resubmitted
    /// once `retryAfter` has passed, on its own thread with its own payload.
    pub async fn access_status(&self, handle: &str) -> Result<Value, ToolError> {
        let status = self.inner.access_status(handle).await.map_err(to_tool)?;
        Ok(describe(&status))
    }

    /// Query the person's context under a grant (`hcp/entries/query`).
    pub async fn query(&self, handle: &str, args: QueryArgs) -> Result<Value, ToolError> {
        answered(self.inner.query(handle, args).await)
    }

    /// Read one entry under a grant (`hcp/entries/get/0.3`).
    pub async fn get_entry(&self, handle: &str, request: Value) -> Result<Value, ToolError> {
        answered(self.inner.get_entry(handle, request).await)
    }

    /// Write the next version of an entry under a grant (`hcp/entries/revise/0.3`).
    pub async fn revise_entry(&self, handle: &str, request: Value) -> Result<Value, ToolError> {
        answered(self.inner.revise_entry(handle, request).await)
    }

    /// Withdraw an entry under a grant (`hcp/entries/withdraw/0.3`).
    pub async fn withdraw_entry(&self, handle: &str, request: Value) -> Result<Value, ToolError> {
        answered(self.inner.withdraw_entry(handle, request).await)
    }

    /// Report a share under a grant (`hcp/shares/report/0.1`).
    pub async fn report_share(&self, handle: &str, request: Value) -> Result<Value, ToolError> {
        answered(self.inner.report_share(handle, request).await)
    }

    /// The grant `handle` stands for, as the VTA holds it now
    /// (`hcp/grants/read-own/0.1`).
    pub async fn read_grant(&self, handle: &str) -> Result<Value, ToolError> {
        answered(self.inner.read_grant(handle).await)
    }

    /// Give up the grant `handle` stands for (`hcp/grants/relinquish/0.1`).
    pub async fn relinquish(&self, handle: &str) -> Result<Value, ToolError> {
        answered(self.inner.relinquish(handle).await)
    }

    /// Every handle this bridge holds, and its state (never a token).
    pub async fn list(&self) -> Value {
        let grants: Vec<Value> = self.inner.grants().await.iter().map(describe).collect();
        json!({
            "clientDid": self.inner.did(),
            "transport": self.inner.transport(),
            "grants": grants,
        })
    }
}

/// An answer under a grant, as the tool returns it: the handle beside the
/// VTA's (scrubbed) response.
fn answered(result: Result<Answer, HcpError>) -> Result<Value, ToolError> {
    let answer = result.map_err(to_tool)?;
    let mut out = json!({ "handle": answer.handle });
    if let (Some(out), Some(r)) = (out.as_object_mut(), answer.payload.as_object()) {
        out.extend(r.clone());
    }
    Ok(out)
}

fn pending(handle: &str, wait: Duration) -> Value {
    json!({
        "handle": handle,
        "status": "pending",
        "retryAfterSeconds": wait.as_secs().max(1),
        "next": "the person has been asked to approve this on their device. Tell them, then call \
                 hcp_access_status with this handle once retryAfterSeconds have passed.",
    })
}

/// A handle's state for the model: never its token.
fn describe(status: &GrantStatus) -> Value {
    match status {
        GrantStatus::Pending {
            handle,
            retry_after,
            ..
        } => pending(handle, *retry_after),
        GrantStatus::Granted(info) => {
            // A persistent grant's token is renewed on the next query.
            let expired = info.token_expired();
            json!({
                "handle": info.handle,
                "status": if expired { "expired" } else { "granted" },
                "grant": info.grant,
                "persistent": info.persistent,
                "tokenExpiresAt": info.token_expires_at,
                "next": if expired {
                    "the grant's token has expired; ask the person before requesting access again."
                } else {
                    "query the person's context with hcp_query and this handle, for a purpose the \
                     grant names."
                },
            })
        }
        GrantStatus::Ended {
            handle,
            grant_id,
            reason,
        } => json!({
            "handle": handle,
            "status": "ended",
            "grantId": grant_id,
            "reason": reason.to_string(),
        }),
        other => json!({ "handle": other.handle(), "status": "unknown" }),
    }
}

/// What the model is told to do after the VTA refused `operation`.
fn next_after_refusal(operation: Operation) -> &'static str {
    match operation {
        Operation::Request => {
            "the request was refused or the person declined it, or it was held too long. Do not \
             resubmit it; ask the person, then make a new request if they agree."
        }
        Operation::Renew => {
            "the grant can no longer be renewed: it was revoked, has expired, or its renewal \
             period has ended. Ask the person before requesting access again with \
             hcp_request_access."
        }
        Operation::Query => {
            "the VTA refused the query. The grant may not cover this purpose or category, or it \
             may have been revoked or have expired — the VTA gives the same answer for each. Call \
             hcp_access_status, and do not retry the same query."
        }
        Operation::GetEntry => {
            "the VTA refused the read. The grant may not cover this entry, purpose or category, \
             or it may have been revoked or have expired. Call hcp_access_status; do not retry \
             the same read."
        }
        Operation::ReviseEntry => {
            "the VTA refused the revision. On versionConflict, read the entry again with \
             hcp_get_entry and revise its current version; otherwise the grant may not permit \
             writing it. Do not retry unchanged."
        }
        Operation::WithdrawEntry => {
            "the VTA refused the withdrawal; the grant may not permit it. Do not retry unchanged."
        }
        Operation::ReportShare => {
            "the VTA refused the report: the grant may not permit sharing with that recipient or \
             for that purpose, or, on taskFailed, an earlier attempt at the same report may \
             already be recorded. Do not report it again and do not share further; tell the \
             person."
        }
        Operation::ReadGrant => {
            "the VTA refused: the grant may have been revoked or have expired. Call \
             hcp_access_status."
        }
        Operation::Relinquish => {
            "the VTA refused: the grant may already have ended. Call hcp_access_status."
        }
        _ => "the VTA refused it. Call hcp_access_status; do not retry unchanged.",
    }
}

/// What the model is told while the VTA cannot answer for now: nothing ended,
/// so the person is not asked again.
fn next_while_put_off(operation: Operation, seconds: u64) -> String {
    match operation {
        Operation::Request => format!(
            "the request is still open and the person may be deciding on it. Do not ask them \
             again and do not make a new request. Wait {seconds} seconds, then call \
             hcp_access_status with this handle."
        ),
        _ => format!(
            "the person's approval still stands. Do not ask them again and do not request access \
             again. Nothing was done; wait {seconds} seconds, then make the same call again with \
             this handle."
        ),
    }
}

/// The library's failure as the tool error the model reads.
fn to_tool(e: HcpError) -> ToolError {
    match e {
        HcpError::UnknownHandle { handle } => ToolError::new(
            "notFound",
            format!("no grant handle `{handle}` in this bridge"),
        )
        .with_next("call hcp_list_grants to see the handles this bridge holds."),
        HcpError::NotGranted { handle } => ToolError::new(
            "notGranted",
            format!("{handle} is still waiting for the person's decision"),
        )
        .with_next("call hcp_access_status with this handle once retryAfter has passed."),
        HcpError::GrantEnded { handle, reason } => {
            ToolError::new("grantEnded", format!("{handle} has ended: {reason}")).with_next(
                "this grant can no longer be used. Ask the person before requesting access again \
                 with hcp_request_access.",
            )
        }
        HcpError::InvalidArguments(message) => ToolError::new("invalidArguments", message),
        HcpError::TokenInRequest => ToolError::new(
            "invalidArguments",
            "the request names no `accessToken`: the bridge adds the grant's own",
        ),
        HcpError::InvalidRequest { task, detail } if task == Operation::Request.task() => {
            ToolError::new(
                "invalidRequest",
                format!("the request does not match {task}: {detail}"),
            )
            .with_next(
                "correct it against the specification: `access` is an array of details, each \
                 with `type`, `actions`, `categories` and `purposes`.",
            )
        }
        HcpError::InvalidRequest { task, detail } => ToolError::new(
            "invalidRequest",
            format!("the request does not match {task}: {detail}"),
        )
        .with_next("correct it against the task's specification and call again."),
        HcpError::Refused {
            operation: Operation::Request,
            code,
            message,
        } if could_not_answer(&code) => ToolError::new(
            "hcpTryLater",
            format!("the VTA could not do it for now ({code}): {message}"),
        )
        .with_next(
            "nobody declined it. Make the same call again shortly with exactly the same \
             arguments: the person is not asked twice. If it keeps failing, call vta_status.",
        ),
        HcpError::Refused {
            operation,
            code,
            message,
        } => ToolError::new(
            "hcpRefused",
            format!("the VTA refused it ({code}): {message}"),
        )
        .with_next(next_after_refusal(operation)),
        HcpError::PutOff {
            handle,
            operation,
            code,
            message,
            retry_after,
        } => {
            // Rounded up: a call within the wait fails the same way.
            let seconds = (retry_after.as_secs_f64().ceil() as u64).max(1);
            ToolError::new(
                "hcpTryLater",
                format!("the VTA could not do it for now ({code}): {message}"),
            )
            .with_next(next_while_put_off(operation, seconds))
            .with_details(json!({ "handle": handle, "retryAfterSeconds": seconds }))
        }
        HcpError::UnexpectedReply(message) => ToolError::new("hcpUnexpectedReply", message),
        e @ HcpError::NotChecked { .. } => ToolError::new("hcpUnavailable", e.to_string())
            .with_next(
                "the VTA may have done it. Make the same call again shortly with exactly the same \
                 arguments: the person is not asked twice and nothing is recorded twice. If it \
                 keeps failing, call vta_status.",
            ),
        HcpError::NoAnswer(message) => ToolError::new(
            "hcpUnavailable",
            format!("the VTA did not answer: {message}"),
        )
        .with_next(
            "make the same call again shortly with exactly the same arguments; if it keeps \
             failing, call vta_status.",
        ),
        e @ HcpError::Connect(_) if e.is_no_matching_protocol() => {
            let HcpError::Connect(inner) = e else {
                unreachable!("matched as a connect failure")
            };
            ToolError::new(
                "noMatchingProtocol",
                format!(
                    "{inner}. The HCP client speaks TSP and DIDComm (hcp/* is refused over REST)"
                ),
            )
            .with_next(
                "the person's VTA advertises no transport the HCP client can use. Only the VTA's \
                 operator can enable TSP or DIDComm on it. Do not retry.",
            )
        }
        HcpError::Connect(inner) => ToolError::new("hcpUnavailable", inner.to_string()).with_next(
            "the bridge's HCP client could not reach the VTA through its mediator. Call \
             vta_status; the operator may have to fix the client identity or the VTA's DID.",
        ),
        HcpError::ThreadInUse { .. } => ToolError::new(
            "hcpTryLater",
            "the same request for access is already on its way to the VTA",
        )
        .with_next("do not ask again: call hcp_list_grants shortly to see where it stands."),
        HcpError::Identity(_) | HcpError::Internal(_) => ToolError::new("internal", e.to_string()),
        other => ToolError::new("failed", other.to_string()),
    }
}

/// The error the HCP tools give when the bridge has no HCP client.
pub fn not_configured() -> ToolError {
    ToolError::new(
        "unavailable",
        "this bridge has no HCP client configured, so it cannot ask for or use access to the \
         person's context",
    )
    .with_next(NEXT_UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_hcp_client::EndReason;
    use vta_sdk::error::VtaError;
    use vta_sdk::trust_task_sign::HolderKey;

    const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";

    /// A VTA whose key cannot be looked up: every answer is a hold with a proof
    /// nothing can check.
    #[derive(Default)]
    struct Unchecked(std::sync::Mutex<Vec<Value>>);

    const VTA: &str = "did:web:vta.example";

    #[async_trait::async_trait]
    impl vta_hcp_client::HcpWire for Unchecked {
        async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
            let thread = document["threadId"].clone();
            self.0.lock().unwrap().push(document);
            Ok(json!({
                "id": "urn:uuid:7a0c1f0e-1111-4222-8333-444455556666",
                "type": "https://trusttasks.org/spec/trust-task-next-step/0.1",
                "issuer": VTA,
                "issuedAt": "2026-12-01T00:00:00Z",
                "threadId": thread,
                "payload": {
                    "continuation": "resubmit",
                    "expects": [{
                        "typeUri": format!("{REQUEST}#request"),
                        "hint": { "retryAfter": 1 },
                    }],
                },
                "proof": {
                    "type": "DataIntegrityProof",
                    "cryptosuite": "eddsa-jcs-2022",
                    "verificationMethod": format!("{VTA}#key-1"),
                    "proofPurpose": "authentication",
                    "created": "2026-12-01T00:00:00Z",
                    "proofValue": "z3yQ",
                },
            }))
        }
        async fn send(&self, _: Value) -> Result<(), VtaError> {
            Ok(())
        }
        async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
            Ok(None)
        }
    }

    fn access(category: &str) -> Value {
        json!({
            "access": [{
                "type": "https://hcp.example/spec/authorization/context-access",
                "actions": ["read"],
                "categories": [category],
                "purposes": [{ "code": "https://hcp.example/purposes/travel", "description": "Book travel" }],
            }],
        })
    }

    /// "Make the same call again" asks the person once: the second request goes
    /// on the thread of the first, and another request on one of its own.
    #[tokio::test]
    async fn the_same_request_made_again_goes_on_the_same_thread() {
        let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let vta = Arc::new(Unchecked::default());
        let config = HcpConfig::new(ClientSecrets::did_key(did, key), VTA);
        let hcp =
            HcpClient::over(vta_hcp_client::HcpClient::with_wire(config, vta.clone()).unwrap());

        for category in ["preferences", "preferences", "health"] {
            let e = hcp.request_access(access(category)).await.unwrap_err();
            assert_eq!(e.kind, "hcpUnavailable", "{}", e.message);
        }

        let sent = vta.0.lock().unwrap().clone();
        let [first, again, other] = sent.as_slice() else {
            panic!("three requests, not {}", sent.len())
        };
        assert_eq!(first["threadId"], again["threadId"]);
        assert_eq!(first["payload"], again["payload"]);
        assert_ne!(first["threadId"], other["threadId"]);
    }

    /// A VTA that holds the request on a thread, and answers the next one on
    /// that thread with a refusal.
    struct Deciding {
        key: (String, String),
        sent: std::sync::Mutex<Vec<Value>>,
    }

    #[async_trait::async_trait]
    impl vta_hcp_client::HcpWire for Deciding {
        async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
            let thread = document["threadId"].clone();
            let asked = {
                let mut sent = self.sent.lock().unwrap();
                sent.push(document);
                sent.iter().filter(|d| d["threadId"] == thread).count()
            };
            let (typ, payload) = if asked == 1 {
                (
                    "https://trusttasks.org/spec/trust-task-next-step/0.1",
                    json!({
                        "continuation": "resubmit",
                        "expects": [{
                            "typeUri": format!("{REQUEST}#request"),
                            "hint": { "retryAfter": 60 },
                        }],
                    }),
                )
            } else {
                (
                    "https://trusttasks.org/spec/trust-task-error/0.1",
                    json!({ "code": "permissionDenied", "message": "declined" }),
                )
            };
            let mut reply = serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": typ,
                "issuer": self.key.0,
                "issuedAt": "2026-12-01T00:00:00Z",
                "threadId": thread,
                "payload": payload,
            }))
            .unwrap();
            let (did, key) = &self.key;
            let key = HolderKey::from_did_key(did, key.clone()).unwrap();
            vta_sdk::trust_task_sign::sign_in_place_with(&mut reply, &key)
                .await
                .unwrap();
            Ok(serde_json::to_value(&reply).unwrap())
        }
        async fn send(&self, _: Value) -> Result<(), VtaError> {
            Ok(())
        }
        async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
            Ok(None)
        }
    }

    /// While the person decides, the same request gives the handle it has and
    /// sends nothing. Once they have decided it is a new request.
    #[tokio::test]
    async fn the_same_request_made_again_while_held_gives_the_same_handle() {
        let did_key = || {
            let (did, key, _) = vta_sdk::did_key::generate_did_key().unwrap();
            (did, key)
        };
        let vta = Arc::new(Deciding {
            key: did_key(),
            sent: Default::default(),
        });
        let (did, key) = did_key();
        let config = HcpConfig::new(ClientSecrets::did_key(did, key), &vta.key.0);
        let hcp =
            HcpClient::over(vta_hcp_client::HcpClient::with_wire(config, vta.clone()).unwrap());
        let sent = || vta.sent.lock().unwrap().len();

        let first = hcp.request_access(access("preferences")).await.unwrap();
        assert_eq!(first["status"], "pending", "{first}");
        let again = hcp.request_access(access("preferences")).await.unwrap();
        assert_eq!(again["status"], "pending", "{again}");
        assert_eq!(again["handle"], first["handle"]);
        assert_eq!(sent(), 1);
        let other = hcp.request_access(access("health")).await.unwrap();
        assert_ne!(other["handle"], first["handle"]);
        assert_eq!(sent(), 2);

        let handle = first["handle"].as_str().unwrap();
        hcp.inner.ready_now(handle).await;
        let declined = hcp.access_status(handle).await.unwrap_err();
        assert_eq!(declined.kind, "hcpRefused", "{}", declined.message);
        let anew = hcp.request_access(access("preferences")).await.unwrap();
        assert_eq!(anew["status"], "pending", "{anew}");
        assert_ne!(anew["handle"], first["handle"]);
        assert_eq!(sent(), 4);
    }

    /// A thread is kept until its request is answered or an hour has passed,
    /// and only so many are kept.
    #[test]
    fn an_unanswered_request_keeps_its_thread_for_a_while() {
        let start = Instant::now();
        let mut kept = Unanswered::default();
        let first = kept.thread_for(&access("a"), start);
        let near = start + UNANSWERED_KEPT - Duration::from_secs(1);
        assert_eq!(kept.thread_for(&access("a"), near), first);
        let late = kept.thread_for(&access("a"), start + UNANSWERED_KEPT);
        assert_ne!(late, first, "an hour ends it");

        kept.answered(&late);
        assert_ne!(
            kept.thread_for(&access("a"), start),
            late,
            "an answer ends it"
        );

        for n in 0..2 * UNANSWERED_MOST {
            kept.thread_for(&access(&n.to_string()), start);
        }
        assert_eq!(kept.0.len(), UNANSWERED_MOST);
    }

    /// Only an answer, or a request the VTA would never see, ends the thread.
    #[test]
    fn what_leaves_a_request_unanswered() {
        let thread_id = "urn:uuid:t".to_string();
        for e in [
            HcpError::NotChecked {
                thread_id: thread_id.clone(),
            },
            HcpError::NoAnswer("x".into()),
            HcpError::UnexpectedReply("x".into()),
            HcpError::Connect(VtaError::DidcommTransport("down".into())),
            HcpError::ThreadInUse { thread_id },
            HcpError::Internal("x".into()),
        ] {
            assert!(still_unanswered(&Err(e)));
        }
        let refused = |code: &str| HcpError::Refused {
            operation: Operation::Request,
            code: code.into(),
            message: "x".into(),
        };
        for code in ["unavailable", "internalError", "indeterminate"] {
            assert!(still_unanswered(&Err(refused(code))), "{code}");
            assert_eq!(to_tool(refused(code)).kind, "hcpTryLater");
        }
        assert!(!still_unanswered(&Err(refused("permissionDenied"))));
        assert_eq!(to_tool(refused("permissionDenied")).kind, "hcpRefused");
        assert!(!still_unanswered(&Err(put_off(Operation::Request))));
    }

    fn put_off(operation: Operation) -> HcpError {
        HcpError::PutOff {
            handle: "hcp-1".into(),
            operation,
            code: "unavailable".into(),
            message: "busy".into(),
            retry_after: Duration::from_millis(29_200),
        }
    }

    /// A refusal only for now never sends the model back to the person: it
    /// names the wait and the handle that is still good.
    #[test]
    fn a_failure_only_for_now_does_not_ask_the_person_again() {
        for (operation, says) in [
            (Operation::Renew, "approval still stands"),
            (Operation::ReadGrant, "approval still stands"),
            (Operation::Request, "still open"),
        ] {
            let body = to_tool(put_off(operation)).to_json();
            assert_eq!(body["error"], "hcpTryLater");
            assert_eq!(
                body["details"],
                json!({ "handle": "hcp-1", "retryAfterSeconds": 30 })
            );
            let next = body["next"].as_str().unwrap();
            assert!(next.contains(says), "{next}");
            assert!(next.contains("Do not ask them again"), "{next}");
            assert!(next.contains("30 seconds"), "{next}");
        }
    }

    /// Each library failure keeps the kind the model has always read, so a
    /// model's handling of a shipped kind does not change under it.
    #[test]
    fn library_failures_keep_their_tool_kinds() {
        let cases = [
            (HcpError::UnknownHandle { handle: "h".into() }, "notFound"),
            (HcpError::NotGranted { handle: "h".into() }, "notGranted"),
            (
                HcpError::GrantEnded {
                    handle: "h".into(),
                    reason: EndReason::Revoked,
                },
                "grantEnded",
            ),
            (HcpError::InvalidArguments("x".into()), "invalidArguments"),
            (HcpError::TokenInRequest, "invalidArguments"),
            (
                HcpError::InvalidRequest {
                    task: "hcp/entries/get/0.3",
                    detail: "x".into(),
                },
                "invalidRequest",
            ),
            (
                HcpError::Refused {
                    operation: Operation::Query,
                    code: "permissionDenied".into(),
                    message: "no".into(),
                },
                "hcpRefused",
            ),
            (put_off(Operation::Renew), "hcpTryLater"),
            (HcpError::UnexpectedReply("x".into()), "hcpUnexpectedReply"),
            (HcpError::NoAnswer("x".into()), "hcpUnavailable"),
            (
                HcpError::NotChecked {
                    thread_id: "urn:uuid:t".into(),
                },
                "hcpUnavailable",
            ),
            (
                HcpError::Connect(VtaError::DidcommTransport("down".into())),
                "hcpUnavailable",
            ),
            (
                HcpError::Connect(VtaError::NoMatchingProtocol {
                    counterparty_did: "did:web:vta.example".into(),
                    ours: vec![],
                    theirs: vec![],
                }),
                "noMatchingProtocol",
            ),
            (HcpError::Internal("x".into()), "internal"),
        ];
        for (error, kind) in cases {
            let shown = format!("{error}");
            assert_eq!(to_tool(error).kind, kind, "{shown}");
        }
    }

    #[test]
    fn the_messages_the_model_reads_are_unchanged() {
        let e = to_tool(HcpError::UnknownHandle {
            handle: "hcp-nope".into(),
        });
        assert_eq!(e.message, "no grant handle `hcp-nope` in this bridge");
        let e = to_tool(HcpError::GrantEnded {
            handle: "hcp-1".into(),
            reason: EndReason::Refused {
                code: "permissionDenied".into(),
            },
        });
        assert_eq!(e.message, "hcp-1 has ended: refused (permissionDenied)");
        let e = to_tool(HcpError::Refused {
            operation: Operation::Renew,
            code: "hcp/grants/renew:grantRevoked".into(),
            message: "revoked".into(),
        });
        assert_eq!(
            e.message,
            "the VTA refused it (hcp/grants/renew:grantRevoked): revoked"
        );
    }

    #[test]
    fn a_status_is_described_without_its_token() {
        let pending = describe(&GrantStatus::Pending {
            handle: "hcp-1".into(),
            thread_id: "urn:uuid:t".into(),
            retry_after: Duration::ZERO,
        });
        assert_eq!(pending["status"], "pending");
        assert_eq!(pending["retryAfterSeconds"], 1);
        let ended = describe(&GrantStatus::Ended {
            handle: "hcp-1".into(),
            grant_id: Some("urn:uuid:g".into()),
            reason: EndReason::Revoked,
        });
        assert_eq!(
            ended,
            json!({ "handle": "hcp-1", "status": "ended", "grantId": "urn:uuid:g", "reason": "revoked by the person" })
        );
        assert!(!format!("{pending}{ended}").contains(TOKEN));
    }
}
