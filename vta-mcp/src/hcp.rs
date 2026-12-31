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
use std::time::Duration;

use serde_json::{Value, json};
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
}

impl HcpClient {
    /// A client that connects on first use.
    pub fn new(config: HcpConfig) -> Result<Arc<Self>, String> {
        let inner = vta_hcp_client::HcpClient::new(config).map_err(|e| e.to_string())?;
        Ok(Arc::new(Self { inner }))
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
    pub async fn request_access(&self, payload: Value) -> Result<Value, ToolError> {
        let status = self.inner.request_access(payload).await.map_err(to_tool)?;
        Ok(describe(&status))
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
             for that purpose. Do not share further; tell the person."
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
            operation,
            code,
            message,
            detail,
        } => {
            let error = ToolError::new(
                "hcpRefused",
                format!("the VTA refused it ({code}): {message}"),
            );
            match detail.retry_after {
                Some(wait) => {
                    // Rounded up: a call within the wait is refused again.
                    let seconds = (wait.as_secs_f64().ceil() as u64).max(1);
                    error
                        .with_next(format!(
                            "the VTA asked to wait: nothing was done. Wait {seconds} seconds \
                             and try again after that."
                        ))
                        .with_details(json!({ "retryAfterSeconds": seconds }))
                }
                None => error.with_next(next_after_refusal(operation)),
            }
        }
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
        HcpError::NoAnswer(message) => ToolError::new(
            "hcpUnavailable",
            format!("the VTA did not answer: {message}"),
        )
        .with_next("try again shortly; if it keeps failing, call vta_status."),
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
        HcpError::ThreadInUse { .. } | HcpError::Identity(_) | HcpError::Internal(_) => {
            ToolError::new("internal", e.to_string())
        }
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

    const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";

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

    /// A refusal that says how long to wait tells the model, rounded up.
    #[test]
    fn a_refusal_with_a_wait_names_it() {
        let mut detail = vta_hcp_client::RefusalDetail::default();
        detail.retry_after = Some(Duration::from_millis(29_200));
        let body = to_tool(HcpError::Refused {
            operation: Operation::Request,
            code: "unavailable".into(),
            message: "rate limited".into(),
            detail,
        })
        .to_json();
        assert_eq!(body["error"], "hcpRefused");
        assert_eq!(body["details"], json!({ "retryAfterSeconds": 30 }));
        let next = body["next"].as_str().unwrap();
        assert!(next.contains("Wait 30 seconds"), "{next}");
        assert!(next.contains("try again after that"), "{next}");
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
                    detail: Default::default(),
                },
                "hcpRefused",
            ),
            (put_off(Operation::Renew), "hcpTryLater"),
            (HcpError::UnexpectedReply("x".into()), "hcpUnexpectedReply"),
            (HcpError::NoAnswer("x".into()), "hcpUnavailable"),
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
            detail: Default::default(),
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
