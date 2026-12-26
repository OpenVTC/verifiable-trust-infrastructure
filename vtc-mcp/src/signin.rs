//! Signing in as yourself: the bridge as the starter of a wallet sign-in.
//!
//! The portal and the console sign a person in by the trigger-link flow: the
//! page holds a fresh key, opens an `auth/oob` request, the person approves it
//! in their wallet, and the page redeems a session bound to its key. This
//! bridge is that page. Its own `did:key` — the one it runs with — opens the
//! request; the operator pastes the trigger link into their wallet (the
//! browser wallet's popup, *Open a link from your assistant*) or scans it with
//! a phone wallet, types the match number this bridge shows them, and
//! approves; the bridge redeems.
//!
//! The link is never to be *clicked* in a browser tab: the bridge has no page
//! on the portal, and a wallet that sees the click holds it to the portal's
//! origin and refuses it as `wrong-origin` (VTI-LNK-105). A pasted or scanned
//! code has no page, so the number the person types is what ties the approval
//! to them (VTI-LNK-107); the community checks it against the one it gave
//! this bridge.
//!
//! What that yields (`vtc_client::signin`):
//!
//! - **`member`**: the bridge's key is delegated to sign the portal's task
//!   families — the directory, boards, badges, … — as the member, for the
//!   session. No entry of its own, no role: the member's standing, read fresh
//!   at every call.
//! - **`admin`**: a console session for the bridge's key, so `auth/whoami`
//!   answers for it. Signed administrative documents still need a
//!   signing-key delegation of the administrator's DID; that is the next
//!   piece.
//!
//! Three tools, because MCP is request-and-answer and the person acts in
//! between: `vtc_sign_in` opens the request and returns the link;
//! `vtc_sign_in_finish` polls and returns as soon as there is something for
//! the person to do — the match number to confirm — or the session;
//! `vtc_sign_in_cancel` withdraws an open request.

use std::time::{Duration, Instant};

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::service::Peer;
use rmcp::{ErrorData as McpError, RoleServer, tool, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use vtc_client::signin::{SignInAudience, SignInPoll, task};

use crate::server::VtcMcp;
use vti_mcp_common::tool_error::ToolError;

/// How this bridge names itself to the approver: the wallet shows the
/// starter's user agent beside the request.
pub(crate) fn starter() -> String {
    format!("vtc-mcp/{}", env!("CARGO_PKG_VERSION"))
}

/// A sign-in step the community (or the client) refused, as a tool result
/// the model reads (#2594), with the refusal's own code when it has one.
fn sign_in_failed(e: vtc_client::VtcError) -> ToolError {
    let message = e.to_string();
    match e {
        vtc_client::VtcError::SignIn { code, details, .. } => {
            ToolError::new("signInRefused", message)
                .with_next(
                    "the sign-in did not go ahead. Read the code; start again with vtc_sign_in \
                     if the person still wants to sign in.",
                )
                .with_details(json!({ "code": code, "details": details }))
        }
        _ => ToolError::new("signInFailed", message).with_next(
            "call vtc_status to see how the bridge is connected, then start again with \
             vtc_sign_in.",
        ),
    }
}

/// The longest one `finish` call waits before answering with where the
/// request stands.
const MAX_WAIT_SECS: u64 = 300;
/// The default.
const DEFAULT_WAIT_SECS: u64 = 90;
/// Between polls; the community holds each one for a while itself.
const POLL_GAP: Duration = Duration::from_millis(750);

/// An open request, kept so `finish` and `cancel` need no id.
#[derive(Debug, Clone)]
pub(crate) struct PendingSignIn {
    pub request_id: String,
    pub audience: SignInAudience,
    pub trigger_link: String,
    pub claim_closes_at: String,
    /// The match number already reported to the person, so a poll that sees
    /// it again keeps waiting rather than returning it twice.
    pub shown_match_number: Option<String>,
}

/// Who this bridge is signed in as.
#[derive(Debug, Clone)]
pub(crate) struct SignedInAs {
    pub subject: String,
    pub display_name: Option<String>,
    pub audience: SignInAudience,
    pub session_ends_at: Option<String>,
    pub amr: Vec<String>,
}

impl SignedInAs {
    pub(crate) fn to_json(&self) -> Value {
        json!({
            "subject": self.subject,
            "displayName": self.display_name,
            "audience": self.audience.as_str(),
            "sessionEndsAt": self.session_ends_at,
            "amr": self.amr,
        })
    }
}

/// The bridge's sign-in state.
#[derive(Debug, Default)]
pub(crate) struct SignInState {
    pub pending: Option<PendingSignIn>,
    pub signed_in: Option<SignedInAs>,
    /// The identity this bridge's key was enrolled to act for, this run.
    pub delegation_of: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignInParams {
    /// `member` (default): the member portal's standing. `admin`: the
    /// operator console's.
    #[serde(default)]
    pub audience: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignInFinishParams {
    /// The request to finish; the one `vtc_sign_in` opened when omitted.
    #[serde(default)]
    pub request_id: Option<String>,
    /// How long to wait for the person before answering with where the
    /// request stands (default 90, at most 300 seconds).
    #[serde(default)]
    pub wait_seconds: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SignInCancelParams {
    /// The request to cancel; the open one when omitted.
    #[serde(default)]
    pub request_id: Option<String>,
}

fn next_after_sign_in(audience: SignInAudience) -> &'static str {
    match audience {
        SignInAudience::Member => {
            "This bridge's key now signs the member portal's task families (directory, boards, \
             badges, …) as you, for this session. Ask vtc_whoami; vtc_list_operations marks \
             what the community serves."
        }
        SignInAudience::Admin => {
            "This bridge's key now holds your operator-console session, so vtc_whoami answers \
             for it. Signed administrative documents still need a signing-key delegation of \
             your DID; until that is enrolled, administrative writes are refused by the \
             community. A console session idles out (15 minutes by default) and a signed \
             document does not refresh it: sign in again when vtc_whoami stops answering."
        }
    }
}

impl VtcMcp {
    /// Open a request. The body of `vtc_sign_in`, without the MCP plumbing.
    pub(crate) async fn start_sign_in(&self, audience: SignInAudience) -> Result<Value, ToolError> {
        let client = self.client()?;
        let request = self
            .health
            .observe(client.sign_in_request(audience, &starter()).await)
            .map_err(sign_in_failed)?;
        let pending = PendingSignIn {
            request_id: request.request_id.clone(),
            audience,
            trigger_link: request.trigger_link.clone(),
            claim_closes_at: request.claim_closes_at.clone(),
            shown_match_number: None,
        };
        self.sign_in.write().await.pending = Some(pending);
        Ok(json!({
            "status": "opened",
            "requestId": request.request_id,
            "audience": audience.as_str(),
            "triggerLink": request.trigger_link,
            "claimClosesAt": request.claim_closes_at,
            "next": "Show the person the trigger link and tell them to paste it into their \
                     wallet — in the browser wallet, the popup's 'Open a link from your \
                     assistant' box — or scan it with a phone wallet. Clicking it in a \
                     browser tab does not work: the wallet refuses a sign-in link clicked \
                     anywhere but the community's portal. The wallet shows this bridge as \
                     the starter. Then call vtc_sign_in_finish: it answers with the match \
                     number for the person to type into their wallet, and once more when \
                     the session is theirs.",
        }))
    }

    /// Poll a request until there is something for the person, or the
    /// session. The body of `vtc_sign_in_finish`.
    pub(crate) async fn finish_sign_in(
        &self,
        request_id: Option<&str>,
        wait: Duration,
    ) -> Result<Value, ToolError> {
        let client = self.client()?;
        let pending = {
            let state = self.sign_in.read().await;
            match (request_id, &state.pending) {
                (Some(id), Some(p)) if p.request_id == id => p.clone(),
                (Some(id), _) => PendingSignIn {
                    request_id: id.to_string(),
                    audience: SignInAudience::Member,
                    trigger_link: String::new(),
                    claim_closes_at: String::new(),
                    shown_match_number: None,
                },
                (None, Some(p)) => p.clone(),
                (None, None) => {
                    return Err(ToolError::new(
                        "noSignInOpen",
                        "no sign-in request is open; call vtc_sign_in first",
                    )
                    .with_next("call vtc_sign_in first."));
                }
            }
        };
        let deadline = Instant::now() + wait;
        let mut last_state = "pending".to_string();
        loop {
            let poll = self
                .health
                .observe(client.sign_in_redeem(&pending.request_id, &starter()).await)
                .map_err(sign_in_failed)?;
            match poll {
                SignInPoll::Pending {
                    state,
                    match_number,
                } => {
                    last_state = state.clone();
                    if let Some(number) = match_number
                        && pending.shown_match_number.as_deref() != Some(number.as_str())
                    {
                        // Something for the person: confirm this number in
                        // the wallet. Remember it so the next call waits on.
                        let mut st = self.sign_in.write().await;
                        if let Some(p) = st.pending.as_mut()
                            && p.request_id == pending.request_id
                        {
                            p.shown_match_number = Some(number.clone());
                        }
                        return Ok(json!({
                            "status": "claimed",
                            "requestId": pending.request_id,
                            "state": state,
                            "matchNumber": number,
                            "next": "Tell the person this match number. Their wallet asks \
                                     them to type it; they type it themselves and approve \
                                     only if they started this sign-in. Never type it or \
                                     approve for them. Then call vtc_sign_in_finish again.",
                        }));
                    }
                }
                SignInPoll::SignedIn(s) => {
                    let signed_in = SignedInAs {
                        subject: s.subject.clone(),
                        display_name: s.display_name.clone(),
                        audience: s.audience,
                        session_ends_at: s.session_ends_at.clone(),
                        amr: s.amr.clone(),
                    };
                    let mut st = self.sign_in.write().await;
                    st.pending = None;
                    st.signed_in = Some(signed_in.clone());
                    tracing::info!(subject = %s.subject, audience = s.audience.as_str(), "signed in");
                    return Ok(json!({
                        "status": "signedIn",
                        "signedInAs": signed_in.to_json(),
                        "next": next_after_sign_in(s.audience),
                    }));
                }
                SignInPoll::Declined { reason } => {
                    self.sign_in.write().await.pending = None;
                    return Ok(json!({
                        "status": "declined",
                        "requestId": pending.request_id,
                        "reason": reason,
                        "next": "The wallet declined, or the request was cancelled. Call \
                                 vtc_sign_in to open a new one.",
                    }));
                }
                SignInPoll::Expired => {
                    self.sign_in.write().await.pending = None;
                    return Ok(json!({
                        "status": "expired",
                        "requestId": pending.request_id,
                        "next": "The claim window closed before the wallet approved. Call \
                                 vtc_sign_in to open a new one.",
                    }));
                }
                _ => {}
            }
            if Instant::now() >= deadline {
                return Ok(json!({
                    "status": "waiting",
                    "requestId": pending.request_id,
                    "audience": pending.audience.as_str(),
                    "state": last_state,
                    "matchNumber": pending.shown_match_number,
                    "triggerLink": pending.trigger_link,
                    "claimClosesAt": pending.claim_closes_at,
                    "next": "Still waiting for the wallet. Call vtc_sign_in_finish again, or \
                             vtc_sign_in_cancel.",
                }));
            }
            tokio::time::sleep(POLL_GAP).await;
        }
    }

    /// Cancel an open request. The body of `vtc_sign_in_cancel`.
    pub(crate) async fn cancel_sign_in(
        &self,
        request_id: Option<&str>,
    ) -> Result<Value, ToolError> {
        let client = self.client()?;
        let id = match request_id {
            Some(id) => id.to_string(),
            None => match &self.sign_in.read().await.pending {
                Some(p) => p.request_id.clone(),
                None => {
                    return Err(ToolError::new("noSignInOpen", "no sign-in request is open"));
                }
            },
        };
        let result = self
            .health
            .observe(client.sign_in_cancel(&id, &starter()).await);
        let mut st = self.sign_in.write().await;
        if st.pending.as_ref().is_some_and(|p| p.request_id == id) {
            st.pending = None;
        }
        match result {
            Ok(()) => Ok(json!({ "status": "cancelled", "requestId": id })),
            // The request ends on its own clock either way.
            Err(e) => Ok(json!({ "status": "ended", "requestId": id, "detail": e.to_string() })),
        }
    }
}

#[tool_router(router = signin_router, vis = "pub(crate)")]
impl VtcMcp {
    #[tool(
        description = "Sign this bridge in as YOU, the way the member portal and the operator \
                       console sign in: it opens a wallet sign-in request with its own key and \
                       returns the trigger link for you to paste into your wallet (or scan \
                       with a phone wallet) and approve. No entry and no \
                       role are created: once approved, the bridge's key acts with your \
                       standing. audience 'member' (default) gives it the member portal's \
                       standing, delegated for the portal's task families; 'admin' gives it \
                       your operator-console session. Follow with vtc_sign_in_finish.",
        annotations(
            title = "Sign in as yourself",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn vtc_sign_in(
        &self,
        Parameters(p): Parameters<SignInParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let audience = match p.audience.as_deref() {
            None => SignInAudience::Member,
            Some(a) => match SignInAudience::parse(a) {
                Some(a) => a,
                None => {
                    return Err(McpError::invalid_params(
                        format!("audience must be 'member' or 'admin', not '{a}'"),
                        None,
                    ));
                }
            },
        };
        let call = match self
            .begin(
                "vtc_sign_in",
                Some(task::REQUEST),
                json!({ "audience": audience.as_str() }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = self.start_sign_in(audience).await;
        call.finish(result)
    }

    #[tool(
        description = "Finish a wallet sign-in: waits for the person's wallet and answers as \
                       soon as there is something for them to do — the match number to type \
                       into the wallet (then call again) — or with the session once approved. \
                       Also answers 'declined', 'expired', or 'waiting' after wait_seconds.",
        annotations(
            title = "Finish signing in",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn vtc_sign_in_finish(
        &self,
        Parameters(p): Parameters<SignInFinishParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let wait = Duration::from_secs(
            p.wait_seconds
                .unwrap_or(DEFAULT_WAIT_SECS)
                .min(MAX_WAIT_SECS),
        );
        let call = match self
            .begin(
                "vtc_sign_in_finish",
                Some(task::REDEEM),
                json!({ "requestId": p.request_id, "waitSeconds": wait.as_secs() }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = self.finish_sign_in(p.request_id.as_deref(), wait).await;
        call.finish(result)
    }

    #[tool(
        description = "Cancel an open wallet sign-in request.",
        annotations(
            title = "Cancel signing in",
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn vtc_sign_in_cancel(
        &self,
        Parameters(p): Parameters<SignInCancelParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let call = match self
            .begin(
                "vtc_sign_in_cancel",
                Some(task::CANCEL),
                json!({ "requestId": p.request_id }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = self.cancel_sign_in(p.request_id.as_deref()).await;
        call.finish(result)
    }

    #[tool(
        description = "Give this bridge YOUR administrative standing, as a signing-key \
                       delegation of your identity — the same delegation the operator console's \
                       key holds. Call it first with no authorization: it answers with this \
                       bridge's DID and how to sign the authorization as you: the console's \
                       Signing keys page (Authorize another key, through your wallet) or \
                       `cnm access authorize-key …`. Then call it with that authorization (the \
                       JSON, or the file it was saved to): the bridge enrols its own key with it. \
                       Creates no access-control entry; the key acts with your standing read at \
                       every call, never approves or answers a step-up, and expires within 30 \
                       days.",
        annotations(
            title = "Act with your administrative standing",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn vtc_enrol_signing_key(
        &self,
        Parameters(p): Parameters<EnrolParams>,
        peer: Peer<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let call = match self
            .begin(
                "vtc_enrol_signing_key",
                Some(ENROLL),
                json!({ "authorizationFile": p.authorization_file, "given": p.authorization.is_some() }),
                Some(&peer),
            )
            .await
        {
            Ok(call) => call,
            Err(refused) => return *refused,
        };
        let result = self.enrol_signing_key(p).await;
        call.finish(result)
    }
}

/// `auth/signing-key/enroll/0.2`.
pub(crate) const ENROLL: &str = "https://trusttasks.org/spec/auth/signing-key/enroll/0.2";
/// `auth/signing-key/authorize/0.1`.
const AUTHORIZE: &str = "https://trusttasks.org/spec/auth/signing-key/authorize/0.1";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EnrolParams {
    /// The signed `auth/signing-key/authorize/0.1` document — from the
    /// console's *Authorize another key* or `cnm access authorize-key`. Omit
    /// both this and `authorization_file` to be told how to get one.
    #[serde(default)]
    pub authorization: Option<Value>,
    /// The file it was saved to (the console's download, or `cnm access
    /// authorize-key --out`).
    #[serde(default)]
    pub authorization_file: Option<String>,
}

/// `~` or `~/…` as the home directory; anything else unchanged.
fn expand_home(path: &str) -> String {
    let home = || std::env::var("HOME").ok().filter(|h| !h.is_empty());
    match path.strip_prefix("~") {
        Some("") => home().unwrap_or_else(|| path.to_string()),
        Some(rest) if rest.starts_with('/') => match home() {
            Some(h) => format!("{h}{rest}"),
            None => path.to_string(),
        },
        _ => path.to_string(),
    }
}

/// `auth/signing-key/list/0.1`.
const SIGNING_KEY_LIST: &str = "https://trusttasks.org/spec/auth/signing-key/list/0.1";

impl VtcMcp {
    /// Learn, at start-up, whether this bridge's key is already an active
    /// signing-key delegation, and of whom — so `vtc_status` reports the
    /// standing the bridge actually has, not only what this run enrolled.
    ///
    /// The community answers `auth/signing-key/list` only for a signer it
    /// resolves to an identity (its own entry, or the identity an active
    /// delegation names), so an unenrolled key is refused and nothing is
    /// recorded. Best effort, never fatal.
    pub(crate) async fn learn_delegation(&self) {
        let Some(own) = self.identity.agent_did.clone() else {
            return;
        };
        let Ok(client) = self.client() else { return };
        let Ok(answer) = self
            .health
            .observe(client.send_task(SIGNING_KEY_LIST, json!({})).await)
        else {
            return;
        };
        let identity = answer["signingKeys"].as_array().and_then(|keys| {
            keys.iter()
                .find(|k| k["signingKeyDid"] == own.as_str() && k["active"] == true)
                .and_then(|k| k["identityDid"].as_str())
                .map(str::to_string)
        });
        if let Some(identity) = identity {
            tracing::info!(identity = %identity, "this key is a signing-key delegation");
            self.sign_in.write().await.delegation_of = Some(identity);
        }
    }

    /// Enrol this bridge's key with the identity's authorization, or say how
    /// to get one. The body of `vtc_enrol_signing_key`.
    pub(crate) async fn enrol_signing_key(&self, p: EnrolParams) -> Result<Value, ToolError> {
        let own_did = self.identity.agent_did.clone().ok_or_else(|| {
            ToolError::new(
                "noOwnKey",
                "this bridge has no key of its own to enrol; start it with --agent-did and \
                 --agent-key (a key from --mint-did-key)",
            )
        })?;
        if !own_did.starts_with("did:key:") {
            return Err(ToolError::new(
                "noOwnKey",
                format!(
                    "this bridge speaks as {own_did}, a persona, not a key of its own: a \
                     signing-key delegation is for a did:key (start the bridge with \
                     --mint-did-key's key instead)"
                ),
            ));
        }
        let authorization = match (p.authorization, p.authorization_file) {
            (Some(doc), _) => doc,
            (None, Some(path)) => {
                // The command this tool suggests writes under `~/`, and an
                // assistant passes that path back as written.
                let path = expand_home(&path);
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    ToolError::new("invalidArguments", format!("reading {path}: {e}"))
                })?;
                serde_json::from_str(&text).map_err(|e| {
                    ToolError::new(
                        "invalidArguments",
                        format!("{path} is not a JSON document: {e}"),
                    )
                })?
            }
            (None, None) => {
                let vtc = self.identity.vtc_did.clone().unwrap_or_default();
                return Ok(json!({
                    "status": "needsAuthorization",
                    "signingKeyDid": own_did,
                    "command": format!(
                        "cnm --vtc-did {vtc} access authorize-key {own_did} --label \"vtc-mcp\" \
                         --expires 30d --out ~/.config/vtc-mcp/authorization.json"
                    ),
                    "console": "In the community's console, signed in with your wallet: \
                                Console signing keys → Authorize another key, with this \
                                bridge's signingKeyDid. Your wallet signs the authorization as \
                                you; copy it, or download authorization.json.",
                    "next": "Sign the authorization as the administrator whose standing this \
                             bridge should carry — in the console through your wallet, or with \
                             the command if cnm holds that identity. Then call \
                             vtc_enrol_signing_key with authorization (the JSON) or \
                             authorization_file (the saved file). The authorization is \
                             single-use, only this bridge's key can use it, and it lapses in an \
                             hour unless sent.",
                }));
            }
        };
        if authorization["type"] != AUTHORIZE {
            return Err(ToolError::new(
                "invalidArguments",
                format!(
                    "that is not an auth/signing-key/authorize/0.1 document (type {})",
                    authorization["type"]
                ),
            ));
        }
        let terms = authorization["payload"].clone();
        if terms["signingKeyDid"].as_str() != Some(own_did.as_str()) {
            return Err(ToolError::new(
                "invalidArguments",
                format!(
                    "that authorization is for {}, not this bridge's key {own_did}",
                    terms["signingKeyDid"]
                ),
            ));
        }
        let identity_did = terms["identityDid"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        // The enrolment's payload is exactly the authorized terms, with the
        // authorization beside them; the community compares the two.
        let mut payload = terms;
        payload["authorization"] = authorization;
        let client = self.client()?;
        let answer =
            crate::server::outcome(self.health.observe(client.send_task(ENROLL, payload).await))?;
        self.sign_in.write().await.delegation_of = Some(identity_did.clone());
        tracing::info!(identity = %identity_did, "enrolled as a signing-key delegation");
        Ok(json!({
            "status": "enrolled",
            "actsAs": identity_did,
            "signingKey": answer["signingKey"],
            "next": "This bridge's documents are now authorized by that identity's standing, \
                     read at every call. Acts that need your own factor — a step-up, approving \
                     an action — still go to the console or cnm. Revoke the key from the \
                     console's list of your signing keys, or with \
                     auth/signing-key/revoke.",
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::BridgeIdentity;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use vtc_client::{HolderKey, VtcClient};
    use vti_mcp_common::guard::{ConfirmLevel, Guard};
    use vti_mcp_common::observability::Recorder;

    const VTC_DID: &str = "did:key:z6MkuEUybFgDhSyrmvPMUbezRNH8hHdv8PYpg6PsTcrLXswS";
    const REQUEST_ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    fn holder() -> HolderKey {
        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        let private = multibase::encode(multibase::Base::Base58Btc, signing.to_bytes());
        HolderKey::from_did_key(&did, private).unwrap()
    }

    fn reply_doc(type_uri: &str, payload: Value) -> String {
        json!({
            "id": "urn:uuid:4d2c3f4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f",
            "type": type_uri,
            "issuer": VTC_DID,
            "issuedAt": "2026-11-07T00:00:00Z",
            "payload": payload,
        })
        .to_string()
    }

    fn refusal(local: &str, details: Value) -> String {
        reply_doc(
            "https://trusttasks.org/spec/trust-task-error/0.6",
            json!({ "code": format!("auth/oob/redeem:{local}"), "message": "…", "details": details }),
        )
    }

    /// A community over loopback HTTP that answers a scripted sequence and
    /// hands back each request's head and body.
    async fn scripted_vtc(
        replies: Vec<(&'static str, String)>,
    ) -> (String, tokio::task::JoinHandle<Vec<(String, Vec<u8>)>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let served = tokio::spawn(async move {
            let mut received = Vec::new();
            for (status, body) in replies {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let head_end = loop {
                    let mut chunk = [0u8; 4096];
                    let n = sock.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break i + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
                let length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::to_owned)
                    })
                    .map(|v| v.trim().parse().unwrap())
                    .unwrap_or(0);
                let mut request = buf[head_end..].to_vec();
                while request.len() < length {
                    let mut chunk = [0u8; 4096];
                    let n = sock.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    request.extend_from_slice(&chunk[..n]);
                }
                request.truncate(length);
                let body = vtc_client::test_support::FakeVtc::classical()
                    .await
                    .seal(&request, &body)
                    .await;
                received.push((head, request));
                sock.write_all(
                    format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
                sock.shutdown().await.ok();
            }
            received
        });
        (format!("http://127.0.0.1:{port}/v1"), served)
    }

    fn config_body() -> String {
        json!({
            "vtcDid": VTC_DID,
            "linkHost": "link.trustoverip.org",
            "flow": "vtc-sign-in",
            "didDocument": { "status": "ok" },
        })
        .to_string()
    }

    fn bridge_at(base: &str) -> VtcMcp {
        VtcMcp::new(
            Arc::new(VtcClient::with_key(base, VTC_DID, holder())),
            BridgeIdentity {
                community: None,
                mode: "did:key".into(),
                agent_did: Some(holder().holder_did().to_string()),
                vtc_did: Some(VTC_DID.into()),
                transport_choice: "rest".into(),
                reuse_warning: None,
                serving: "stdio".into(),
            },
            Guard {
                confirm: ConfirmLevel::Never,
                ..Guard::default()
            },
            Arc::new(Recorder::default()),
        )
    }

    #[tokio::test]
    async fn a_sign_in_opens_as_the_portal_would_and_the_person_sees_the_number_then_the_session() {
        let (base, served) = scripted_vtc(vec![
            ("200 OK", config_body()),
            (
                "200 OK",
                reply_doc(
                    &format!("{}#response", task::REQUEST),
                    json!({ "requestId": REQUEST_ID, "claimClosesAt": "2030-03-17T17:46:40Z",
                            "ext": { "org.openvtc.session": { "audience": "admin" } } }),
                ),
            ),
            ("403 Forbidden", refusal("pending", json!({ "state": "pending" }))),
            ("403 Forbidden", refusal("pending", json!({ "state": "claimed", "matchNumber": "4213" }))),
            ("403 Forbidden", refusal("pending", json!({ "state": "claimed", "matchNumber": "4213" }))),
            (
                "200 OK",
                reply_doc(
                    &format!("{}#response", task::REDEEM),
                    json!({ "subject": "did:webvh:Qm2:webvh.example.com:glenn", "displayName": "Glenn",
                            "sessionEndsAt": "2030-03-18T17:46:40Z", "amr": ["did"],
                            "ext": { "org.openvtc.session": { "audience": "admin" } } }),
                ),
            ),
        ])
        .await;
        let bridge = bridge_at(&base);

        let opened = bridge.start_sign_in(SignInAudience::Admin).await.unwrap();
        assert_eq!(opened["status"], "opened");
        assert_eq!(opened["requestId"], REQUEST_ID);
        assert_eq!(
            opened["triggerLink"],
            format!(
                "https://link.trustoverip.org/t#_from={VTC_DID}&_id={REQUEST_ID}&_exp=1900000000&_type=vtc-sign-in"
            )
        );
        assert!(bridge.sign_in.read().await.pending.is_some());

        // The first finish sees pending, then claimed with a number: it returns
        // the number for the person to confirm.
        let claimed = bridge
            .finish_sign_in(None, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(claimed["status"], "claimed", "{claimed}");
        assert_eq!(claimed["matchNumber"], "4213");

        // The second finish sees the same number (keeps waiting), then the session.
        let signed = bridge
            .finish_sign_in(None, Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(signed["status"], "signedIn", "{signed}");
        assert_eq!(
            signed["signedInAs"]["subject"],
            "did:webvh:Qm2:webvh.example.com:glenn"
        );
        assert_eq!(signed["signedInAs"]["audience"], "admin");
        let state = bridge.sign_in.read().await;
        assert!(state.pending.is_none());
        assert_eq!(
            state.signed_in.as_ref().unwrap().display_name.as_deref(),
            Some("Glenn")
        );
        drop(state);
        assert_eq!(
            bridge.status(0).await["signedInAs"]["subject"],
            "did:webvh:Qm2:webvh.example.com:glenn"
        );

        let received = served.await.unwrap();
        assert_eq!(received.len(), 6);
        assert!(received[0].0.starts_with("GET /v1/member/sign-in/config"));
        // The request is signed by the bridge's key, addressed to the
        // community, presents the portal origin and names the bridge.
        let head = received[1].0.to_ascii_lowercase();
        assert!(
            head.contains(&format!("origin: {}", base.trim_end_matches("/v1"))),
            "{head}"
        );
        assert!(head.contains("user-agent: vtc-mcp/"), "{head}");
        let request: Value = serde_json::from_slice(&received[1].1).unwrap();
        assert_eq!(request["type"], task::REQUEST);
        assert_eq!(request["recipient"], VTC_DID);
        assert_eq!(request["payload"]["purpose"], "login");
        assert_eq!(
            request["payload"]["ext"]["org.openvtc.session"]["audience"],
            "admin"
        );
        assert!(request["proof"].is_object());
    }

    #[tokio::test]
    async fn enrolling_names_the_command_refuses_another_keys_authorization_and_sends_the_terms() {
        let bridge_did = holder().holder_did().to_string();
        let authorization = |key_did: &str| {
            json!({
                "id": "urn:uuid:11111111-2222-4333-8444-555555555555",
                "type": AUTHORIZE,
                "issuer": "did:key:zAdmin",
                "recipient": VTC_DID,
                "issuedAt": "2026-11-07T00:00:00Z",
                "expiresAt": "2026-11-07T01:00:00Z",
                "payload": {
                    "identityDid": "did:key:zAdmin",
                    "signingKeyDid": key_did,
                    "scope": "console",
                    "deviceLabel": "vtc-mcp",
                },
                "proof": { "type": "DataIntegrityProof" },
            })
        };

        // No authorization: the bridge says what to run, naming its own key.
        let idle = bridge_at("http://192.0.2.1:9/v1");
        let told = idle
            .enrol_signing_key(EnrolParams {
                authorization: None,
                authorization_file: None,
            })
            .await
            .unwrap();
        assert_eq!(told["status"], "needsAuthorization");
        assert_eq!(told["signingKeyDid"], bridge_did);
        let command = told["command"].as_str().unwrap();
        assert!(
            command.contains(&format!("authorize-key {bridge_did}")),
            "{command}"
        );
        assert!(command.contains(VTC_DID), "{command}");

        // Another key's authorization is refused before anything is sent (the
        // base is unroutable: a send would fail differently).
        let err = idle
            .enrol_signing_key(EnrolParams {
                authorization: Some(authorization("did:key:zSomeoneElse")),
                authorization_file: None,
            })
            .await
            .unwrap_err();
        assert!(
            err.message.contains("not this bridge's key"),
            "{}",
            err.message
        );

        // Its own: the enrolment is the terms with the authorization beside them.
        let (base, served) = scripted_vtc(vec![(
            "200 OK",
            reply_doc(
                &format!("{ENROLL}#response"),
                json!({ "signingKey": { "signingKeyDid": bridge_did, "identityDid": "did:key:zAdmin",
                        "scope": "console", "active": true, "createdAt": "2026-11-07T00:00:00Z",
                        "expiresAt": "2026-12-07T00:00:00Z" } }),
            ),
        )])
        .await;
        let bridge = bridge_at(&base);
        let given = authorization(&bridge_did);
        let enrolled = bridge
            .enrol_signing_key(EnrolParams {
                authorization: Some(given.clone()),
                authorization_file: None,
            })
            .await
            .unwrap();
        assert_eq!(enrolled["status"], "enrolled", "{enrolled}");
        assert_eq!(enrolled["actsAs"], "did:key:zAdmin");
        assert_eq!(bridge.status(0).await["delegationOf"], "did:key:zAdmin");
        let received = served.await.unwrap();
        let doc: Value = serde_json::from_slice(&received[0].1).unwrap();
        assert_eq!(doc["type"], ENROLL);
        assert_eq!(doc["issuer"], bridge_did);
        let mut expected = given["payload"].clone();
        expected["authorization"] = given;
        assert_eq!(doc["payload"], expected);
        assert!(doc["proof"].is_object());
    }

    #[test]
    fn a_home_relative_path_is_expanded() {
        let home = std::env::var("HOME").unwrap();
        assert_eq!(expand_home("~/x/y.json"), format!("{home}/x/y.json"));
        assert_eq!(expand_home("~"), home);
        assert_eq!(expand_home("/abs/y.json"), "/abs/y.json");
        assert_eq!(expand_home("~other/y.json"), "~other/y.json");
    }

    #[tokio::test]
    async fn a_delegation_made_in_an_earlier_run_is_learnt_at_start() {
        let bridge_did = holder().holder_did().to_string();
        let list = |key: &str, active: bool| {
            reply_doc(
                &format!("{SIGNING_KEY_LIST}#response"),
                json!({ "signingKeys": [{ "signingKeyDid": key, "identityDid": "did:key:zAdmin",
                        "scope": "console", "active": active, "createdAt": "2026-11-07T00:00:00Z",
                        "expiresAt": "2026-12-07T00:00:00Z" }] }),
            )
        };
        let (base, _s) = scripted_vtc(vec![("200 OK", list(&bridge_did, true))]).await;
        let bridge = bridge_at(&base);
        bridge.learn_delegation().await;
        assert_eq!(bridge.status(0).await["delegationOf"], "did:key:zAdmin");

        // Another key's, or a revoked one, is not this bridge's standing.
        for reply in [list("did:key:zOther", true), list(&bridge_did, false)] {
            let (base, _s) = scripted_vtc(vec![("200 OK", reply)]).await;
            let bridge = bridge_at(&base);
            bridge.learn_delegation().await;
            assert_eq!(bridge.status(0).await["delegationOf"], Value::Null);
        }

        // An unenrolled key is refused by the community: nothing recorded.
        let (base, _s) = scripted_vtc(vec![(
            "403 Forbidden",
            reply_doc(
                "https://trusttasks.org/spec/trust-task-error/0.6",
                json!({ "code": "permissionDenied", "message": "not an identity" }),
            ),
        )])
        .await;
        let bridge = bridge_at(&base);
        bridge.learn_delegation().await;
        assert_eq!(bridge.status(0).await["delegationOf"], Value::Null);
    }

    #[tokio::test]
    async fn a_declined_sign_in_clears_the_request_and_a_wrong_community_is_refused() {
        let (base, _served) = scripted_vtc(vec![
            ("200 OK", config_body()),
            (
                "200 OK",
                reply_doc(
                    &format!("{}#response", task::REQUEST),
                    json!({ "requestId": REQUEST_ID, "claimClosesAt": "2030-03-17T17:46:40Z" }),
                ),
            ),
            (
                "403 Forbidden",
                refusal(
                    "declined",
                    json!({ "state": "declined", "reason": "notAMember" }),
                ),
            ),
        ])
        .await;
        let bridge = bridge_at(&base);
        bridge.start_sign_in(SignInAudience::Member).await.unwrap();
        let declined = bridge
            .finish_sign_in(None, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(declined["status"], "declined");
        assert_eq!(declined["reason"], "notAMember");
        assert!(bridge.sign_in.read().await.pending.is_none());
        let err = bridge
            .finish_sign_in(None, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.message.contains("no sign-in request is open"));

        // A portal naming another community is refused before a request opens.
        let (base, _served) = scripted_vtc(vec![(
            "200 OK",
            json!({ "vtcDid": "did:web:other", "linkHost": "link.trustoverip.org", "flow": "vtc-sign-in" })
                .to_string(),
        )])
        .await;
        let err = bridge_at(&base)
            .start_sign_in(SignInAudience::Member)
            .await
            .unwrap_err();
        assert!(err.message.contains("wrongCommunity"), "{}", err.message);
    }
}
