//! The bridge's HCP Context Client: asks the person's VTA for a grant, holds
//! the access token, and queries under it — so the model never sees the token
//! (HCP 10.5; docs/05-design-notes/hcp.md §4.2, §9.4).
//!
//! # Why a dedicated client
//!
//! An HCP request carries the client's `accessToken`, a bearer secret. A
//! generic gateway such as `vta_call` takes its payload from the model, so it
//! would put the token in the model's context and in the tool result; that is
//! why the guard refuses `hcp/*` to every generic bridge
//! ([`vti_mcp_common::guard::never_bridged`]). This module is the other half:
//! it builds, signs and sends each `hcp/*` document itself, keeps the token in
//! this process, and gives the model a **grant handle** in its place.
//!
//! - The token is never in a tool result: a grant response is stored and
//!   answered without its `accessToken`, and every reply is scrubbed of the
//!   member and of the token's text before it is returned ([`scrub`]).
//! - The token is never logged or recorded: [`Token`] has no `Debug` that
//!   prints it, and the tools hand the recorder only the handle and the
//!   question.
//! - The token never leaves for anywhere but the VTA: the only documents that
//!   carry it are the requests under a grant this module signs and sends
//!   (`hcp/entries/{query,get,revise,withdraw}`, `hcp/shares/report`,
//!   `hcp/grants/{read-own,relinquish}`), the token added by
//!   [`HcpClient::under_grant`] or [`HcpClient::query`], never by the model.
//!
//! # Persistent grants
//!
//! A request may ask for a persistent grant (`grantType: persistent`). The
//! person elects persistence on their device after approving, and until they do
//! the request stays held. A persistent grant's token is short-lived (HCP 13.4):
//! when it has run out, [`HcpClient::query`] renews it first with
//! `hcp/grants/renew`, signed by this client's key and presenting no token
//! (HCP 13.6), and the model only ever sees the handle.
//!
//! # Its own identity
//!
//! The HCP agent client is a third party with **no ACL entry** at the VTA: an
//! entry confers authority (VTI-ACL-001), and the client's authority is meant to
//! be the grant and nothing else (hcp.md §4.3). So it runs under an identity of
//! its own (`--hcp-client-did`/`--hcp-client-key`, or `--hcp-client-secrets`),
//! never the bridge's VTA identity, on a DIDComm session of its own through the
//! VTA's mediator. `hcp/*` is refused over REST (hcp.md §4.2).
//!
//! # The hold
//!
//! A first `hcp/grants/request` is held while the person decides: the VTA
//! answers `trust-task-next-step` with `continuation: resubmit` and
//! `hint.retryAfter`. This module keeps the request's `threadId` and exact
//! payload (the VTA matches a resubmission on both) and resubmits it when the
//! model asks for the status, never before `retryAfter` (hcp.md §5.2). A next
//! step is never returned as the result. When `vta-sdk` gains held-reply
//! handling of its own, [`HcpClient::send`] is the one place to switch over.
//!
//! # Revocation notices
//!
//! The VTA pushes a signed `hcp/grants/revoked` to the client when the person
//! revokes a grant the client was disclosed entries under, and repeats it until
//! acknowledged (hcp.md §8). [`HcpClient::handle_inbound`] verifies it came from
//! the VTA, forgets the grant's token (de-duplicated on `noticeId`), and answers
//! every attempt with the empty `#response`, which is what stops the repeats.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, OnceCell};
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;
use vta_sdk::trust_tasks as t;
use vti_mcp_common::tool_error::ToolError;
use zeroize::Zeroizing;

/// `hcp/grants/request/0.3` — what `hcp_request_access` and
/// `hcp_access_status` send.
pub const REQUEST: &str = t::TASK_HCP_GRANTS_REQUEST_0_3;
/// `hcp/grants/renew/0.1` — what `hcp_query` sends first when a persistent
/// grant's token has run out.
pub const RENEW: &str = t::TASK_HCP_GRANTS_RENEW_0_1;
/// `hcp/entries/query/0.1` — what `hcp_query` sends.
pub const QUERY: &str = t::TASK_HCP_ENTRIES_QUERY_0_1;
/// `hcp/grants/revoked/0.1` — the notice the VTA pushes; answered, never sent.
pub const REVOKED: &str = t::TASK_HCP_GRANTS_REVOKED_0_1;
/// `hcp/entries/get/0.3` — what `hcp_get_entry` sends.
pub const ENTRIES_GET: &str = t::TASK_HCP_ENTRIES_GET_0_3;
/// `hcp/entries/revise/0.3` — what `hcp_revise_entry` sends.
pub const ENTRIES_REVISE: &str = t::TASK_HCP_ENTRIES_REVISE_0_3;
/// `hcp/entries/withdraw/0.3` — what `hcp_withdraw_entry` sends.
pub const ENTRIES_WITHDRAW: &str = t::TASK_HCP_ENTRIES_WITHDRAW_0_3;
/// `hcp/shares/report/0.1` — what `hcp_report_share` sends.
pub const SHARES_REPORT: &str = t::TASK_HCP_SHARES_REPORT_0_1;
/// `hcp/grants/read-own/0.1` — what `hcp_read_grant` sends.
pub const GRANTS_READ_OWN: &str = t::TASK_HCP_GRANTS_READ_OWN_0_1;
/// `hcp/grants/relinquish/0.1` — what `hcp_relinquish` sends.
pub const GRANTS_RELINQUISH: &str = t::TASK_HCP_GRANTS_RELINQUISH_0_1;

/// The DIDComm binding envelope every Trust Task rides in.
const ENVELOPE: &str = "https://trusttasks.org/binding/didcomm/0.1/envelope";
/// Every `trust-task-error` version; the next step is read by
/// [`vta_sdk::next_step::NextStep`], the reader `vta-sdk`'s own clients use.
const ERROR: &str = vta_sdk::inbound::TRUST_TASK_ERROR_PREFIX;
/// How long one request waits for the VTA's answer.
const REPLY_TIMEOUT_SECS: u64 = 30;
/// `retryAfter` when a next step names none.
const DEFAULT_RETRY_AFTER_SECS: u64 = 30;
/// A persistent grant's token is renewed when it has less than this left, so a
/// query never leaves with a token about to lapse.
const RENEW_MARGIN: chrono::TimeDelta = chrono::TimeDelta::seconds(60);
/// How many notice ids are remembered for de-duplication.
const SEEN_NOTICES: usize = 256;

/// What the model is told to do when the HCP client cannot be used at all.
const NEXT_UNAVAILABLE: &str = "only the operator can configure the bridge's HCP client \
                                (--hcp-client-did and --hcp-client-key, or --hcp-client-secrets, \
                                with --vta-did), and vta-mcp has to be restarted for it. Do not \
                                retry.";

// ─── The token ────────────────────────────────────────────────────────────

/// An HCP access token: zeroed when dropped, never printed.
struct Token(Zeroizing<String>);

impl Token {
    fn expose(&self) -> &str {
        &self.0
    }
}

/// Written by hand so the token never reaches a log.
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// Remove every `accessToken` member from `value`, and replace any string
/// containing `token`'s text, wherever it is. Applied to everything this module
/// returns, so no reply — whatever it carries — can hand the token to a model.
fn scrub(value: &mut Value, token: Option<&str>) {
    match value {
        Value::Object(map) => {
            map.remove("accessToken");
            for v in map.values_mut() {
                scrub(v, token);
            }
        }
        Value::Array(items) => {
            for v in items {
                scrub(v, token);
            }
        }
        Value::String(s) => {
            if let Some(token) = token
                && !token.is_empty()
                && s.contains(token)
            {
                *s = "<redacted>".to_string();
            }
        }
        _ => {}
    }
}

// ─── The wire ─────────────────────────────────────────────────────────────

/// How the client reaches the VTA: one document out, its reply back; a
/// one-way send for the notice acknowledgement; and the unsolicited inbound.
#[async_trait::async_trait]
pub trait HcpWire: Send + Sync {
    /// Send `document` and answer the VTA's reply document.
    async fn exchange(&self, document: Value) -> Result<Value, VtaError>;
    /// Send `document` with no reply expected.
    async fn send(&self, document: Value) -> Result<(), VtaError>;
    /// The next document the VTA pushed unasked, or `None` after `timeout_secs`.
    async fn next_inbound(&self, timeout_secs: u64) -> Result<Option<Value>, VtaError>;
    /// Close the connection.
    async fn shutdown(&self) {}
    /// The transport the documents go over (`tsp`, `didcomm`).
    fn transport(&self) -> &'static str {
        "test"
    }
}

/// Which leg of the client's one mediator session carries its documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leg {
    /// TSP, multiplexed on the DIDComm session's socket (the mediator permits
    /// one websocket per DID, so TSP never gets a socket of its own).
    Tsp,
    /// DIDComm authcrypt, in the Trust Task binding envelope.
    Didcomm,
}

impl Leg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tsp => "tsp",
            Self::Didcomm => "didcomm",
        }
    }
}

/// The client's session with its mediator: one socket, the documents on the
/// leg chosen from what the VTA advertises.
struct SessionWire {
    session: vta_sdk::didcomm_session::DIDCommSession,
    vta_did: String,
    leg: Leg,
}

impl SessionWire {
    /// A reply or push read off either leg: the Trust Task document.
    fn document_of(raw: &str, leg: Leg) -> Result<Option<Value>, VtaError> {
        let value: Value = serde_json::from_str(raw).map_err(|e| {
            VtaError::Protocol(format!(
                "an inbound {} frame is not JSON: {e}",
                leg.as_str()
            ))
        })?;
        Ok(match leg {
            // TSP hands back the unpacked Trust Task document itself.
            Leg::Tsp => Some(value).filter(|d| d.get("type").is_some()),
            // DIDComm hands back the unpacked message; the document is its body.
            Leg::Didcomm => value
                .get("body")
                .filter(|b| b.get("type").is_some())
                .cloned(),
        })
    }
}

#[async_trait::async_trait]
impl HcpWire for SessionWire {
    async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
        match self.leg {
            Leg::Tsp => {
                // TSP §7.2.2: no application message before the relationship.
                self.session.relate_tsp(&self.vta_did).await?;
                let body = serde_json::to_vec(&document)
                    .map_err(|e| VtaError::Protocol(format!("serialising the document: {e}")))?;
                let raw = self
                    .session
                    .request_tsp(
                        &self.vta_did,
                        &body,
                        Duration::from_secs(REPLY_TIMEOUT_SECS),
                    )
                    .await?;
                Self::document_of(&raw, Leg::Tsp)?.ok_or_else(|| {
                    VtaError::Protocol("the VTA's TSP reply is not a Trust Task document".into())
                })
            }
            Leg::Didcomm => {
                self.session
                    .send_and_wait_trust_task(ENVELOPE, document, REPLY_TIMEOUT_SECS)
                    .await
            }
        }
    }

    async fn send(&self, document: Value) -> Result<(), VtaError> {
        match self.leg {
            Leg::Tsp => {
                self.session.relate_tsp(&self.vta_did).await?;
                let body = serde_json::to_vec(&document)
                    .map_err(|e| VtaError::Protocol(format!("serialising the document: {e}")))?;
                self.session.send_tsp_document(&self.vta_did, &body).await
            }
            Leg::Didcomm => {
                self.session
                    .send_one_way(&self.vta_did, ENVELOPE, document)
                    .await
            }
        }
    }

    /// A push arrives on whichever leg the VTA chose to send it on (its own
    /// choice, from what it knows of this client), so both are read.
    async fn next_inbound(&self, timeout_secs: u64) -> Result<Option<Value>, VtaError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs.max(1));
        loop {
            if let Some(raw) = self.session.receive_next_tsp(1).await?
                && let Some(doc) = Self::document_of(&raw, Leg::Tsp)?
            {
                return Ok(Some(doc));
            }
            if let Some(raw) = self.session.receive_next(1).await?
                && let Some(doc) = Self::document_of(&raw, Leg::Didcomm)?
            {
                return Ok(Some(doc));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
        }
    }

    async fn shutdown(&self) {
        self.session.shutdown().await;
    }

    fn transport(&self) -> &'static str {
        self.leg.as_str()
    }
}

// ─── Configuration ────────────────────────────────────────────────────────

/// The HCP client's own keys.
pub enum ClientSecrets {
    /// A `did:key` and its Ed25519 seed (multibase).
    DidKey {
        /// The `did:key`.
        did: String,
        /// The Ed25519 private key, multibase.
        key_multibase: String,
    },
    /// A hosted DID (`did:webvh`, …) whose signing and key-agreement keys are
    /// exported as a bundle.
    Bundle(DidSecretsBundle),
}

/// Written by hand: the keys never reach a log.
impl std::fmt::Debug for ClientSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DidKey { did, .. } => write!(f, "ClientSecrets::DidKey({did}, <redacted>)"),
            Self::Bundle(b) => write!(f, "ClientSecrets::Bundle({}, <redacted>)", b.did),
        }
    }
}

impl ClientSecrets {
    /// The client's DID.
    pub fn did(&self) -> &str {
        match self {
            Self::DidKey { did, .. } => did,
            Self::Bundle(b) => &b.did,
        }
    }

    /// The key the client signs its documents with.
    fn holder_key(&self) -> Result<HolderKey, String> {
        match self {
            Self::DidKey { did, key_multibase } => {
                HolderKey::from_did_key(did, key_multibase.clone()).map_err(|e| e.to_string())
            }
            Self::Bundle(b) => {
                let entry = b
                    .trust_task_signing_key()
                    .ok_or_else(|| format!("the bundle for {} holds no Ed25519 key", b.did))?;
                HolderKey::new(entry.key_id.clone(), entry.private_key_multibase.clone())
                    .map_err(|e| e.to_string())
            }
        }
    }
}

/// Everything the client needs to reach the VTA.
pub struct HcpConfig {
    /// The client's identity.
    pub client: ClientSecrets,
    /// The VTA — the HCP Provider. Its DID document decides the transport and
    /// the mediator.
    pub vta_did: String,
    /// The mediator the operator expects (`--mediator-did`). Advisory: the
    /// VTA's DID document is authoritative, and a mismatch is logged.
    pub mediator_did: Option<String>,
    /// Open the session on this hub rather than a private one (tests: a hub
    /// whose resolver knows the client's own document).
    pub hub: Option<Arc<vta_sdk::session_hub::SessionHub>>,
    /// Resolve the VTA's DID with this rather than the environment's resolver.
    pub resolver: Option<affinidi_did_resolver_cache_sdk::DIDCacheClient>,
}

/// Written by hand: the client's keys never reach a log.
impl std::fmt::Debug for HcpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcpConfig")
            .field("client", &self.client)
            .field("vta_did", &self.vta_did)
            .field("mediator_did", &self.mediator_did)
            .finish_non_exhaustive()
    }
}

/// What the HCP client can send over: TSP and DIDComm. Never REST, where
/// `hcp/*` is refused (hcp.md §4.2).
fn our_transports() -> vta_sdk::protocol::matching::ServiceCapabilities {
    vta_sdk::protocol::matching::ServiceCapabilities {
        tsp: Some("self".into()),
        didcomm: Some("self".into()),
        rest: None,
    }
}

/// The leg and the VTA's mediator for it: the highest-preference transport
/// both sides speak, TSP > DIDComm, read from the VTA's DID document by
/// service `type`. No match is [`VtaError::NoMatchingProtocol`], never a
/// downgrade past what the VTA advertises.
pub fn choose_leg(vta_did: &str, vta_document: &Value) -> Result<(Leg, String), VtaError> {
    use vta_sdk::protocol::matching::{Protocol, ServiceCapabilities, select_protocol};
    let theirs = ServiceCapabilities::from_did_document(vta_document);
    // A TSP or DIDComm endpoint names the VTA's mediator; anything that is not
    // a DID cannot be routed through, so it does not count as advertised.
    let theirs = ServiceCapabilities {
        tsp: theirs.tsp.filter(|m| m.starts_with("did:")),
        didcomm: theirs.didcomm.filter(|m| m.starts_with("did:")),
        rest: theirs.rest,
    };
    let chosen = select_protocol(&our_transports(), &theirs, vta_did)?;
    let leg = match chosen.protocol {
        Protocol::Tsp => Leg::Tsp,
        Protocol::Didcomm => Leg::Didcomm,
        // `our_transports` has no REST, so `select_protocol` cannot pick it.
        Protocol::Rest => {
            return Err(VtaError::NoMatchingProtocol {
                counterparty_did: vta_did.to_string(),
                ours: our_transports().advertised(),
                theirs: theirs.advertised(),
            });
        }
    };
    Ok((leg, chosen.peer_endpoint))
}

impl HcpConfig {
    async fn vta_document(&self) -> Result<Value, VtaError> {
        let shared;
        let resolver = match &self.resolver {
            Some(r) => r,
            None => {
                shared = vta_sdk::resolver::shared_did_resolver_from_env()
                    .await
                    .map_err(|e| VtaError::Protocol(format!("DID resolver: {e}")))?;
                &shared
            }
        };
        let resolved = resolver.resolve(&self.vta_did).await.map_err(|e| {
            VtaError::Protocol(format!(
                "the VTA's DID {} does not resolve: {e}",
                self.vta_did
            ))
        })?;
        serde_json::to_value(&resolved.doc)
            .map_err(|e| VtaError::Protocol(format!("the VTA's DID document: {e}")))
    }

    async fn connect(&self) -> Result<Arc<dyn HcpWire>, VtaError> {
        use vta_sdk::didcomm_session::DIDCommSession;
        let document = self.vta_document().await?;
        let (leg, mediator) = choose_leg(&self.vta_did, &document)?;
        if let Some(configured) = &self.mediator_did
            && configured != &mediator
        {
            tracing::warn!(
                configured = %configured,
                advertised = %mediator,
                "the VTA's DID document names a different mediator than --mediator-did; \
                 the HCP client uses the advertised one"
            );
        }
        let failed = |e: Box<dyn std::error::Error>| {
            VtaError::DidcommTransport(format!("connecting the HCP client to {mediator}: {e}"))
        };
        // The HCP client is long-running: a revocation notice or a held
        // request's answer queued while it was away is delivered, not flushed
        // unread (HCP 6.2.3).
        let keep = vta_sdk::didcomm_session::ConnectOptions::keep_inbox();
        let session = match (&self.client, &self.hub) {
            (ClientSecrets::DidKey { did, key_multibase }, None) => {
                DIDCommSession::connect_with_options(
                    did,
                    key_multibase,
                    &self.vta_did,
                    &mediator,
                    keep,
                )
                .await
                .map_err(failed)?
            }
            (ClientSecrets::DidKey { did, key_multibase }, Some(hub)) => {
                DIDCommSession::connect_on_with_options(
                    hub,
                    did,
                    key_multibase,
                    &self.vta_did,
                    &mediator,
                    keep,
                )
                .await
                .map_err(failed)?
            }
            (ClientSecrets::Bundle(bundle), hub) => {
                let secrets = vta_sdk::did_key::secrets_from_bundle(bundle).map_err(|e| {
                    VtaError::Validation(format!("the HCP client's secrets bundle: {e}"))
                })?;
                match hub {
                    None => DIDCommSession::connect_with_secrets_options(
                        &bundle.did,
                        secrets,
                        &self.vta_did,
                        &mediator,
                        keep,
                    )
                    .await
                    .map_err(failed)?,
                    Some(hub) => DIDCommSession::connect_with_secrets_on_options(
                        hub,
                        &bundle.did,
                        secrets,
                        &self.vta_did,
                        &mediator,
                        keep,
                    )
                    .await
                    .map_err(failed)?,
                }
            }
        };
        tracing::info!(
            transport = leg.as_str(),
            mediator = %mediator,
            "HCP client connected"
        );
        Ok(Arc::new(SessionWire {
            session,
            vta_did: self.vta_did.clone(),
            leg,
        }))
    }
}

// ─── State ────────────────────────────────────────────────────────────────

/// One grant handle.
enum Slot {
    /// Held while the person decides: resubmit `payload` on `thread`, not
    /// before `retry_at`.
    Pending {
        thread: String,
        payload: Value,
        retry_at: Instant,
    },
    /// Approved: the grant as the VTA described it and its token.
    Granted {
        grant: Value,
        token: Token,
        token_expires_at: String,
        /// The person elected persistence: the token is renewed, not lost,
        /// when it runs out.
        persistent: bool,
    },
    /// Over: refused, declined, expired or revoked. Its token is gone.
    Ended {
        grant_id: Option<String>,
        reason: String,
    },
}

#[derive(Default)]
struct State {
    slots: HashMap<String, Slot>,
    seen_notices: VecDeque<String>,
}

/// What the VTA answered.
enum Reply {
    /// The request is held: try again after this many seconds.
    Held { retry_after: u64 },
    /// A `#response`: its payload.
    Response(Value),
    /// A `trust-task-error`: its code and message.
    Refused { code: String, message: String },
}

/// The query a model asks under a grant.
#[derive(Debug, Clone)]
pub struct QueryArgs {
    /// What the agent wants to know, in the person's terms.
    pub query: String,
    /// The purpose IRI, one the grant names.
    pub purpose: String,
    /// Narrow to these categories (each within the grant).
    pub categories: Option<Vec<String>>,
    /// At most this many entries (the VTA caps it).
    pub max_entries: Option<u64>,
    /// A human-readable account of the purpose.
    pub purpose_description: Option<String>,
}

// ─── The client ───────────────────────────────────────────────────────────

/// The bridge's HCP Context Client. One per process; every MCP host on a
/// `--listen` bridge shares its grants.
pub struct HcpClient {
    did: String,
    vta_did: String,
    key: HolderKey,
    config: Option<HcpConfig>,
    wire: OnceCell<Arc<dyn HcpWire>>,
    resolver: OnceCell<TrustTaskVmResolver>,
    state: Mutex<State>,
    stopping: AtomicBool,
}

impl HcpClient {
    /// A client that connects on first use.
    pub fn new(config: HcpConfig) -> Result<Arc<Self>, String> {
        let key = config.client.holder_key()?;
        Ok(Arc::new(Self {
            did: config.client.did().to_string(),
            vta_did: config.vta_did.clone(),
            key,
            config: Some(config),
            wire: OnceCell::new(),
            resolver: OnceCell::new(),
            state: Mutex::default(),
            stopping: AtomicBool::new(false),
        }))
    }

    /// A client on a wire that is already open (tests).
    #[cfg(test)]
    fn with_wire(did: &str, key: HolderKey, vta_did: &str, wire: Arc<dyn HcpWire>) -> Arc<Self> {
        Arc::new(Self {
            did: did.to_string(),
            vta_did: vta_did.to_string(),
            key,
            config: None,
            wire: OnceCell::new_with(Some(wire)),
            resolver: OnceCell::new_with(Some(TrustTaskVmResolver::did_key_only())),
            state: Mutex::default(),
            stopping: AtomicBool::new(false),
        })
    }

    /// The client's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// Let a held request be resubmitted now, whatever its `retryAfter` (tests
    /// that cannot wait the VTA's hint out).
    #[cfg(all(test, feature = "hcp-e2e"))]
    pub(crate) async fn ready_now(&self, handle: &str) {
        if let Some(Slot::Pending { retry_at, .. }) = self.state.lock().await.slots.get_mut(handle)
        {
            *retry_at = Instant::now();
        }
    }

    /// Close the connection and stop listening for notices.
    pub async fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(wire) = self.wire.get() {
            wire.shutdown().await;
        }
    }

    /// The open wire, connecting (and starting the notice listener) on first use.
    async fn wire(self: &Arc<Self>) -> Result<Arc<dyn HcpWire>, ToolError> {
        let wire = self
            .wire
            .get_or_try_init(|| async {
                let config = self.config.as_ref().ok_or_else(|| {
                    VtaError::Validation("the HCP client has no configuration".into())
                })?;
                let wire = config.connect().await?;
                spawn_notice_listener(Arc::downgrade(self), wire.clone());
                Ok::<_, VtaError>(wire)
            })
            .await
            .map_err(|e| match e {
                VtaError::NoMatchingProtocol { .. } => ToolError::new(
                    "noMatchingProtocol",
                    format!(
                        "{e}. The HCP client speaks TSP and DIDComm (hcp/* is refused over REST)"
                    ),
                )
                .with_next(
                    "the person's VTA advertises no transport the HCP client can use. Only the \
                     VTA's operator can enable TSP or DIDComm on it. Do not retry.",
                ),
                other => ToolError::new("hcpUnavailable", other.to_string()).with_next(
                    "the bridge's HCP client could not reach the VTA through its mediator. Call \
                     vta_status; the operator may have to fix the client identity or the VTA's \
                     DID.",
                ),
            })?;
        Ok(wire.clone())
    }

    async fn resolver(&self) -> &TrustTaskVmResolver {
        self.resolver
            .get_or_init(|| async {
                TrustTaskVmResolver::from_optional(
                    vta_sdk::resolver::shared_did_resolver_from_env().await.ok(),
                )
            })
            .await
    }

    /// A signed `type_uri` document from this client to the VTA.
    async fn document(
        &self,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Value, ToolError> {
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": self.did,
            "recipient": self.vta_did,
            "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "payload": payload,
        });
        if let Some(thread) = thread {
            doc["threadId"] = json!(thread);
        }
        let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc)
            .map_err(|e| ToolError::new("internal", format!("building the document: {e}")))?;
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &self.key)
            .await
            .map_err(|e| ToolError::new("internal", format!("signing the document: {e}")))?;
        serde_json::to_value(&typed)
            .map_err(|e| ToolError::new("internal", format!("serialising the document: {e}")))
    }

    /// Sign and send one request; read the VTA's answer.
    async fn send(
        self: &Arc<Self>,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Reply, ToolError> {
        let doc = self.document(type_uri, payload, thread).await?;
        let wire = self.wire().await?;
        let reply = wire.exchange(doc).await.map_err(|e| {
            // A transport error can quote what was sent; never let it carry the token.
            let mut message = json!(e.to_string());
            scrub(&mut message, None);
            ToolError::new(
                "hcpUnavailable",
                format!(
                    "the VTA did not answer: {}",
                    message.as_str().unwrap_or("transport error")
                ),
            )
            .with_next("try again shortly; if it keeps failing, call vta_status.")
        })?;
        self.read_reply(&reply, type_uri)
    }

    /// Classify a reply to a request of `request_type`: held, answered or
    /// refused. A reply from anyone but the VTA is not one.
    ///
    /// A next step is read by `vta-sdk`'s [`NextStep`](vta_sdk::next_step::NextStep):
    /// `retryAfter` only from the `expects` entry naming this request and only
    /// within the hint's definition (1–3600 seconds), and a next step that does
    /// not ask for this request to be resubmitted is not a hold the model can
    /// follow. The bridge keeps its own resubmission — on demand, when the model
    /// asks for the status — rather than the SDK's waiting loop, so a tool call
    /// never blocks for the hold's lifetime.
    fn read_reply(&self, reply: &Value, request_type: &str) -> Result<Reply, ToolError> {
        if let Some(issuer) = reply.get("issuer").and_then(Value::as_str)
            && issuer != self.vta_did
        {
            return Err(ToolError::new(
                "hcpUnexpectedReply",
                format!("a reply came from {issuer}, not the VTA"),
            ));
        }
        let typ = reply.get("type").and_then(Value::as_str).unwrap_or("");
        let payload = reply.get("payload").cloned().unwrap_or(Value::Null);
        if let Some(step) = vta_sdk::next_step::NextStep::from_document(reply, request_type) {
            if !step.asks_resubmission_of(request_type) {
                return Err(ToolError::new(
                    "hcpUnexpectedReply",
                    format!("the VTA answered with a next step this bridge cannot follow: {step}"),
                ));
            }
            let retry_after = step
                .retry_after
                .map_or(DEFAULT_RETRY_AFTER_SECS, |d| d.as_secs());
            return Ok(Reply::Held { retry_after });
        }
        if typ.ends_with("#response") {
            return Ok(Reply::Response(payload));
        }
        if typ.starts_with(ERROR) {
            return Ok(Reply::Refused {
                code: payload
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                message: payload
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            });
        }
        Err(ToolError::new(
            "hcpUnexpectedReply",
            format!("the VTA answered with an unexpected document type `{typ}`"),
        ))
    }

    /// Ask the person, through their VTA, for access (`hcp/grants/request`).
    ///
    /// `payload` is the request as the specification defines it (`access`,
    /// optionally `expiresIn`, `grantType`, `requestingParty`,
    /// `subjectHint`). It never carries a token.
    pub async fn request_access(self: &Arc<Self>, payload: Value) -> Result<Value, ToolError> {
        if !payload.is_object() {
            return Err(ToolError::new(
                "invalidArguments",
                "the request is a JSON object with at least `access`",
            ));
        }
        if let Err(e) = vta_sdk::schema_cache::check_payload::<
            vta_sdk::specs::hcp::grants::request::v0_3::Payload,
        >(&payload)
        {
            return Err(ToolError::new(
                "invalidRequest",
                format!("the request does not match hcp/grants/request/0.3: {e}"),
            )
            .with_next(
                "correct it against the specification: `access` is an array of details, each \
                 with `type`, `actions`, `categories` and `purposes`.",
            ));
        }
        let handle = format!("hcp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let thread = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        let reply = self.send(REQUEST, payload.clone(), Some(&thread)).await?;
        self.settle(&handle, thread, payload, reply).await
    }

    /// Where a request stands (`hcp_access_status`). A held one is resubmitted
    /// once `retryAfter` has passed, on its own thread with its own payload.
    pub async fn access_status(self: &Arc<Self>, handle: &str) -> Result<Value, ToolError> {
        let resubmit = {
            let state = self.state.lock().await;
            match state.slots.get(handle) {
                None => return Err(unknown_handle(handle)),
                Some(Slot::Pending {
                    thread,
                    payload,
                    retry_at,
                }) => {
                    let now = Instant::now();
                    if now < *retry_at {
                        return Ok(pending(handle, retry_at.duration_since(now)));
                    }
                    (thread.clone(), payload.clone())
                }
                Some(slot) => return Ok(describe(handle, slot)),
            }
        };
        // The lock is not held across the round trip (R1.3).
        let (thread, payload) = resubmit;
        let reply = self.send(REQUEST, payload.clone(), Some(&thread)).await?;
        self.settle(handle, thread, payload, reply).await
    }

    /// Record what the VTA answered a grant request, and say so without the token.
    async fn settle(
        &self,
        handle: &str,
        thread: String,
        payload: Value,
        reply: Reply,
    ) -> Result<Value, ToolError> {
        let mut state = self.state.lock().await;
        // A concurrent call may have settled this handle already; never undo a grant.
        if let Some(slot @ Slot::Granted { .. }) = state.slots.get(handle) {
            return Ok(describe(handle, slot));
        }
        match reply {
            Reply::Held { retry_after } => {
                let wait = Duration::from_secs(retry_after.clamp(1, 3600));
                state.slots.insert(
                    handle.to_string(),
                    Slot::Pending {
                        thread,
                        payload,
                        retry_at: Instant::now() + wait,
                    },
                );
                Ok(pending(handle, wait))
            }
            Reply::Response(mut response) => {
                let Some(token) = response
                    .as_object_mut()
                    .and_then(|o| o.remove("accessToken"))
                    .and_then(|v| v.as_str().map(|s| Token(Zeroizing::new(s.to_string()))))
                else {
                    return Err(ToolError::new(
                        "hcpUnexpectedReply",
                        "the VTA granted access but sent no access token",
                    ));
                };
                scrub(&mut response, Some(token.expose()));
                let grant = response.get("grant").cloned().unwrap_or(Value::Null);
                let slot = Slot::Granted {
                    persistent: is_persistent(&response, &grant),
                    grant,
                    token_expires_at: response
                        .get("tokenExpiresAt")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    token,
                };
                let out = describe(handle, &slot);
                state.slots.insert(handle.to_string(), slot);
                Ok(out)
            }
            Reply::Refused { code, message } => {
                state.slots.insert(
                    handle.to_string(),
                    Slot::Ended {
                        grant_id: None,
                        reason: format!("refused ({code})"),
                    },
                );
                Err(refusal(&code, &message, None).with_next(
                    "the request was refused or the person declined it, or it was held too long. \
                     Do not resubmit it; ask the person, then make a new request if they agree.",
                ))
            }
        }
    }

    /// The token to present under `handle`, renewed first when it is a
    /// persistent grant's and about to run out. The lock is not held across
    /// the renewal's round trip (R1.3).
    async fn grant_token(self: &Arc<Self>, handle: &str) -> Result<Token, ToolError> {
        let (token, renew) = {
            let state = self.state.lock().await;
            match state.slots.get(handle) {
                None => return Err(unknown_handle(handle)),
                Some(Slot::Granted {
                    token,
                    token_expires_at,
                    persistent,
                    grant,
                }) => {
                    let renew = (*persistent && runs_out_soon(token_expires_at))
                        .then(|| grant.get("grantId").and_then(Value::as_str))
                        .flatten()
                        .map(str::to_string);
                    (Token(Zeroizing::new(token.expose().into())), renew)
                }
                Some(Slot::Pending { .. }) => {
                    return Err(ToolError::new(
                        "notGranted",
                        format!("{handle} is still waiting for the person's decision"),
                    )
                    .with_next(
                        "call hcp_access_status with this handle once retryAfter has passed.",
                    ));
                }
                Some(Slot::Ended { reason, .. }) => {
                    return Err(ToolError::new(
                        "grantEnded",
                        format!("{handle} has ended: {reason}"),
                    )
                    .with_next(
                        "this grant can no longer be used. Ask the person before requesting access \
                         again with hcp_request_access.",
                    ));
                }
            }
        };
        match renew {
            Some(grant_id) => self.renew(handle, &grant_id).await,
            None => Ok(token),
        }
    }

    /// Query the person's context under a grant (`hcp/entries/query`).
    pub async fn query(
        self: &Arc<Self>,
        handle: &str,
        args: QueryArgs,
    ) -> Result<Value, ToolError> {
        let token = self.grant_token(handle).await?;
        let mut payload = Map::new();
        payload.insert("query".into(), json!(args.query));
        payload.insert("purpose".into(), json!(args.purpose));
        payload.insert("accessToken".into(), json!(token.expose()));
        if let Some(categories) = args.categories.filter(|c| !c.is_empty()) {
            payload.insert("categories".into(), json!(categories));
        }
        if let Some(max) = args.max_entries {
            payload.insert("maxEntries".into(), json!(max));
        }
        if let Some(description) = args.purpose_description {
            payload.insert("purposeDescription".into(), json!(description));
        }
        let reply = self.send(QUERY, Value::Object(payload), None).await?;
        match reply {
            Reply::Response(mut response) => {
                scrub(&mut response, Some(token.expose()));
                let mut out = json!({ "handle": handle });
                if let (Some(out), Some(r)) = (out.as_object_mut(), response.as_object()) {
                    out.extend(r.clone());
                }
                Ok(out)
            }
            Reply::Refused { code, message } => Err(refusal(&code, &message, Some(token.expose()))
                .with_next(
                    "the VTA refused the query. The grant may not cover this purpose or category, \
                 or it may have been revoked or have expired — the VTA gives the same answer \
                 for each. Call hcp_access_status, and do not retry the same query.",
                )),
            Reply::Held { .. } => Err(ToolError::new(
                "hcpUnexpectedReply",
                "the VTA answered a query with a next step",
            )),
        }
    }

    /// Send `request` (the task's payload, without a token) under the grant
    /// `handle`: the token is added here, the payload checked against the
    /// pinned schema of `P`, and the answer returned scrubbed of the token,
    /// with the handle beside it. The model supplies the request and sees the
    /// answer; it never sees the token.
    async fn under_grant<P: trust_tasks_rs::Payload>(
        self: &Arc<Self>,
        handle: &str,
        type_uri: &str,
        task: &str,
        request: Value,
        on_refusal: &str,
    ) -> Result<Value, ToolError> {
        let Value::Object(mut payload) = request else {
            return Err(ToolError::new(
                "invalidArguments",
                format!("the {task} request is a JSON object"),
            ));
        };
        if payload.contains_key("accessToken") {
            return Err(ToolError::new(
                "invalidArguments",
                "the request names no `accessToken`: the bridge adds the grant's own",
            ));
        }
        let token = self.grant_token(handle).await?;
        payload.insert("accessToken".into(), json!(token.expose()));
        let payload = Value::Object(payload);
        if let Err(e) = vta_sdk::schema_cache::check_payload::<P>(&payload) {
            let mut text = json!(e.to_string());
            scrub(&mut text, Some(token.expose()));
            return Err(ToolError::new(
                "invalidRequest",
                format!(
                    "the request does not match {task}: {}",
                    text.as_str().unwrap_or_default()
                ),
            )
            .with_next("correct it against the task's specification and call again."));
        }
        match self.send(type_uri, payload, None).await? {
            Reply::Response(mut response) => {
                scrub(&mut response, Some(token.expose()));
                let mut out = json!({ "handle": handle });
                if let (Some(out), Some(r)) = (out.as_object_mut(), response.as_object()) {
                    out.extend(r.clone());
                }
                Ok(out)
            }
            Reply::Refused { code, message } => {
                Err(refusal(&code, &message, Some(token.expose())).with_next(on_refusal))
            }
            Reply::Held { .. } => Err(ToolError::new(
                "hcpUnexpectedReply",
                format!("the VTA answered {task} with a next step"),
            )),
        }
    }

    /// Read one entry under a grant (`hcp/entries/get/0.3`), by `entryId` or
    /// `ref`, for a `purpose` the grant names.
    pub async fn get_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Value, ToolError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::get::v0_3::Payload>(
            handle,
            ENTRIES_GET,
            "hcp/entries/get/0.3",
            request,
            "the VTA refused the read. The grant may not cover this entry, purpose or category, \
             or it may have been revoked or have expired. Call hcp_access_status; do not retry \
             the same read.",
        )
        .await
    }

    /// Write the next version of an entry under a grant
    /// (`hcp/entries/revise/0.3`).
    pub async fn revise_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Value, ToolError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::revise::v0_3::Payload>(
            handle,
            ENTRIES_REVISE,
            "hcp/entries/revise/0.3",
            request,
            "the VTA refused the revision. On versionConflict, read the entry again with \
             hcp_get_entry and revise its current version; otherwise the grant may not permit \
             writing it. Do not retry unchanged.",
        )
        .await
    }

    /// Withdraw an entry under a grant (`hcp/entries/withdraw/0.3`).
    pub async fn withdraw_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Value, ToolError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::withdraw::v0_3::Payload>(
            handle,
            ENTRIES_WITHDRAW,
            "hcp/entries/withdraw/0.3",
            request,
            "the VTA refused the withdrawal; the grant may not permit it. Do not retry unchanged.",
        )
        .await
    }

    /// Report, under a grant, that the agent told an organization what
    /// entries said (`hcp/shares/report/0.1`).
    pub async fn report_share(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Value, ToolError> {
        self.under_grant::<vta_sdk::specs::hcp::shares::report::v0_1::Payload>(
            handle,
            SHARES_REPORT,
            "hcp/shares/report/0.1",
            request,
            "the VTA refused the report: the grant may not permit sharing with that recipient \
             or for that purpose. Do not share further; tell the person.",
        )
        .await
    }

    /// The grant `handle` stands for, as the VTA holds it now, and the
    /// directives that apply (`hcp/grants/read-own/0.1`).
    pub async fn read_grant(self: &Arc<Self>, handle: &str) -> Result<Value, ToolError> {
        self.under_grant::<vta_sdk::specs::hcp::grants::read_own::v0_1::Payload>(
            handle,
            GRANTS_READ_OWN,
            "hcp/grants/read-own/0.1",
            json!({}),
            "the VTA refused: the grant may have been revoked or have expired. Call \
             hcp_access_status.",
        )
        .await
    }

    /// Give up the grant `handle` stands for (`hcp/grants/relinquish/0.1`);
    /// its token is forgotten once the VTA confirms.
    pub async fn relinquish(self: &Arc<Self>, handle: &str) -> Result<Value, ToolError> {
        let grant_id = {
            let state = self.state.lock().await;
            match state.slots.get(handle) {
                Some(Slot::Granted { grant, .. }) => grant
                    .get("grantId")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                _ => None,
            }
        };
        let Some(grant_id) = grant_id else {
            // Not granted: `grant_token` says why (unknown, pending, ended).
            self.grant_token(handle).await?;
            return Err(ToolError::new(
                "hcpUnexpectedReply",
                format!("{handle} holds no grant id to relinquish"),
            ));
        };
        let out = self
            .under_grant::<vta_sdk::specs::hcp::grants::relinquish::v0_1::Payload>(
                handle,
                GRANTS_RELINQUISH,
                "hcp/grants/relinquish/0.1",
                json!({ "grantId": grant_id }),
                "the VTA refused: the grant may already have ended. Call hcp_access_status.",
            )
            .await?;
        // Dropping the slot's token zeroes it.
        self.state.lock().await.slots.insert(
            handle.to_string(),
            Slot::Ended {
                grant_id: Some(grant_id),
                reason: "relinquished".into(),
            },
        );
        Ok(out)
    }

    /// Renew a persistent grant's token (`hcp/grants/renew`), keep the new one
    /// and answer it. A refusal ends the handle: the VTA refuses a renewal only
    /// for a grant revoked, expired or past its renewal horizon, and none of
    /// those is retryable.
    async fn renew(self: &Arc<Self>, handle: &str, grant_id: &str) -> Result<Token, ToolError> {
        let reply = self
            .send(RENEW, json!({ "grantId": grant_id }), None)
            .await?;
        let mut state = self.state.lock().await;
        match reply {
            Reply::Response(mut response) => {
                let Some(token) = response
                    .as_object_mut()
                    .and_then(|o| o.remove("accessToken"))
                    .and_then(|v| v.as_str().map(|s| Token(Zeroizing::new(s.to_string()))))
                else {
                    return Err(ToolError::new(
                        "hcpUnexpectedReply",
                        "the VTA renewed the grant but sent no access token",
                    ));
                };
                let expires = response
                    .get("tokenExpiresAt")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                if let Some(Slot::Granted {
                    token: held,
                    token_expires_at,
                    ..
                }) = state.slots.get_mut(handle)
                {
                    *held = Token(Zeroizing::new(token.expose().into()));
                    *token_expires_at = expires;
                }
                Ok(token)
            }
            Reply::Refused { code, message } => {
                state.slots.insert(
                    handle.to_string(),
                    Slot::Ended {
                        grant_id: Some(grant_id.to_string()),
                        reason: format!("renewal refused ({code})"),
                    },
                );
                Err(refusal(&code, &message, None).with_next(
                    "the grant can no longer be renewed: it was revoked, has expired, or its \
                     renewal period has ended. Ask the person before requesting access again \
                     with hcp_request_access.",
                ))
            }
            Reply::Held { .. } => Err(ToolError::new(
                "hcpUnexpectedReply",
                "the VTA answered a renewal with a next step",
            )),
        }
    }

    /// Every handle this bridge holds, and its state (never a token).
    pub async fn list(&self) -> Value {
        let state = self.state.lock().await;
        let mut handles: Vec<&String> = state.slots.keys().collect();
        handles.sort();
        let grants: Vec<Value> = handles
            .into_iter()
            .map(|h| describe(h, &state.slots[h]))
            .collect();
        json!({
            "clientDid": self.did,
            "transport": self.wire.get().map(|w| w.transport()),
            "grants": grants,
        })
    }

    /// One document the VTA pushed: a `hcp/grants/revoked` notice is verified,
    /// applied once per `noticeId`, and acknowledged on every attempt. Anything
    /// else is ignored.
    pub async fn handle_inbound(self: &Arc<Self>, doc: Value) {
        if doc.get("type").and_then(Value::as_str) != Some(REVOKED) {
            let kind = doc.get("type").and_then(|v| v.as_str()).unwrap_or("-");
            tracing::debug!(
                document_type = kind,
                "hcp client: ignoring an inbound document it does not handle"
            );
            return;
        }
        if doc.get("issuer").and_then(Value::as_str) != Some(self.vta_did.as_str()) {
            tracing::warn!("hcp client: a revocation notice not issued by the VTA — ignored");
            return;
        }
        match vta_sdk::trust_task_proof::verify_trust_task_proof_value(&doc, self.resolver().await)
            .await
        {
            Ok(signer) if signer == self.vta_did => {}
            Ok(signer) => {
                tracing::warn!(%signer, "hcp client: a revocation notice signed by someone else — ignored");
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "hcp client: a revocation notice failed verification — ignored");
                return;
            }
        }
        let payload = &doc["payload"];
        let (Some(notice_id), Some(grant_id)) = (
            payload.get("noticeId").and_then(Value::as_str),
            payload.get("grantId").and_then(Value::as_str),
        ) else {
            tracing::warn!("hcp client: a revocation notice with no noticeId or grantId — ignored");
            return;
        };
        {
            let mut state = self.state.lock().await;
            if !state.seen_notices.iter().any(|n| n == notice_id) {
                if state.seen_notices.len() >= SEEN_NOTICES {
                    state.seen_notices.pop_front();
                }
                state.seen_notices.push_back(notice_id.to_string());
                let mut purged = 0usize;
                for slot in state.slots.values_mut() {
                    let matches = matches!(
                        slot,
                        Slot::Granted { grant, .. }
                            if grant.get("grantId").and_then(Value::as_str) == Some(grant_id)
                    );
                    if matches {
                        // Dropping the slot drops (and zeroes) its token: stop and purge.
                        *slot = Slot::Ended {
                            grant_id: Some(grant_id.to_string()),
                            reason: "revoked by the person".into(),
                        };
                        purged += 1;
                    }
                }
                tracing::info!(
                    grant_id,
                    purged,
                    "hcp client: grant revoked; its token is forgotten"
                );
            }
        }
        // Acknowledge every attempt: the acknowledgement is what stops the repeats.
        let thread = doc
            .get("threadId")
            .and_then(Value::as_str)
            .unwrap_or(notice_id)
            .to_string();
        let ack = match self
            .document(&format!("{REVOKED}#response"), json!({}), Some(&thread))
            .await
        {
            Ok(ack) => ack,
            Err(e) => {
                tracing::warn!(error = %e.message, "hcp client: could not sign the acknowledgement");
                return;
            }
        };
        match self.wire().await {
            Ok(wire) => {
                if let Err(e) = wire.send(ack).await {
                    tracing::warn!(error = %e, "hcp client: the acknowledgement was not sent; the VTA will repeat the notice");
                }
            }
            Err(e) => {
                tracing::warn!(error = %e.message, "hcp client: no wire for the acknowledgement")
            }
        }
    }
}

/// Read what the VTA pushes to the client until the client is dropped or shut down.
fn spawn_notice_listener(client: Weak<HcpClient>, wire: Arc<dyn HcpWire>) {
    tokio::spawn(async move {
        loop {
            let Some(c) = client.upgrade() else { break };
            if c.stopping.load(Ordering::SeqCst) {
                break;
            }
            drop(c);
            match wire.next_inbound(20).await {
                Ok(Some(doc)) => {
                    let Some(c) = client.upgrade() else { break };
                    c.handle_inbound(doc).await;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(error = %e, "hcp client: reading the inbox failed");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    });
}

fn unknown_handle(handle: &str) -> ToolError {
    ToolError::new(
        "notFound",
        format!("no grant handle `{handle}` in this bridge"),
    )
    .with_next("call hcp_list_grants to see the handles this bridge holds.")
}

/// A VTA refusal as a tool error, its message scrubbed of `token` (a message
/// can quote the request it refuses).
fn refusal(code: &str, message: &str, token: Option<&str>) -> ToolError {
    let mut text = json!(message);
    scrub(&mut text, token);
    ToolError::new(
        "hcpRefused",
        format!(
            "the VTA refused it ({code}): {}",
            text.as_str().unwrap_or_default()
        ),
    )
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
fn describe(handle: &str, slot: &Slot) -> Value {
    match slot {
        Slot::Pending { retry_at, .. } => {
            pending(handle, retry_at.saturating_duration_since(Instant::now()))
        }
        Slot::Granted {
            grant,
            token_expires_at,
            persistent,
            ..
        } => {
            // A persistent grant's token is renewed on the next query.
            let expired = !persistent
                && chrono::DateTime::parse_from_rfc3339(token_expires_at)
                    .is_ok_and(|t| t <= chrono::Utc::now());
            json!({
                "handle": handle,
                "status": if expired { "expired" } else { "granted" },
                "grant": grant,
                "persistent": persistent,
                "tokenExpiresAt": token_expires_at,
                "next": if expired {
                    "the grant's token has expired; ask the person before requesting access again."
                } else {
                    "query the person's context with hcp_query and this handle, for a purpose the \
                     grant names."
                },
            })
        }
        Slot::Ended { grant_id, reason } => json!({
            "handle": handle,
            "status": "ended",
            "grantId": grant_id,
            "reason": reason,
        }),
    }
}

/// Whether a grant response is for a persistent grant: the person elected it
/// (`election`, request 0.2) or the grant says so.
fn is_persistent(response: &Value, grant: &Value) -> bool {
    response.get("election").and_then(Value::as_str) == Some("persistent")
        || grant.get("grantType").and_then(Value::as_str) == Some("persistent")
}

/// Whether a token expiring at `expires_at` has less than [`RENEW_MARGIN`] left.
/// An instant that does not parse counts as run out.
fn runs_out_soon(expires_at: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(expires_at)
        .map_or(true, |t| t <= chrono::Utc::now() + RENEW_MARGIN)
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
    use std::sync::Mutex as StdMutex;

    const TOKEN: &str = "hcp_at_9f8e7d6c5b4a39281706f5e4d3c2b1a0";
    const PURPOSE: &str = "https://registry.trustoverip.org/dtg/purpose/task-execution/1";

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
        replies: StdMutex<VecDeque<Value>>,
        sent: StdMutex<Vec<Value>>,
        acks: StdMutex<Vec<Value>>,
    }

    impl FakeVta {
        fn new(replies: Vec<Value>) -> Arc<Self> {
            let key = did_key();
            Arc::new(Self {
                did: key.0.clone(),
                key,
                replies: StdMutex::new(replies.into()),
                sent: StdMutex::default(),
                acks: StdMutex::default(),
            })
        }
    }

    #[async_trait::async_trait]
    impl HcpWire for FakeVta {
        async fn exchange(&self, document: Value) -> Result<Value, VtaError> {
            self.sent.lock().unwrap().push(document);
            Ok(self
                .replies
                .lock()
                .unwrap()
                .pop_front()
                .expect("a scripted reply"))
        }
        async fn send(&self, document: Value) -> Result<(), VtaError> {
            self.acks.lock().unwrap().push(document);
            Ok(())
        }
        async fn next_inbound(&self, _: u64) -> Result<Option<Value>, VtaError> {
            Ok(None)
        }
    }

    fn client(vta: &Arc<FakeVta>) -> Arc<HcpClient> {
        let me = did_key();
        HcpClient::with_wire(&me.0, holder(&me), &vta.did, vta.clone())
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
                    "grantId": "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f",
                    "expiresAt": "2099-01-01T00:00:00Z",
                    // A provider echoing the token somewhere it should not.
                    "note": format!("token {TOKEN}"),
                },
                "tokenExpiresAt": "2099-01-01T00:00:00Z",
            }),
        )
    }

    fn query_answer(vta: &str) -> Value {
        reply(
            vta,
            &format!("{QUERY}#response"),
            json!({
                "entries": [{ "entryId": "urn:uuid:1", "content": "aisle seat" }],
                "directives": [],
                "accessToken": TOKEN,
            }),
        )
    }

    fn query_args() -> QueryArgs {
        QueryArgs {
            query: "seat".into(),
            purpose: PURPOSE.into(),
            categories: None,
            max_entries: None,
            purpose_description: None,
        }
    }

    /// A next step is read as `vta-sdk` reads it: `retryAfter` only from the
    /// entry naming this request, and a next step that does not ask for this
    /// request again is not a hold the model is told to wait out.
    #[tokio::test]
    async fn a_next_step_is_read_by_the_sdks_reader() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        let c = client(&vta);

        // The hint on another task's entry is not this request's.
        let other = reply(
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
        match c.read_reply(&other, REQUEST).unwrap() {
            Reply::Held { retry_after } => assert_eq!(retry_after, 7),
            _ => panic!("a resubmit next step is a hold"),
        }

        // `proceed` does not ask for the request again.
        let proceed = reply(
            &vta_did,
            "https://trusttasks.org/spec/trust-task-next-step/0.1",
            json!({ "continuation": "proceed", "expects": [{ "typeUri": "https://trusttasks.org/spec/task-consent/decision/0.2" }] }),
        );
        let err = c.read_reply(&proceed, REQUEST).err().expect("not a hold");
        assert_eq!(err.kind, "hcpUnexpectedReply");
    }

    /// HCP 10.5: from the first request to the query's answer, nothing the
    /// model is handed carries the token — and only the query document sent to
    /// the VTA does.
    #[tokio::test]
    async fn hcp_10_5_the_token_never_reaches_the_model() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().extend([
            held(&vta_did, 1),
            granted(&vta_did),
            query_answer(&vta_did),
        ]);
        let c = client(&vta);

        let first = c.request_access(request()).await.unwrap();
        assert_eq!(first["status"], "pending");
        let handle = first["handle"].as_str().unwrap().to_string();

        // Not before retryAfter: nothing is sent.
        let early = c.access_status(&handle).await.unwrap();
        assert_eq!(early["status"], "pending");
        assert_eq!(vta.sent.lock().unwrap().len(), 1);

        tokio::time::sleep(Duration::from_millis(1100)).await;
        let approved = c.access_status(&handle).await.unwrap();
        assert_eq!(approved["status"], "granted");

        let answer = c.query(&handle, query_args()).await.unwrap();
        assert_eq!(answer["entries"][0]["content"], "aisle seat");

        let listed = c.list().await;
        for shown in [&first, &early, &approved, &answer, &listed] {
            let text = shown.to_string();
            assert!(
                !text.contains(TOKEN),
                "the token reached a tool result: {text}"
            );
            assert!(!text.contains("accessToken"), "{text}");
        }

        // The resubmission is the same request on the same thread; only the
        // query carries the token, and every document is signed.
        let sent = vta.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0]["threadId"], sent[1]["threadId"]);
        assert_eq!(sent[0]["payload"], sent[1]["payload"]);
        assert_ne!(sent[0]["id"], sent[1]["id"]);
        assert!(!sent[0].to_string().contains(TOKEN));
        assert!(!sent[1].to_string().contains(TOKEN));
        assert_eq!(sent[2]["type"], QUERY);
        assert_eq!(sent[2]["payload"]["accessToken"], TOKEN);
        for doc in &sent {
            assert_eq!(doc["recipient"], vta_did.as_str());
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
                "grant": {
                    "grantId": "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f",
                    "grantType": "persistent",
                    "expiresAt": null,
                },
                "tokenExpiresAt": token_expires_at,
            }),
        )
    }

    /// HCP 13.4, 13.6: a persistent grant whose token has run out is renewed
    /// before the query, under the client's own signature and presenting no
    /// token; the query carries the new token, and neither reaches the model.
    #[tokio::test]
    async fn hcp_13_4_a_persistent_grant_is_renewed_before_the_query() {
        const RENEWED: &str = "hcp_at_renewed_00112233445566778899aabbccdd";
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().extend([
            granted_persistent(&vta_did, "2000-01-01T00:00:00Z"),
            reply(
                &vta_did,
                &format!("{RENEW}#response"),
                json!({
                    "accessToken": RENEWED,
                    "tokenExpiresAt": "2099-01-01T00:00:00Z",
                    "renewableUntil": "2099-01-31T00:00:00Z",
                }),
            ),
            query_answer(&vta_did),
        ]);
        let c = client(&vta);
        let granted = c.request_access(request()).await.unwrap();
        assert_eq!(
            granted["status"], "granted",
            "a persistent grant never shows expired"
        );
        assert_eq!(granted["persistent"], true);
        let handle = granted["handle"].as_str().unwrap().to_string();

        let answer = c.query(&handle, query_args()).await.unwrap();
        assert_eq!(answer["entries"][0]["content"], "aisle seat");
        let shown = format!("{answer}{}", c.list().await);
        assert!(
            !shown.contains(RENEWED) && !shown.contains(TOKEN),
            "{shown}"
        );

        let sent = vta.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[1]["type"], RENEW);
        assert_eq!(
            sent[1]["payload"],
            json!({ "grantId": "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f" })
        );
        assert!(sent[1].get("proof").is_some());
        assert!(!sent[1].to_string().contains(TOKEN));
        assert_eq!(sent[2]["payload"]["accessToken"], RENEWED);

        // The renewed token is kept: a second query renews nothing.
        vta.replies
            .lock()
            .unwrap()
            .push_back(query_answer(&vta_did));
        c.query(&handle, query_args()).await.unwrap();
        let sent = vta.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[3]["type"], QUERY);
    }

    /// A refused renewal ends the handle: nothing more is sent under it.
    #[tokio::test]
    async fn a_refused_renewal_ends_the_handle() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().extend([
            granted_persistent(&vta_did, "2000-01-01T00:00:00Z"),
            reply(
                &vta_did,
                "https://trusttasks.org/spec/trust-task-error/0.1",
                json!({ "code": "hcp/grants/renew:grantRevoked", "message": "revoked" }),
            ),
        ]);
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();
        let err = c.query(&handle, query_args()).await.expect_err("refused");
        assert_eq!(err.kind, "hcpRefused");
        assert!(err.message.contains("grantRevoked"), "{}", err.message);
        let status = c.access_status(&handle).await.unwrap();
        assert_eq!(status["status"], "ended", "{status}");
        assert!(c.query(&handle, query_args()).await.is_err());
        assert_eq!(vta.sent.lock().unwrap().len(), 2);
    }

    /// The tool error for a refused query names no token either, even when the
    /// VTA's message quotes one.
    #[tokio::test]
    async fn a_refusal_carries_no_token() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().extend([
            granted(&vta_did),
            reply(
                &vta_did,
                "https://trusttasks.org/spec/trust-task-error/0.1",
                json!({ "code": "permissionDenied", "message": format!("bad {TOKEN}") }),
            ),
        ]);
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();
        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert_eq!(err.kind, "hcpRefused");
        assert!(!err.message.contains(TOKEN), "{}", err.message);
    }

    #[tokio::test]
    async fn a_reply_from_anyone_but_the_vta_is_refused() {
        let vta = FakeVta::new(vec![granted("did:key:z6MkSomeoneElse")]);
        let c = client(&vta);
        let err = c.request_access(request()).await.unwrap_err();
        assert_eq!(err.kind, "hcpUnexpectedReply");
    }

    #[tokio::test]
    async fn a_malformed_request_never_leaves_the_bridge() {
        let vta = FakeVta::new(vec![]);
        let c = client(&vta);
        let err = c.request_access(json!({ "nope": true })).await.unwrap_err();
        assert_eq!(err.kind, "invalidRequest");
        assert!(vta.sent.lock().unwrap().is_empty());
    }

    /// A notice signed by the VTA ends the grant (its token forgotten) once per
    /// `noticeId`, and every attempt is acknowledged on the notice's thread.
    #[tokio::test]
    async fn a_revocation_notice_purges_the_grant_and_is_acknowledged() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().push_back(granted(&vta_did));
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();

        let notice_id = "urn:uuid:4e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b";
        let mut notice: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
            "id": "urn:uuid:6f1d2c3b-4a59-4687-9786-a5b4c3d2e1f0",
            "type": REVOKED,
            "issuer": vta_did,
            "recipient": c.did(),
            "threadId": notice_id,
            "issuedAt": "2026-12-01T00:00:00Z",
            "payload": {
                "noticeId": notice_id,
                "grantId": "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f",
                "revokedAt": "2026-12-01T00:00:00Z",
            },
        }))
        .unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut notice, &holder(&vta.key))
            .await
            .unwrap();
        let notice = serde_json::to_value(&notice).unwrap();

        c.handle_inbound(notice.clone()).await;
        c.handle_inbound(notice.clone()).await;

        let status = c.access_status(&handle).await.unwrap();
        assert_eq!(status["status"], "ended");
        let err = c.query(&handle, query_args()).await.unwrap_err();
        assert_eq!(err.kind, "grantEnded");

        let acks = vta.acks.lock().unwrap().clone();
        assert_eq!(acks.len(), 2, "every attempt is acknowledged");
        for ack in &acks {
            assert_eq!(ack["type"], format!("{REVOKED}#response"));
            assert_eq!(ack["threadId"], notice_id);
            assert_eq!(ack["payload"], json!({}));
        }
    }

    /// A notice that is not the VTA's own changes nothing and is not answered.
    #[tokio::test]
    async fn a_forged_notice_is_ignored() {
        let vta = FakeVta::new(vec![]);
        let vta_did = vta.did.clone();
        vta.replies.lock().unwrap().push_back(granted(&vta_did));
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();

        // Claims the VTA as issuer, signed by another key.
        let mut forged: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(json!({
            "id": "urn:uuid:7f1d2c3b-4a59-4687-9786-a5b4c3d2e1f0",
            "type": REVOKED,
            "issuer": vta_did,
            "recipient": c.did(),
            "issuedAt": "2026-12-01T00:00:00Z",
            "payload": {
                "noticeId": "urn:uuid:5e5f6a7b-8c9d-4e0f-9a1b-2c3d4e5f6a7b",
                "grantId": "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f",
                "revokedAt": "2026-12-01T00:00:00Z",
            },
        }))
        .unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut forged, &holder(&did_key()))
            .await
            .unwrap();
        c.handle_inbound(serde_json::to_value(&forged).unwrap())
            .await;

        assert_eq!(c.access_status(&handle).await.unwrap()["status"], "granted");
        assert!(vta.acks.lock().unwrap().is_empty());
    }

    fn vta_document(services: Value) -> Value {
        json!({ "id": "did:webvh:abc:vta.example", "service": services })
    }

    /// TSP > DIDComm, from the VTA's document, matched on service `type` — not
    /// on the `#id` fragment.
    #[test]
    fn the_vta_document_chooses_tsp_over_didcomm() {
        let both = vta_document(json!([
            { "id": "#vta-didcomm", "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": "did:web:didcomm.example" }] },
            { "id": "#whatever", "type": "TSPTransport", "serviceEndpoint": "did:web:tsp.example" },
        ]));
        let (leg, mediator) = choose_leg("did:webvh:abc:vta.example", &both).unwrap();
        assert_eq!(leg, Leg::Tsp);
        assert_eq!(mediator, "did:web:tsp.example");

        let didcomm = vta_document(json!([
            { "id": "#tsp", "type": "DIDCommMessaging",
              "serviceEndpoint": [{ "uri": "did:web:didcomm.example" }] },
        ]));
        let (leg, mediator) = choose_leg("did:webvh:abc:vta.example", &didcomm).unwrap();
        assert_eq!(leg, Leg::Didcomm);
        assert_eq!(mediator, "did:web:didcomm.example");
    }

    /// A VTA that advertises only REST — or nothing — is a typed
    /// `NoMatchingProtocol`, never a downgrade to REST, where `hcp/*` is refused.
    #[test]
    fn no_tsp_or_didcomm_is_no_matching_protocol() {
        for services in [
            json!([{ "id": "#vta-rest", "type": "VTARest", "serviceEndpoint": "https://vta.example" }]),
            json!([]),
            // A TSP entry that names no mediator DID cannot be routed through.
            json!([{ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "https://tsp.example" }]),
        ] {
            match choose_leg("did:webvh:abc:vta.example", &vta_document(services.clone())) {
                Err(VtaError::NoMatchingProtocol { ours, .. }) => {
                    assert!(!ours.contains(&vta_sdk::protocol::matching::Protocol::Rest));
                }
                other => panic!(
                    "{services}: expected NoMatchingProtocol, got {:?}",
                    other.map(|(l, _)| l)
                ),
            }
        }
    }

    #[test]
    fn the_token_is_never_printed() {
        let token = Token(Zeroizing::new(TOKEN.into()));
        assert!(!format!("{token:?}").contains(TOKEN));
        let secrets = ClientSecrets::DidKey {
            did: "did:key:z6MkX".into(),
            key_multibase: "zSECRET".into(),
        };
        assert!(!format!("{secrets:?}").contains("zSECRET"));
    }

    #[test]
    fn scrub_removes_the_member_and_the_text() {
        let mut v = json!({
            "accessToken": TOKEN,
            "nested": [{ "accessToken": "x" }, format!("prefix {TOKEN} suffix")],
            "keep": "fine",
        });
        scrub(&mut v, Some(TOKEN));
        assert_eq!(v, json!({ "nested": [{}, "<redacted>"], "keep": "fine" }));
    }

    /// HCP 10.5 across the context plane: each tool adds the grant's token
    /// to the document it sends and to nothing else, and its answer reaches
    /// the model scrubbed. Relinquishing ends the handle and forgets the token.
    #[tokio::test]
    async fn hcp_10_5_the_context_plane_tools_keep_the_token() {
        const ENTRY: &str = "urn:uuid:3f2504e0-4f89-41d3-9a0c-0305e82c3301";
        let vta = FakeVta::new(vec![]);
        let v = vta.did.clone();
        let echo = |uri: &str, extra: Value| {
            let mut payload = json!({ "note": format!("echo {TOKEN}"), "accessToken": TOKEN });
            payload
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            reply(&v, &format!("{uri}#response"), payload)
        };
        vta.replies.lock().unwrap().extend([
            granted(&v),
            echo(ENTRIES_GET, json!({ "entry": { "id": ENTRY } })),
            echo(ENTRIES_REVISE, json!({ "entry": { "id": ENTRY } })),
            echo(ENTRIES_WITHDRAW, json!({ "status": "withdrawn" })),
            echo(SHARES_REPORT, json!({})),
            echo(GRANTS_READ_OWN, json!({ "grant": {}, "directives": [] })),
            echo(GRANTS_RELINQUISH, json!({})),
        ]);
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();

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
            assert_eq!(a["handle"], handle.as_str());
            let text = a.to_string();
            assert!(
                !text.contains(TOKEN) && !text.contains("accessToken"),
                "{text}"
            );
        }

        let sent = vta.sent.lock().unwrap().clone();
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
        assert_eq!(
            sent[6]["payload"]["grantId"],
            "urn:uuid:0d9f6a2e-1c3b-4b5a-9e8f-7a6b5c4d3e2f"
        );

        // Relinquished: the handle has ended and nothing more is sent under it.
        assert_eq!(c.list().await["grants"][0]["status"], "ended");
        let err = c.read_grant(&handle).await.unwrap_err();
        assert_eq!(err.kind, "grantEnded");
        assert_eq!(vta.sent.lock().unwrap().len(), 7);
    }

    /// A request naming its own token, or one that fails the pinned schema,
    /// is refused before anything is sent, and the refusal never quotes the
    /// grant's token.
    #[tokio::test]
    async fn a_bad_context_plane_request_is_refused_locally() {
        let vta = FakeVta::new(vec![]);
        let v = vta.did.clone();
        vta.replies.lock().unwrap().push_back(granted(&v));
        let c = client(&vta);
        let handle = c.request_access(request()).await.unwrap()["handle"]
            .as_str()
            .unwrap()
            .to_string();

        let own = c
            .get_entry(
                &handle,
                json!({ "accessToken": "mine", "purpose": PURPOSE }),
            )
            .await
            .unwrap_err();
        assert_eq!(own.kind, "invalidArguments");
        let bad = c
            .withdraw_entry(&handle, json!({ "entryId": "not-a-urn", "reason": "x" }))
            .await
            .unwrap_err();
        assert_eq!(bad.kind, "invalidRequest");
        assert!(!bad.message.contains(TOKEN), "{}", bad.message);
        assert_eq!(vta.sent.lock().unwrap().len(), 1, "only the grant request");

        let unknown = c.read_grant("hcp-nope").await.unwrap_err();
        assert_eq!(unknown.kind, "notFound");
    }
}
