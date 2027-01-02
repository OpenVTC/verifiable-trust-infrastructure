//! The VTA's client to a DID hosting service (`did-hosting-control`).
//!
//! Every call is a Trust Task, typed with the request and response bindings
//! `trust-tasks-rs` generates from the published `did-management/*`
//! specifications. The document goes to `operations::outbound`, which picks the
//! transport from the host's advertisement in the workspace order
//! TSP > DIDComm > HTTPS (`POST {base}/trust-tasks`). There is no other client:
//! the hosting service's REST API is not used.
//!
//! What this module owns is the did-management half:
//!
//! - **The request.** Built from the generated `Payload`, so a member the
//!   schema does not declare cannot be sent, and a value the schema refuses is
//!   refused here, before it is signed. Every document carries this VTA's proof
//!   (operational key, `proofPurpose: authentication`) with the VTA as
//!   `issuer` and the host as `recipient`.
//! - **The reply.** It must carry the host's own proof
//!   (`ReplyTrust::SignedByRecipient`), whichever transport carried it; it
//!   must answer this request (`threadId`) and be addressed to this VTA; and
//!   its payload must parse as the generated `Response`, which refuses unknown
//!   members. A `trust-task-error` document is read for its code, which maps
//!   to the status an operator can act on ([`host_refusal`]).

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use trust_tasks_rs::RequestPayload;
use vti_specs::did_management as dm;
use vti_specs::webvh::witness::sign::v0_1 as witness_sign;

use crate::didcomm_bridge::DIDCommBridge;
use crate::error::{AppError, bad_gateway_error};

/// The framework's refusal document, at any version.
const TRUST_TASK_ERROR_PREFIX: &str = "https://trusttasks.org/spec/trust-task-error/";

/// The largest page `did/list/0.1` allows.
const DID_LIST_PAGE: u64 = 1000;

/// Pages [`WebvhHostClient::list_dids`] reads before it stops trusting the
/// host's `total`: 100 000 slots. A host that keeps growing its `total`, or
/// answers a full page forever, is refused rather than followed.
const DID_LIST_MAX_PAGES: u64 = 100;

/// The most of a served log [`WebvhHostClient::served_log`] reads.
pub const SERVED_LOG_MAX_BYTES: usize = 4 * 1024 * 1024;

/// How long [`WebvhHostClient::served_log`] waits for the log.
const SERVED_LOG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// A reserved or registered slot: where the log goes, and its identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestUriResponse {
    /// The URL of the slot's log document (`DidRecord.didUrl`): where the log
    /// is published and fetched. Never the DID.
    pub did_url: String,
    pub mnemonic: String,
    /// The identifier the host derived from what it published
    /// (`DidRecord.didId`), absent for a slot only reserved. This, not
    /// `did_url`, is what a publication is checked against.
    pub did_id: Option<String>,
}

/// One slot the host holds for this VTA, as the reconcile reads it.
///
/// Only the members the reconcile needs. `did_id` is `None` for a slot that was
/// reserved and never published to, which is why the reconcile keys on
/// `mnemonic`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedDidEntry {
    pub mnemonic: String,
    pub did_id: Option<String>,
    pub domain: Option<String>,
    pub disabled: bool,
    /// When the slot was reserved, by the host's clock.
    pub created_at: std::time::SystemTime,
    /// When the host last changed its record: a reservation, a publication or a
    /// change of owner. `None` where it gives no usable time.
    pub changed_at: Option<std::time::SystemTime>,
}

/// The agent-name registry entry the host keeps for a DID.
pub type AgentNameEntry = dm::agent_name::list::v0_1::AgentNameEntry;

/// The host's answer to "is this agent name free on this domain?".
pub type AgentNameAvailability = dm::agent_name::check::v0_1::Response;

/// The domains the host lets this VTA mint into, and its default.
pub type HostDomains = dm::me::domains::v0_1::Response;

/// This VTA's account on a host that admitted it by self-registration
/// (`did-management/account/*`): its state, the dates its inactivity lifecycle
/// will act on, and its limits. Every account task answers the same record;
/// this is `status`'s copy, and the others are read into it.
pub type HostingAccount = dm::account::status::v0_1::HostingAccount;

/// What the host publishes about itself (`server/info/0.2`), including the
/// domains a stranger may self-register on (`selfRegistration`).
pub type HostServerInfo = dm::server::info::v0_2::Response;

/// What entitles this VTA to register with a host it is a stranger to
/// (`account/register`'s `admission`). Self-certifying the log proves the
/// DID's identity, not an entitlement to the host's storage.
#[derive(Clone, PartialEq, Eq)]
pub enum AccountAdmission {
    /// An operator-issued invite: the token and the claim code arrive
    /// out of band, separately, and are both required.
    Invite { token: String, claim_code: String },
}

impl std::fmt::Debug for AccountAdmission {
    // The invite halves are a bearer credential: never in a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invite { .. } => f.write_str("Invite { .. }"),
        }
    }
}

/// How this VTA came to the host (`account/register`'s `referral`), for the
/// host's attribution only: nothing is authorised on it, and the host marks it
/// unverified unless a voucher or the invite vouches for it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountReferral {
    /// Usually the DID of the community the user arrived through.
    pub via: Option<String>,
    /// Free text, at most 128 characters.
    pub label: Option<String>,
}

impl AccountReferral {
    fn is_empty(&self) -> bool {
        self.via.is_none() && self.label.is_none()
    }
}

/// Read one account task's copy of the record into [`HostingAccount`]. The
/// generated modules each carry their own type for the one shared schema.
fn same_account<T: Serialize>(account: &T) -> Result<HostingAccount, AppError> {
    serde_json::to_value(account)
        .and_then(serde_json::from_value)
        .map_err(|e| bad_gateway_error(format!("the host's account record does not parse: {e}")))
}

/// Map a `trust-task-error` code to the status an operator can act on.
///
/// Matched on the code's local part, so a spec-declared code
/// (`did-management/did/register:pathTaken`) and a framework code
/// (`permissionDenied`) are read the same way. A code this does not know is a
/// 502: the host refused for a reason this VTA cannot interpret, which is not
/// a reason the caller can fix by changing its request.
pub(crate) fn host_refusal(code: &str, message: &str) -> AppError {
    let detail = format!("{HOST_REFUSED} {message} [{code}]");
    match code.rsplit(':').next().unwrap_or_default() {
        "notFound" => AppError::NotFound(detail),
        "notOwner" | "forbidden" | "permissionDenied" | "stepUpRequired" | "unauthorized" => {
            AppError::Forbidden(detail)
        }
        // `did/delete:alreadyDeleted` is the slot already being where the
        // request wanted it, not a clash: a context deletion counts it as the
        // host copy removed, so it must not read as a refusal.
        "alreadyDeleted" => AppError::Gone(detail),
        // `account/register:admissionRefused` is the invite or voucher, which
        // the operator can replace; `renew:suspended` is an administrator's
        // hold that no renewal lifts.
        "admissionRefused" | "registrationClosed" | "suspended" => AppError::Forbidden(detail),
        // A purged (or never-made) account: register again, with fresh admission.
        "noAccount" => AppError::NotFound(detail),
        // The host's capacity, or its rate limit (`unavailable`, with
        // `retryAfter`): retryable, and nothing the caller should change.
        "capacityReached" | "unavailable" => AppError::ResourceExhausted(detail),
        "pathTaken" | "nameTaken" | "nameReserved" | "conflict" | "alreadyRegistered" => {
            AppError::Conflict(detail)
        }
        "invalidPath"
        | "invalidLog"
        | "invalidName"
        | "invalidDidData"
        | "hostMismatch"
        | "alsoKnownAsMismatch"
        | "unknownDomain"
        | "pathNotAllowed"
        | "issuerNotSubject"
        | "validationError" => AppError::Validation(detail),
        _ => bad_gateway_error(detail),
    }
}

/// Whether `e` is the host refusing the request's proof — answered, and
/// refused the key that signed it — as opposed to failing to answer (a
/// transport failure, a timeout) or refusing for anything else. Read off the
/// code [`host_refusal`] tags its detail with. The hosting service verifies a
/// request's proof against the issuer's document as it serves it
/// (`did-hosting-common`'s `TransportBoundVerifier`, whose key and proof
/// failures are `proofInvalid`), so for this VTA's own DID such a refusal
/// means the served document no longer lists the key (#3284 fourth review,
/// S5). `permissionDenied` is standing, not the key, and is not one; nor is
/// a bare `unauthorized`, which the host answers only to bearer or session
/// auth, never to a Trust Task proof (fifth review).
pub(crate) fn refused_the_proof(e: &AppError) -> bool {
    let text = e.to_string();
    if !text.contains(HOST_REFUSED) {
        return false;
    }
    let Some(code) = text
        .trim_end()
        .strip_suffix(']')
        .and_then(|t| t.rsplit_once('['))
        .map(|(_, code)| code)
    else {
        return false;
    };
    matches!(
        code.rsplit(':').next().unwrap_or_default(),
        "proofInvalid" | "proofRequired"
    )
}

/// The prefix of every [`host_refusal`] detail.
const HOST_REFUSED: &str = "the DID hosting service refused the request:";

/// Whether `reply` is the host's `unsupportedType` refusal: it does not serve
/// the version asked, and ran nothing.
fn refused_as_unsupported(reply: &Value) -> bool {
    reply
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.starts_with(TRUST_TASK_ERROR_PREFIX))
        && reply
            .pointer("/payload/code")
            .and_then(Value::as_str)
            .is_some_and(|c| c == "unsupportedType")
}

/// Build a generated request payload from JSON, refusing what its schema
/// refuses. The refusal is the caller's input, so it is a 400.
fn payload<P: DeserializeOwned>(task: &str, value: Value) -> Result<P, AppError> {
    serde_json::from_value(value)
        .map_err(|e| AppError::Validation(format!("cannot build a {task} request: {e}")))
}

/// A DID method the hosting service publishes, as `did/register/0.1` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostedMethod {
    /// A `did.jsonl` log.
    Webvh,
    /// A `keri.cesr` key event stream; the host derives `did.json` from it.
    #[cfg_attr(not(feature = "webs"), allow(dead_code))]
    Webs,
}

impl HostedMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::Webvh => "webvh",
            Self::Webs => "webs",
        }
    }
}

/// The `did/register/0.1` payload. `method` is always explicit: a key event
/// stream has no `id` the host could derive it from.
fn register_payload(
    path: &str,
    method: HostedMethod,
    did_data: &str,
    force: bool,
    domain: Option<&str>,
) -> Result<dm::did::register::v0_1::Payload, AppError> {
    let mut body = serde_json::json!({
        "path": path,
        "method": method.as_str(),
        "didData": did_data,
        "force": force,
    });
    if let Some(d) = domain {
        body["domain"] = d.into();
    }
    payload("did/register", body)
}

/// The unsigned request document.
fn build_request_document(type_uri: &str, issuer: &str, recipient: &str, payload: Value) -> Value {
    serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": recipient,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": payload,
    })
}

/// Read a reply to the request `request_id` sent by `issuer`, expecting the
/// response type `expected`, into its typed payload.
///
/// The proof has already been checked by the seam. This checks the rest: a
/// reply must thread to this request; a refusal is mapped by its code; an
/// answer must be addressed to this VTA (a signed answer to someone else's
/// question is not an answer to this one), be of the type asked for, and parse
/// as the generated response.
/// `issuer` is `None` for an anonymous request, whose answer is addressed to
/// no one in particular; it still has to carry the host's proof and thread to
/// this request.
fn read_reply<R: DeserializeOwned>(
    reply: &Value,
    request_id: &str,
    issuer: Option<&str>,
    expected: &str,
) -> Result<R, AppError> {
    match read_answer(reply, request_id, issuer, expected)? {
        Answer::Done(response) => Ok(response),
        Answer::Refused { code, message } => Err(host_refusal(&code, &message)),
    }
}

/// What a service answered: the response, or its refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Answer<R> {
    Done(R),
    Refused { code: String, message: String },
}

/// [`read_reply`], with a refusal left for the caller to interpret.
fn read_answer<R: DeserializeOwned>(
    reply: &Value,
    request_id: &str,
    issuer: Option<&str>,
    expected: &str,
) -> Result<Answer<R>, AppError> {
    let doc_type = reply
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let payload = reply.get("payload").cloned().unwrap_or(Value::Null);

    let thread = reply.get("threadId").and_then(Value::as_str);
    if thread != Some(request_id) {
        return Err(bad_gateway_error(format!(
            "the service answered a different request (threadId {thread:?}, expected \
             {request_id})"
        )));
    }

    if doc_type.starts_with(TRUST_TASK_ERROR_PREFIX) {
        let text = |member: &str| payload.get(member).and_then(Value::as_str);
        return Ok(Answer::Refused {
            code: text("code").unwrap_or("unknown").to_string(),
            message: text("message").unwrap_or_default().to_string(),
        });
    }

    let recipient = reply.get("recipient").and_then(Value::as_str);
    if let Some(issuer) = issuer
        && recipient != Some(issuer)
    {
        return Err(bad_gateway_error(format!(
            "the service addressed its answer to {recipient:?}, not to this VTA"
        )));
    }

    if doc_type != expected {
        return Err(bad_gateway_error(format!(
            "unexpected response document type: expected {expected}, got {doc_type}"
        )));
    }

    serde_json::from_value(payload)
        .map(Answer::Done)
        .map_err(|e| {
            bad_gateway_error(format!(
                "the service's {expected} does not match its schema: {e}"
            ))
        })
}

/// A Trust-Task client to one DID hosting service.
pub struct WebvhHostClient<'a> {
    bridge: &'a DIDCommBridge,
    resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
    server_did: String,
    /// This VTA's DID: every document's `issuer`, and the `recipient` every
    /// reply must carry.
    issuer: String,
    /// The HTTPS base derived from the host's `WebVHHosting` service, for when
    /// it advertises no `TrustTaskHTTPS` endpoint of its own.
    https_base: Option<String>,
    #[cfg(feature = "tsp")]
    tsp: Option<crate::operations::outbound::TspSender>,
    /// Whose request its tasks are ([`asking_for`](Self::asking_for)).
    auth: Option<&'a crate::auth::AuthClaims>,
}

/// How [`WebvhHostClient::call`] may reach the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    /// The host's advertised transports, in the workspace order.
    Advertised,
    /// The Trust-Task HTTPS binding only: the issuer's DID does not resolve
    /// yet, so a TSP or DIDComm reply would have nowhere to go.
    HttpsOnly,
    /// HTTPS, unsigned and with no `issuer`: a task the host answers anyone
    /// (`server/info`), asked before this VTA has an identity to sign with.
    Anonymous,
}

impl<'a> WebvhHostClient<'a> {
    /// A client for `server_did`, reached as its DID document advertises.
    ///
    /// Refuses a server that advertises nothing the seam can carry a Trust
    /// Task over, naming the accepted service types.
    pub async fn for_server(
        server_did: &str,
        issuer: &str,
        resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
        bridge: &'a DIDCommBridge,
        #[cfg(feature = "tsp")] tsp: Option<crate::operations::outbound::TspSender>,
    ) -> Result<Self, AppError> {
        use crate::operations::did_webvh::transport;

        let resolved = resolver.resolve(server_did).await.map_err(|e| {
            AppError::Validation(format!("failed to resolve server DID {server_did}: {e}"))
        })?;
        let reach = transport::resolve_host_reach(&resolved.doc.service).ok_or_else(|| {
            AppError::Validation(format!(
                "server DID {server_did} advertises no transport this VTA can reach it on \
                 (expected: {})",
                transport::SUPPORTED_TYPES_HUMAN,
            ))
        })?;
        Ok(Self {
            bridge,
            resolver,
            server_did: server_did.to_string(),
            issuer: issuer.to_string(),
            https_base: reach.https_base,
            #[cfg(feature = "tsp")]
            tsp,
            auth: None,
        })
    }

    /// Ask about `auth` again before each task is sent, once the host is looked
    /// up ([`crate::auth::standing::recheck`]). For a request whose effect is at
    /// the host; without it, the caller of this client asks for itself.
    #[must_use]
    pub(crate) fn asking_for(mut self, auth: &'a crate::auth::AuthClaims) -> Self {
        self.auth = Some(auth);
        self
    }

    /// [`for_server`](Self::for_server) with no TSP sender: for setup, the
    /// offline CLI and tests, which hold no mediator session to lend.
    pub async fn for_server_offline(
        server_did: &str,
        issuer: &str,
        resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
        bridge: &'a DIDCommBridge,
    ) -> Result<Self, AppError> {
        Self::for_server(
            server_did,
            issuer,
            resolver,
            bridge,
            #[cfg(feature = "tsp")]
            None,
        )
        .await
    }

    /// Send one task and return its typed response.
    async fn call<P>(&self, request: &P) -> Result<P::Response, AppError>
    where
        P: RequestPayload + Serialize,
    {
        self.call_via(request, Reach::Advertised).await
    }

    async fn call_via<P>(&self, request: &P, reach: Reach) -> Result<P::Response, AppError>
    where
        P: RequestPayload + Serialize,
    {
        let (reply, request_id) = self.send_via(request, reach).await?;
        read_reply(
            &reply,
            &request_id,
            (reach != Reach::Anonymous).then_some(self.issuer.as_str()),
            <P::Response as trust_tasks_rs::Payload>::TYPE_URI,
        )
    }

    /// Ask this service, a did:webvh witness, for its proof over one log entry
    /// (`webvh/witness/sign/0.1`). Its refusal is returned, not mapped: what
    /// each one means is the witness client's to say
    /// (`operations::did_webvh::witnesses`).
    pub(crate) async fn witness_sign(
        &self,
        request: &witness_sign::Payload,
    ) -> Result<Answer<witness_sign::Response>, AppError> {
        use trust_tasks_rs::Payload as _;
        let (reply, request_id) = self.send_via(request, Reach::Advertised).await?;
        read_answer(
            &reply,
            &request_id,
            Some(self.issuer.as_str()),
            witness_sign::Response::TYPE_URI,
        )
    }

    /// Send one task and return the host's reply document unread, with the
    /// request's `id` it must answer on.
    async fn send_via<P>(&self, request: &P, reach: Reach) -> Result<(Value, String), AppError>
    where
        P: RequestPayload + Serialize,
    {
        let payload = serde_json::to_value(request)
            .map_err(|e| AppError::Internal(format!("serialise {}: {e}", P::TYPE_URI)))?;
        let mut doc = build_request_document(P::TYPE_URI, &self.issuer, &self.server_did, payload);
        let request_id = doc["id"].as_str().unwrap_or_default().to_string();
        if reach == Reach::Anonymous {
            if let Some(map) = doc.as_object_mut() {
                map.remove("issuer");
            }
        } else if !self
            .bridge
            .sign_request_to_recipient(self.resolver, &mut doc)
            .await
        {
            return Err(AppError::Internal(
                "could not sign the DID-management task with this VTA's operational key".into(),
            ));
        }

        let mut outbound = crate::operations::outbound::Outbound::from_parts(
            self.resolver,
            #[cfg(feature = "didcomm")]
            self.bridge,
            #[cfg(feature = "tsp")]
            self.tsp.clone(),
        )
        .with_https_base(self.https_base.clone())
        .asking_for(self.auth);
        if reach != Reach::Advertised {
            outbound = outbound.rest_only();
        }
        let reply = outbound
            .send(
                &self.server_did,
                doc,
                crate::operations::outbound::ReplyTrust::SignedByRecipient,
            )
            .await?;
        Ok((reply, request_id))
    }

    /// Reserve a path (`did/check-name/0.1` with `reserve: true`).
    ///
    /// `path == None` asks the host to assign one: the member is omitted, never
    /// sent empty. A path that is already taken is a 409.
    pub async fn request_uri(
        &self,
        path: Option<&str>,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        let mut body = serde_json::json!({ "reserve": true });
        if let Some(p) = path {
            body["path"] = p.into();
        }
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::did::check_name::v0_1::Payload = payload("did/check-name", body)?;
        project_check_name(self.call(&request).await?)
    }

    /// Claim `path` and publish `did_log` in one call (`did/register/0.1`).
    pub async fn register_did_atomic(
        &self,
        path: &str,
        did_log: &str,
        force: bool,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        self.register(path, HostedMethod::Webvh, did_log, force, domain)
            .await
    }

    /// Claim `mnemonic` and publish a `did:webs` key event stream there
    /// (`did/register/0.1`, `method: "webs"`), or publish its continuation to a
    /// slot this VTA owns.
    ///
    /// `mnemonic` is the slot path ending in the identifier's AID
    /// (`dids/<AID>`): the host builds `did:webs:{domain}:{path}:{AID}` from
    /// it and requires the stream to establish that AID. The host derives
    /// `did.json` from the stream on every read; nothing else is sent.
    #[cfg(feature = "webs")]
    pub async fn publish_webs(
        &self,
        mnemonic: &str,
        keri_cesr: &str,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        self.register(mnemonic, HostedMethod::Webs, keri_cesr, false, domain)
            .await
    }

    async fn register(
        &self,
        path: &str,
        method: HostedMethod,
        did_data: &str,
        force: bool,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        let request = register_payload(path, method, did_data, force, domain)?;
        let record = self.call(&request).await?.record;
        let did_url = record.did_url.ok_or_else(|| {
            bad_gateway_error("the host registered the slot but named no didUrl for it")
        })?;
        Ok(RequestUriResponse {
            did_url,
            mnemonic: record.mnemonic,
            did_id: record.did_id,
        })
    }

    /// Publish a log to a slot this VTA owns: an owner re-register, never
    /// forced, so a genuine ownership conflict surfaces as one.
    pub async fn publish_did(
        &self,
        mnemonic: &str,
        log_content: &str,
        domain: Option<&str>,
    ) -> Result<(), AppError> {
        self.register_did_atomic(mnemonic, log_content, false, domain)
            .await
            .map(|_| ())
    }

    /// The version the host currently serves for a slot: `did/info/0.1`'s
    /// `logSummary.latestVersionId`, which the host reads from the log it
    /// stores, so no resolver cache stands between it and the answer. `None`
    /// when the host holds no log for the slot.
    pub async fn latest_version_id(
        &self,
        mnemonic: &str,
        domain: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        let mut body = serde_json::json!({ "mnemonic": mnemonic });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::did::info::v0_1::Payload = payload("did/info", body)?;
        let response = self.call(&request).await?;
        Ok(response
            .log_summary
            .and_then(|summary| summary.latest_version_id))
    }

    /// The log the host serves publicly for a slot: fetched from the `didUrl`
    /// its `did/info/0.1` record names, where resolvers fetch it, rather than
    /// taken from the host's bare word for its head
    /// ([`Self::latest_version_id`]). `None` when the record names no URL or
    /// nothing is served there.
    ///
    /// The URL comes from the host, so it is fetched as an
    /// attacker-influenceable one: checked with
    /// [`vta_sdk::http::guard_peer_endpoint`] (https, or plain http to an exact
    /// loopback host only with the private-endpoint opt-in, as for the host's
    /// own Trust Task endpoint) and fetched through the hardened
    /// foreign-fetch client under the process's endpoint policy (no
    /// redirects, no proxy, finite timeouts), and read only up to
    /// [`SERVED_LOG_MAX_BYTES`].
    pub async fn served_log(
        &self,
        mnemonic: &str,
        domain: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        let mut body = serde_json::json!({ "mnemonic": mnemonic });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::did::info::v0_1::Payload = payload("did/info", body)?;
        let response = self.call(&request).await?;
        let Some(url) = response.record.did_url else {
            return Ok(None);
        };
        fetch_public_log(&url).await
    }

    /// Both reads of a slot from one `did/info/0.1` answer: the head the host
    /// names, if it names one, and what its public log URL serves
    /// ([`SlotReading`]). `logSummary` and its `latestVersionId` are optional,
    /// and a host may leave them out while it serves the log (the Affinidi
    /// host does when its stored log's last line does not parse), so a missing
    /// head is never read as nothing published: only the public URL answering
    /// not-found is (#3387 review, M1).
    ///
    /// `did` is the slot's did:webvh log DID: its own resolution URL, derived
    /// by the method's rule ([`did_log_url`]), is read too, so absence is never
    /// the host's word alone (#3388 review, L1). It is fetched once when the
    /// host's record names the same URL.
    pub async fn slot_reading(
        &self,
        mnemonic: &str,
        domain: Option<&str>,
        did: &str,
    ) -> Result<SlotReading, AppError> {
        let mut body = serde_json::json!({ "mnemonic": mnemonic });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::did::info::v0_1::Payload = payload("did/info", body)?;
        let response = self.call(&request).await?;
        let head = response
            .log_summary
            .and_then(|summary| summary.latest_version_id);
        let host_url = response.record.did_url;
        let served = match &host_url {
            None => ServedLog::NoUrl,
            Some(url) => served_at(url).await?,
        };
        let resolved = match did_log_url(did) {
            Err(e) => {
                tracing::warn!(did, error = %e, "a slot's DID names no resolution URL");
                ServedLog::NoUrl
            }
            Ok(url) if host_url.as_deref() == Some(url.as_str()) => served.clone(),
            Ok(url) => served_at(&url).await?,
        };
        Ok(SlotReading {
            head,
            served,
            resolved,
        })
    }

    /// Delete a slot (`did/delete/0.1`).
    pub async fn delete_did(&self, mnemonic: &str, domain: Option<&str>) -> Result<(), AppError> {
        let mut body = serde_json::json!({ "mnemonic": mnemonic });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::did::delete::v0_1::Payload = payload("did/delete", body)?;
        self.call(&request).await.map(|_| ())
    }

    /// Set `name`'s state on `mnemonic` (`agent-name/update/0.1`): `active`
    /// to bind or resume it, `parked` to stop it resolving while keeping it
    /// reserved. `did_log` is the newly signed document, which must agree.
    pub async fn update_agent_name(
        &self,
        mnemonic: &str,
        name: &str,
        state: &str,
        did_log: &str,
        domain: Option<&str>,
    ) -> Result<(), AppError> {
        let mut body = serde_json::json!({
            "mnemonic": mnemonic,
            "name": name,
            "state": state,
            "didData": did_log,
        });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::agent_name::update::v0_1::Payload = payload("agent-name/update", body)?;
        self.call(&request).await.map(|_| ())
    }

    /// Release `name` (`agent-name/remove/0.1`): it stops resolving and anyone
    /// may claim it.
    pub async fn remove_agent_name(
        &self,
        mnemonic: &str,
        name: &str,
        did_log: &str,
        domain: Option<&str>,
    ) -> Result<(), AppError> {
        let mut body = serde_json::json!({
            "mnemonic": mnemonic,
            "name": name,
            "didData": did_log,
        });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::agent_name::remove::v0_1::Payload = payload("agent-name/remove", body)?;
        self.call(&request).await.map(|_| ())
    }

    /// The DID's agent-name registry, parked names included
    /// (`agent-name/list/0.1`).
    pub async fn list_agent_names(
        &self,
        mnemonic: &str,
        domain: Option<&str>,
    ) -> Result<Vec<AgentNameEntry>, AppError> {
        let mut body = serde_json::json!({ "mnemonic": mnemonic });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::agent_name::list::v0_1::Payload = payload("agent-name/list", body)?;
        Ok(self.call(&request).await?.agent_names)
    }

    /// Is `name` free on this domain (`agent-name/check/0.1`)? A reserved
    /// name answers `available: false, reserved: true` rather than an error.
    pub async fn check_agent_name(
        &self,
        name: &str,
        domain: Option<&str>,
    ) -> Result<AgentNameAvailability, AppError> {
        let mut body = serde_json::json!({ "name": name });
        if let Some(d) = domain {
            body["domain"] = d.into();
        }
        let request: dm::agent_name::check::v0_1::Payload = payload("agent-name/check", body)?;
        self.call(&request).await
    }

    /// What the host publishes about itself (`server/info/0.2`), read before
    /// minting a DID for it: which domains admit self-registration, on what
    /// admission, and under which path prefixes — the path is part of what the
    /// SCID commits to, so it has to be right before the log exists.
    pub async fn server_info(&self) -> Result<HostServerInfo, AppError> {
        let request: dm::server::info::v0_2::Payload =
            payload("server/info", serde_json::json!({}))?;
        self.call(&request).await
    }

    /// [`server_info`](Self::server_info) asked anonymously over HTTPS, for a
    /// VTA that has no identity yet (setup, before the DID is minted). The
    /// answer must still carry the host's proof.
    pub async fn server_info_unsigned(&self) -> Result<HostServerInfo, AppError> {
        let request: dm::server::info::v0_2::Payload =
            payload("server/info", serde_json::json!({}))?;
        self.call_via(&request, Reach::Anonymous).await
    }

    /// Register this VTA with a host it is a stranger to, publishing its first
    /// log in the same commit (`account/register/0.2`, or `0.1` at a host that
    /// does not serve 0.2).
    ///
    /// 0.2 admits a request document of 96 KiB rather than 64 KiB and DIDs of
    /// 4,096 characters (trust-tasks-tf #1552), so a log whose keys are ML-DSA
    /// fits. A host that answers 0.2 `unsupportedType` ran nothing, so the
    /// same payload is asked once at 0.1; one that 0.1 cannot carry is then
    /// refused locally, as any payload its schema refuses.
    ///
    /// The host verifies the whole log offline, then the request's proof
    /// against the document that log implies, so the issuer must be the slot's
    /// DID (or its listed did:scid alias) signing with an `authentication`
    /// key. Sent over HTTPS only: until this commits the issuer's DID does not
    /// resolve, so no other transport could carry the reply.
    ///
    /// `path` is the did-management path (`g/agent-7f3a`): `/`-separated,
    /// lowercase, and under one of the domain's `pathPrefixes`.
    pub async fn register_account(
        &self,
        domain: &str,
        path: &str,
        did_log: &str,
        admission: &AccountAdmission,
        referral: Option<&AccountReferral>,
    ) -> Result<(RequestUriResponse, HostingAccount), AppError> {
        let mut body = serde_json::json!({
            "domain": domain,
            "path": path,
            "method": HostedMethod::Webvh.as_str(),
            "didData": did_log,
            "admission": match admission {
                AccountAdmission::Invite { token, claim_code } => serde_json::json!({
                    "invite": { "token": token, "claimCode": claim_code }
                }),
            },
        });
        if let Some(r) = referral.filter(|r| !r.is_empty()) {
            let mut referral = serde_json::Map::new();
            if let Some(via) = &r.via {
                referral.insert("via".into(), via.clone().into());
            }
            if let Some(label) = &r.label {
                referral.insert("label".into(), label.clone().into());
            }
            body["referral"] = referral.into();
        }
        let current: dm::account::register::v0_2::Payload =
            payload("account/register", body.clone())?;
        let (reply, request_id) = self.send_via(&current, Reach::HttpsOnly).await?;
        let response: dm::account::register::v0_2::Response = if refused_as_unsupported(&reply) {
            #[allow(deprecated)] // 0.1 is superseded by 0.2; still asked of a host without 0.2
            let earlier: dm::account::register::v0_1::Payload = payload("account/register", body)?;
            let (reply, request_id) = self.send_via(&earlier, Reach::HttpsOnly).await?;
            // 0.1's answer is 0.2's with narrower bounds, so it reads as 0.2's.
            #[allow(deprecated)]
            let expected =
                <dm::account::register::v0_1::Response as trust_tasks_rs::Payload>::TYPE_URI;
            read_reply(&reply, &request_id, Some(self.issuer.as_str()), expected)?
        } else {
            read_reply(
                &reply,
                &request_id,
                Some(self.issuer.as_str()),
                <dm::account::register::v0_2::Response as trust_tasks_rs::Payload>::TYPE_URI,
            )?
        };
        let account = same_account(&response.account)?;
        let did_url = response.record.did_url.ok_or_else(|| {
            bad_gateway_error("the host registered the account but named no didUrl for its DID")
        })?;
        Ok((
            RequestUriResponse {
                did_url,
                mnemonic: response.record.mnemonic,
                did_id: response.record.did_id,
            },
            account,
        ))
    }

    /// Keep this VTA's self-registered account alive (`account/renew/0.1`),
    /// and restore it if the inactivity lifecycle had disabled it. Returns the
    /// account and whether this renewal restored it.
    ///
    /// The one liveness signal a VTA sends on purpose: at every start and
    /// about daily while running. `noAccount` (404) means the account was
    /// purged and must be registered again.
    pub async fn renew_account(&self) -> Result<(HostingAccount, bool), AppError> {
        let request: dm::account::renew::v0_1::Payload =
            payload("account/renew", serde_json::json!({}))?;
        let response = self.call(&request).await?;
        Ok((same_account(&response.account)?, response.changed))
    }

    /// This VTA's self-registered account as the host holds it
    /// (`account/status/0.1`): its state, and `disableAt` / `purgeAt` while
    /// the lifecycle applies. Read at start: an expiry notice sent while this
    /// VTA was offline may have been lost, and this is what is authoritative.
    /// Not a liveness signal — reading it keeps nothing alive.
    pub async fn account_status(&self) -> Result<HostingAccount, AppError> {
        let request: dm::account::status::v0_1::Payload =
            payload("account/status", serde_json::json!({}))?;
        Ok(self.call(&request).await?.account)
    }

    /// The domains the host lets this VTA mint into (`me/domains/0.1`).
    pub async fn my_domains(&self) -> Result<HostDomains, AppError> {
        let request: dm::me::domains::v0_1::Payload = payload("me/domains", serde_json::json!({}))?;
        self.call(&request).await
    }

    /// Every slot the host holds for `owner` (`did/list/0.2`), read page by
    /// page until the host stops returning a `nextCursor`.
    ///
    /// Complete or an error, never a partial list: the reconcile reports what
    /// is missing from one side, so a short read would name live DIDs as
    /// orphans. A host whose pages never end, or that lists a slot twice, is
    /// refused.
    pub async fn list_dids(&self, owner: &str) -> Result<Vec<HostedDidEntry>, AppError> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..DID_LIST_MAX_PAGES {
            let mut body = serde_json::json!({ "owner": owner, "limit": DID_LIST_PAGE });
            if let Some(c) = cursor.take() {
                body["cursor"] = serde_json::json!(c);
            }
            let request: dm::did::list::v0_2::Payload = payload("did/list", body)?;
            let response = self.call(&request).await?;
            match accumulate_did_page(&mut out, response)? {
                Some(next) => cursor = Some(next),
                None => return Ok(out),
            }
        }
        Err(bad_gateway_error(format!(
            "the DID hosting service's listing did not end within {DID_LIST_MAX_PAGES} pages"
        )))
    }
}

/// Add one `did/list` page to `out`. `Ok(None)` when the listing is complete,
/// `Ok(Some(cursor))` when there is more to read, and an error when a slot is
/// listed twice (overlapping pages would otherwise hide the slots they
/// displaced) or a page promising more returned nothing.
fn accumulate_did_page(
    out: &mut Vec<HostedDidEntry>,
    response: dm::did::list::v0_2::Response,
) -> Result<Option<String>, AppError> {
    let got = response.records.len();
    let mut seen: std::collections::HashSet<(String, Option<String>)> = out
        .iter()
        .map(|e| (e.mnemonic.clone(), e.domain.clone()))
        .collect();
    for r in response.records {
        if !seen.insert((r.mnemonic.clone(), r.domain.clone())) {
            return Err(bad_gateway_error(format!(
                "the DID hosting service listed the slot {} twice",
                r.mnemonic
            )));
        }
        let created_at = r.created_at.system_time();
        // A change dated before the reservation is no time at all: a host that
        // never stamped it says 1970.
        let changed_at = Some(r.updated_at.system_time()).filter(|at| *at >= created_at);
        out.push(HostedDidEntry {
            mnemonic: r.mnemonic,
            did_id: r.did_id,
            domain: r.domain,
            disabled: r.disabled.unwrap_or(false),
            created_at,
            changed_at,
        });
    }
    match response.next_cursor {
        None => Ok(None),
        Some(_) if got == 0 => Err(bad_gateway_error(format!(
            "the DID hosting service returned an empty page with more to come, after {} slots",
            out.len()
        ))),
        Some(next) => Ok(Some(next.to_string())),
    }
}

/// Project a `did/check-name/0.1#response` into the reserved slot.
///
/// `available == false` is a path already taken: a clean 409 the caller can
/// act on by choosing another. Available but not reserved, when this VTA asked
/// to reserve, is the host failing its own contract: a 502.
fn project_check_name(
    response: dm::did::check_name::v0_1::Response,
) -> Result<RequestUriResponse, AppError> {
    if !response.reserved {
        if !response.available {
            return Err(AppError::Conflict(
                "webvh path already taken on the hosting server — choose a different \
                 WEBVH_PATH, or omit it for a server-assigned path"
                    .to_string(),
            ));
        }
        return Err(bad_gateway_error(
            "the hosting server did not reserve an available path it was asked to reserve",
        ));
    }
    let record = response.record.ok_or_else(|| {
        bad_gateway_error("the hosting server reserved a path but sent no record")
    })?;
    let did_url = record.did_url.ok_or_else(|| {
        bad_gateway_error("the hosting server reserved a path but named no didUrl")
    })?;
    Ok(RequestUriResponse {
        did_url,
        mnemonic: record.mnemonic,
        did_id: record.did_id,
    })
}

/// What [`WebvhHostClient::slot_reading`] read of a slot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SlotReading {
    /// The `versionId` the host's `did/info` names as its head; `None` when
    /// it names none, which says nothing about what it serves.
    pub head: Option<String>,
    /// What the public log URL the host's record names serves.
    pub served: ServedLog,
    /// What the DID's own resolution URL serves — where resolvers fetch it,
    /// derived from the DID by the method's rule, not taken from the host
    /// (#3388 review, L1).
    pub resolved: ServedLog,
}

impl SlotReading {
    /// A reading of `head`, `served` and `resolved`.
    pub fn new(head: Option<String>, served: ServedLog, resolved: ServedLog) -> Self {
        Self {
            head,
            served,
            resolved,
        }
    }
}

/// What a slot's public log URL served.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ServedLog {
    /// The host's record names no URL to read.
    NoUrl,
    /// The URL answered not-found (404).
    NotFound,
    /// The URL served this log.
    Log(String),
}

/// Where the log of `did` (a did:webvh log DID) is served: the URL a resolver
/// fetches, by the method's rule (`didwebvh_rs`).
pub fn did_log_url(did: &str) -> Result<String, String> {
    didwebvh_rs::url::WebVHURL::parse_did_url(did)
        .and_then(|u| u.get_http_url(None))
        .map(|u| u.to_string())
        .map_err(|e| format!("{did} names no log URL: {e}"))
}

/// What `url` serves, as a [`ServedLog`].
async fn served_at(url: &str) -> Result<ServedLog, AppError> {
    Ok(match fetch_public_log(url).await? {
        None => ServedLog::NotFound,
        Some(log) => ServedLog::Log(log),
    })
}

/// Fetch the log served at `url` (a did:webvh log's `did.jsonl`), as a
/// resolver does: unsigned, through the hardened foreign-fetch client under
/// the process's endpoint policy (no redirects, no proxy, finite timeouts),
/// after [`vta_sdk::http::guard_peer_endpoint`], and read only up to
/// [`SERVED_LOG_MAX_BYTES`]. `None` when nothing is served there (404).
pub async fn fetch_public_log(url: &str) -> Result<Option<String>, AppError> {
    let policy = vta_sdk::http::EndpointPolicy::process_default();
    vta_sdk::http::guard_peer_endpoint(url, policy).map_err(|e| {
        bad_gateway_error(format!(
            "the hosting service names a log URL this VTA will not fetch: {e}"
        ))
    })?;
    // A cache between this VTA and the host must not answer for it: the read
    // decides what the host serves now (#3342 re-review, L-K).
    let mut answer = vta_sdk::http::foreign_fetch_client_for(policy)
        .get(url)
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .header(reqwest::header::PRAGMA, "no-cache")
        .timeout(SERVED_LOG_TIMEOUT)
        .send()
        .await
        .map_err(|e| {
            bad_gateway_error(format!(
                "the hosting service's log at {url} did not answer: {}",
                vta_sdk::http::describe_send_failure(&e)
            ))
        })?;
    if answer.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !answer.status().is_success() {
        return Err(bad_gateway_error(format!(
            "the hosting service's log at {url} answered {}",
            answer.status()
        )));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(|e| {
        bad_gateway_error(format!("reading the hosting service's log at {url}: {e}"))
    })? {
        if bytes.len().saturating_add(chunk.len()) > SERVED_LOG_MAX_BYTES {
            return Err(bad_gateway_error(format!(
                "the hosting service's log at {url} is larger than {SERVED_LOG_MAX_BYTES} \
                 bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| bad_gateway_error(format!("the hosting service's log at {url} is not UTF-8")))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #3284 fourth review, S5: only the host refusing the request's proof
    /// reads as the key refused; a host that did not answer, or refused for
    /// standing, does not (the VTA keeps its session then).
    #[test]
    fn only_a_refused_proof_reads_as_the_key_refused() {
        assert!(refused_the_proof(&host_refusal(
            "proofInvalid",
            "not listed"
        )));
        assert!(refused_the_proof(&host_refusal(
            "did-management/did/info:proofInvalid",
            "not listed"
        )));
        assert!(refused_the_proof(&host_refusal("proofRequired", "none")));
        assert!(!refused_the_proof(&host_refusal(
            "permissionDenied",
            "no standing"
        )));
        assert!(!refused_the_proof(&host_refusal(
            "unauthorized",
            "no bearer token"
        )));
        assert!(!refused_the_proof(&AppError::Internal(
            "connection refused [proofInvalid]".into()
        )));
        assert!(!refused_the_proof(&bad_gateway_error(
            "timed out waiting for the host"
        )));
    }
    use serde_json::json;
    use trust_tasks_rs::Payload as _;

    const SERVER: &str = "did:webvh:scid:host.example";
    const VTA: &str = "did:webvh:scid:vta.example";
    const REQ: &str = "urn:uuid:11111111-1111-4111-8111-111111111111";

    /// A witness's refusal reaches the witness client with its code. An answer to
    /// another request, or to another VTA, is no answer.
    #[test]
    fn a_witness_answer_is_read_only_as_the_answer_to_this_request() {
        let reply_type = witness_sign::Response::TYPE_URI;
        let read = |reply: Value| {
            read_answer::<witness_sign::Response>(&reply, REQ, Some(VTA), reply_type)
        };
        let proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": "did:key:z6MkExample#z6MkExample",
            "proofPurpose": "assertionMethod",
            "created": "2026-12-31T11:00:00Z",
            "proofValue": "z3FXQ",
        });
        let answer = |thread: &str, recipient: &str| {
            json!({
                "type": reply_type,
                "threadId": thread,
                "issuer": SERVER,
                "recipient": recipient,
                "payload": {
                    "witnessId": "z6MkExample",
                    "versionId": "1-QmExample",
                    "proof": proof.clone(),
                },
            })
        };
        assert!(matches!(read(answer(REQ, VTA)), Ok(Answer::Done(_))));
        assert!(read(answer("urn:uuid:another", VTA)).is_err());
        assert!(read(answer(REQ, "did:web:another.example")).is_err());

        let refused = read(json!({
            "type": format!("{TRUST_TASK_ERROR_PREFIX}0.7"),
            "threadId": REQ,
            "payload": { "code": "webvh/witness/sign:notListed", "message": "not in force" },
        }));
        let Ok(Answer::Refused { code, message }) = refused else {
            panic!("a refusal");
        };
        assert_eq!(code, "webvh/witness/sign:notListed");
        assert_eq!(message, "not in force");
    }

    /// A slot already deleted is where a delete wanted it: `Gone`, which a
    /// context deletion counts as the host copy removed — not a `Conflict`,
    /// which it would report as a copy the host refused to remove.
    #[test]
    fn an_already_deleted_slot_is_gone_not_a_conflict() {
        assert!(matches!(
            host_refusal("did-management/did/delete:alreadyDeleted", "slot deleted"),
            AppError::Gone(_)
        ));
        assert!(matches!(
            host_refusal("did-management/did/register:pathTaken", "taken"),
            AppError::Conflict(_)
        ));
    }

    fn record(mnemonic: &str) -> Value {
        json!({
            "mnemonic": mnemonic,
            "owner": VTA,
            "didUrl": "https://host.example/bob/did.jsonl",
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
            "versionCount": 0,
        })
    }

    fn reply(type_uri: &str, payload: Value) -> Value {
        json!({
            "id": "urn:uuid:22222222-2222-4222-8222-222222222222",
            "threadId": REQ,
            "type": type_uri,
            "issuer": SERVER,
            "recipient": VTA,
            "issuedAt": "2026-01-01T00:00:00Z",
            "payload": payload,
        })
    }

    type CheckName = dm::did::check_name::v0_1::Response;
    const CHECK_NAME_RESPONSE: &str =
        "https://trusttasks.org/spec/did-management/did/check-name/0.1#response";

    #[test]
    fn a_request_is_built_from_the_generated_payload() {
        let request: dm::did::check_name::v0_1::Payload =
            payload("did/check-name", json!({ "reserve": true })).unwrap();
        let body = serde_json::to_value(&request).unwrap();
        // Auto-assign omits `path`: an empty one is refused by the host.
        assert!(body.get("path").is_none(), "{body}");
        let doc = build_request_document(
            dm::did::check_name::v0_1::Payload::TYPE_URI,
            VTA,
            SERVER,
            body,
        );
        assert_eq!(
            doc["type"],
            "https://trusttasks.org/spec/did-management/did/check-name/0.1"
        );
        assert_eq!(doc["issuer"], VTA);
        assert_eq!(doc["recipient"], SERVER);
        assert!(doc["id"].as_str().unwrap().starts_with("urn:uuid:"));
    }

    /// A member the schema does not declare cannot be sent — the old client
    /// sent `didLog` where `agent-name/update` names `didData`.
    #[test]
    fn a_member_the_schema_does_not_declare_is_refused_before_signing() {
        let err = payload::<dm::agent_name::update::v0_1::Payload>(
            "agent-name/update",
            json!({ "mnemonic": "bob", "name": "alice", "state": "active", "didLog": "{}" }),
        )
        .expect_err("didLog is not a member of agent-name/update");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    #[test]
    fn a_webs_register_body_names_its_method_and_carries_the_stream() {
        let stream = "-_AAACAA-FA50OKERICAACAAXicp";
        let request = register_payload(
            "dids/EAID",
            HostedMethod::Webs,
            stream,
            false,
            Some("host.example"),
        )
        .unwrap();
        let body = serde_json::to_value(&request).unwrap();
        assert_eq!(body["method"], "webs");
        assert_eq!(body["path"], "dids/EAID");
        assert_eq!(body["didData"], stream);
        assert_eq!(body["force"], false);
        assert_eq!(body["domain"], "host.example");
        let webvh = register_payload("bob", HostedMethod::Webvh, "{}", true, None).unwrap();
        let body = serde_json::to_value(&webvh).unwrap();
        assert_eq!(body["method"], "webvh");
        assert!(body.get("domain").is_none());
    }

    #[test]
    fn a_register_body_names_the_webvh_method() {
        let request: dm::did::register::v0_1::Payload = payload(
            "did/register",
            json!({ "path": "bob", "method": "webvh", "didData": "{}", "force": false, "domain": "host.example" }),
        )
        .unwrap();
        let body = serde_json::to_value(&request).unwrap();
        assert_eq!(body["method"], "webvh");
        assert_eq!(body["didData"], "{}");
        assert_eq!(body["force"], false);
        assert_eq!(body["domain"], "host.example");
    }

    #[test]
    fn a_reserved_slot_projects_its_record() {
        let r: CheckName = read_reply(
            &reply(
                CHECK_NAME_RESPONSE,
                json!({ "available": true, "reserved": true, "record": record("bob") }),
            ),
            REQ,
            Some(VTA),
            CHECK_NAME_RESPONSE,
        )
        .unwrap();
        let slot = project_check_name(r).unwrap();
        assert_eq!(slot.mnemonic, "bob");
        assert_eq!(slot.did_url, "https://host.example/bob/did.jsonl");
    }

    #[test]
    fn a_taken_path_is_a_conflict_and_an_unreserved_free_one_a_bad_gateway() {
        let taken: CheckName =
            serde_json::from_value(json!({ "available": false, "reserved": false })).unwrap();
        assert!(matches!(
            project_check_name(taken),
            Err(AppError::Conflict(_))
        ));
        let anomaly: CheckName =
            serde_json::from_value(json!({ "available": true, "reserved": false })).unwrap();
        let err = project_check_name(anomaly).unwrap_err();
        assert!(!matches!(err, AppError::Conflict(_)), "{err:?}");
    }

    #[test]
    fn a_refusal_maps_by_its_code() {
        let cases = [
            ("did-management/did/register:pathTaken", "409"),
            ("did-management/agent-name/update:nameReserved", "409"),
            ("did-management/did/delete:notOwner", "403"),
            ("permissionDenied", "403"),
            ("did-management/agent-name/list:notFound", "404"),
            ("did-management:unknownDomain", "400"),
            ("did-management/did/register:invalidLog", "400"),
            ("malformedRequest", "502"),
            ("proofInvalid", "502"),
        ];
        for (code, status) in cases {
            let err = read_reply::<CheckName>(
                &reply(
                    "https://trusttasks.org/spec/trust-task-error/0.5",
                    json!({ "code": code, "message": "no" }),
                ),
                REQ,
                Some(VTA),
                CHECK_NAME_RESPONSE,
            )
            .expect_err("a refusal is an error");
            let got = match err {
                AppError::Conflict(_) => "409",
                AppError::Forbidden(_) => "403",
                AppError::NotFound(_) => "404",
                AppError::Validation(_) => "400",
                _ => "502",
            };
            assert_eq!(got, status, "{code}");
        }
    }

    /// The old `did/problem-report/0.1` reply is not read any more: it is not
    /// the response type asked for, so it is refused as a contract break.
    #[test]
    fn a_problem_report_is_not_an_answer() {
        let err = read_reply::<CheckName>(
            &reply(
                "https://trusttasks.org/spec/did-management/did/problem-report/0.1",
                json!({ "code": "e.p.did.path-unavailable", "comment": "taken" }),
            ),
            REQ,
            Some(VTA),
            CHECK_NAME_RESPONSE,
        )
        .unwrap_err();
        assert!(
            format!("{err:?}").contains("unexpected response document type"),
            "{err:?}"
        );
    }

    #[test]
    fn a_reply_to_another_request_is_refused() {
        let mut r = reply(
            CHECK_NAME_RESPONSE,
            json!({ "available": true, "reserved": true, "record": record("bob") }),
        );
        r["threadId"] = json!("urn:uuid:someone-elses");
        let err = read_reply::<CheckName>(&r, REQ, Some(VTA), CHECK_NAME_RESPONSE).unwrap_err();
        assert!(format!("{err:?}").contains("different request"), "{err:?}");
        // A refusal must thread too: an unrelated error cannot fail this call.
        let mut e = reply(
            "https://trusttasks.org/spec/trust-task-error/0.5",
            json!({ "code": "notFound", "message": "no" }),
        );
        e.as_object_mut().unwrap().remove("threadId");
        let err = read_reply::<CheckName>(&e, REQ, Some(VTA), CHECK_NAME_RESPONSE).unwrap_err();
        assert!(!matches!(err, AppError::NotFound(_)), "{err:?}");
    }

    #[test]
    fn a_reply_addressed_to_someone_else_is_refused() {
        let mut r = reply(
            CHECK_NAME_RESPONSE,
            json!({ "available": true, "reserved": true, "record": record("bob") }),
        );
        r["recipient"] = json!("did:key:z6MkOther");
        let err = read_reply::<CheckName>(&r, REQ, Some(VTA), CHECK_NAME_RESPONSE).unwrap_err();
        assert!(format!("{err:?}").contains("addressed"), "{err:?}");
    }

    #[test]
    fn a_response_of_another_type_or_shape_is_refused() {
        let other = reply(
            "https://trusttasks.org/spec/did-management/did/delete/0.1#response",
            json!({ "record": record("bob") }),
        );
        assert!(read_reply::<CheckName>(&other, REQ, Some(VTA), CHECK_NAME_RESPONSE).is_err());
        // An undeclared member is refused: the response schema is closed.
        let extra = reply(
            CHECK_NAME_RESPONSE,
            json!({ "available": true, "reserved": false, "dids": [] }),
        );
        let err = read_reply::<CheckName>(&extra, REQ, Some(VTA), CHECK_NAME_RESPONSE).unwrap_err();
        assert!(format!("{err:?}").contains("schema"), "{err:?}");
    }

    const LIST: &str = "https://trusttasks.org/spec/did-management/did/list/0.2#response";

    fn list_page(mnemonics: &[&str], next: Option<&str>) -> dm::did::list::v0_2::Response {
        let records: Vec<Value> = mnemonics.iter().map(|m| record(m)).collect();
        let mut body = json!({ "records": records });
        if let Some(n) = next {
            body["nextCursor"] = json!(n);
        }
        read_reply(&reply(LIST, body), REQ, Some(VTA), LIST).expect("a did/list page")
    }

    /// The `did/list` response is `{records, nextCursor?}`; the old `{dids}`
    /// shape is refused.
    #[test]
    fn a_did_list_reads_records_not_dids() {
        let ok = list_page(&["bob"], None);
        assert_eq!(ok.records[0].mnemonic, "bob");
        assert!(
            read_reply::<dm::did::list::v0_2::Response>(
                &reply(LIST, json!({ "dids": [record("bob")] })),
                REQ,
                Some(VTA),
                LIST,
            )
            .is_err()
        );
    }

    #[test]
    fn a_did_listing_is_read_until_it_stops_offering_a_cursor() {
        let mut out = Vec::new();
        assert_eq!(
            accumulate_did_page(&mut out, list_page(&["a", "b"], Some("c1"))).unwrap(),
            Some("c1".to_string())
        );
        assert_eq!(
            accumulate_did_page(&mut out, list_page(&["c"], None)).unwrap(),
            None
        );
        let slots: Vec<_> = out.iter().map(|e| e.mnemonic.as_str()).collect();
        assert_eq!(slots, ["a", "b", "c"]);
        // An empty host is complete at once.
        assert!(
            accumulate_did_page(&mut Vec::new(), list_page(&[], None))
                .unwrap()
                .is_none()
        );
    }

    /// A page that promises more but returned nothing, or a slot listed twice,
    /// is refused, never passed off as complete: the reconcile would name the
    /// missing DIDs as orphans.
    #[test]
    fn a_listing_that_cannot_be_trusted_is_refused() {
        let mut out = Vec::new();
        assert!(accumulate_did_page(&mut out, list_page(&["a"], Some("c1"))).is_ok());
        assert!(accumulate_did_page(&mut out, list_page(&[], Some("c2"))).is_err());
        // Overlapping pages still hide a slot.
        let mut out = Vec::new();
        assert!(accumulate_did_page(&mut out, list_page(&["a", "b"], Some("c1"))).is_ok());
        assert!(accumulate_did_page(&mut out, list_page(&["b"], None)).is_err());
    }

    /// What goes on the wire is signed by the VTA's operational key.
    #[tokio::test]
    async fn the_document_is_signed_with_the_operational_key() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let mut doc = build_request_document(
            dm::did::check_name::v0_1::Payload::TYPE_URI,
            &vta_did,
            SERVER,
            json!({ "reserve": true }),
        );
        assert!(state.didcomm_bridge.sign_outbound_request(&mut doc).await);
        assert_eq!(doc["proof"]["proofPurpose"], "authentication", "{doc}");
        let typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc).unwrap();
        let signer =
            vti_common::auth::verify_trust_task_proof_with(&typed, &state.trust_task_vm_resolver())
                .await
                .expect("the proof verifies");
        assert_eq!(signer.split('#').next(), Some(vta_did.as_str()));
    }

    #[tokio::test]
    async fn a_bridge_without_a_signer_signs_nothing() {
        let bridge = DIDCommBridge::placeholder();
        let mut doc = build_request_document(
            dm::did::check_name::v0_1::Payload::TYPE_URI,
            VTA,
            SERVER,
            json!({}),
        );
        assert!(!bridge.sign_outbound_request(&mut doc).await);
        assert!(doc.get("proof").is_none());
    }
}
