//! The client: grant handles, the token behind each, and every operation under
//! one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, OnceCell};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::HolderKey;

use crate::config::HcpConfig;
use crate::error::{EndReason, HcpError, Operation, RefusalDetail};
use crate::grants::{GrantRecord, GrantStore};
use crate::observe::HcpEvent;
use crate::token::{Token, scrub, scrub_text};
use crate::uris::{
    ENTRIES_CREATE, ENTRIES_GET, ENTRIES_REVISE, ENTRIES_WITHDRAW, FETCH_REQUEST, GRANTS_READ_OWN,
    GRANTS_RELINQUISH, ISSUED, QUERY, RENEW, REQUEST, REVOKED, SHARES_REPORT,
};
use crate::wire::HcpWire;

/// Every `trust-task-error` version; the next step is read by
/// [`vta_sdk::next_step::NextStep`], the reader `vta-sdk`'s own clients use.
const ERROR: &str = vta_sdk::inbound::TRUST_TASK_ERROR_PREFIX;
/// `retryAfter` when a next step names none.
const DEFAULT_RETRY_AFTER_SECS: u64 = 30;
/// A persistent grant's token is renewed when it has less than this left, so a
/// query never leaves with a token about to lapse.
const RENEW_MARGIN: Duration = Duration::from_secs(60);
/// The wait after a first refusal that does not end a handle. It doubles with
/// each further one in a row, up to [`PUT_OFF_LONGEST`].
const PUT_OFF_FIRST: Duration = Duration::from_secs(1);
const PUT_OFF_LONGEST: Duration = Duration::from_secs(5 * 60);
/// The longest wait taken from a refusal's `retryAfter`: a longer one would
/// shut the grant out.
const RETRY_AFTER_LONGEST: Duration = Duration::from_secs(60 * 60);
/// How long the notice listener waits for one push before checking whether it
/// should stop.
const LISTEN_SECS: u64 = 20;

// ─── What a host sees ─────────────────────────────────────────────────────

/// Where a grant handle stands. Never carries its token.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum GrantStatus {
    /// Held while the person decides; may be resubmitted after `retry_after`.
    Pending {
        /// The handle.
        handle: String,
        /// The request's thread, which every resubmission carries.
        thread_id: String,
        /// How long before it may be resubmitted.
        retry_after: Duration,
    },
    /// A one-scan offer ([`HcpClient::offer_by_code`]): waiting for the
    /// person's VTA to fetch the request (`fetched: false`), then, once it is
    /// handed over, for the grant to be pushed. Nothing is resubmitted.
    Offered {
        /// The handle.
        handle: String,
        /// The thread the request is handed over on.
        thread_id: String,
        /// Whether the VTA has fetched the request.
        fetched: bool,
        /// When the code stops working, in seconds since the epoch. After a
        /// fetch it no longer matters: the grant is pushed whenever the person
        /// approves.
        code_expires_at: i64,
    },
    /// Approved: the grant is held.
    Granted(GrantInfo),
    /// Over: refused, declined, revoked or relinquished. Its token is gone.
    Ended {
        /// The handle.
        handle: String,
        /// The grant's id, when one was issued.
        grant_id: Option<String>,
        /// Why.
        reason: EndReason,
    },
}

impl GrantStatus {
    /// The handle.
    pub fn handle(&self) -> &str {
        match self {
            Self::Pending { handle, .. }
            | Self::Offered { handle, .. }
            | Self::Ended { handle, .. } => handle,
            Self::Granted(info) => &info.handle,
        }
    }
}

/// A grant this client holds, as the VTA described it: what a host needs to
/// bind it to its own records (the grant's id and the request's thread) and to
/// choose a grant for a query ([`GrantInfo::covers`]). Never its token.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct GrantInfo {
    /// The handle.
    pub handle: String,
    /// The thread the request was made on.
    pub thread_id: String,
    /// The grant as the VTA answered it (`hcp/grants/request`'s `grant`).
    pub grant: Value,
    /// The person elected persistence: the token is renewed when it runs out.
    pub persistent: bool,
    /// When the current token runs out (RFC 3339).
    pub token_expires_at: String,
    /// Whether the host has recorded that the visitor confirmed what arrived
    /// ([`HcpClient::confirm_grant`]). Kept across a restart with the grant.
    pub confirmed: bool,
}

impl GrantInfo {
    /// The grant's id.
    pub fn grant_id(&self) -> Option<&str> {
        self.grant.get("grantId").and_then(Value::as_str)
    }

    /// Whether the token has run out with no renewal to come: a temporary
    /// grant past its `tokenExpiresAt`, or one whose `tokenExpiresAt` is
    /// missing or unreadable (every grant response carries it, so a token with
    /// no readable end is not presented). A persistent grant's token is
    /// renewed on its next use, so it never counts as expired.
    pub fn token_expired(&self) -> bool {
        !self.persistent && instant_passed(&self.token_expires_at)
    }

    /// Whether one of the grant's access details permits `action` on every one
    /// of `categories` for the purpose `purpose`. Exact matches only: the VTA
    /// is the authority, and a query it refuses is refused there.
    pub fn covers(&self, action: &str, categories: &[&str], purpose: &str) -> bool {
        let strs = |v: &Value, key: &str| -> Vec<String> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        self.grant
            .get("access")
            .and_then(Value::as_array)
            .is_some_and(|access| {
                access.iter().any(|detail| {
                    let actions = strs(detail, "actions");
                    let granted = strs(detail, "categories");
                    let purposes = detail.get("purposes").and_then(Value::as_array);
                    actions.iter().any(|a| a == action)
                        && categories.iter().all(|c| granted.iter().any(|g| g == c))
                        && purposes.is_some_and(|ps| {
                            ps.iter()
                                .any(|p| p.get("code").and_then(Value::as_str) == Some(purpose))
                        })
                })
            })
    }
}

/// What the VTA answered under a grant, scrubbed of the token.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct Answer {
    /// The handle it was asked under.
    pub handle: String,
    /// The response payload, every `accessToken` member and every string
    /// quoting the token removed.
    pub payload: Value,
}

/// The query asked under a grant.
#[derive(Debug, Clone)]
#[non_exhaustive]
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

impl QueryArgs {
    /// Ask `query` for `purpose`.
    pub fn new(query: impl Into<String>, purpose: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            purpose: purpose.into(),
            categories: None,
            max_entries: None,
            purpose_description: None,
        }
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
    /// A one-scan offer: `payload` is handed over on `thread` to the VTA
    /// that fetches `request_id` before `expires_at` (epoch seconds), once;
    /// `handed_over` is when.
    Offered {
        thread: String,
        payload: Value,
        request_id: String,
        expires_at: i64,
        handed_over: Option<SystemTime>,
    },
    /// Approved: the grant as the VTA described it and its token.
    Granted {
        thread: String,
        grant: Value,
        token: Token,
        token_expires_at: String,
        /// The person elected persistence: the token is renewed, not lost,
        /// when it runs out.
        persistent: bool,
        /// The host recorded the visitor's confirmation.
        confirmed: bool,
        /// The VTA has answered under this grant since it was taken in. False
        /// for one restored from the store until it has: nothing is presented
        /// under it before.
        checked: bool,
    },
    /// Over. Its token is gone.
    Ended {
        grant_id: Option<String>,
        reason: EndReason,
    },
}

impl Slot {
    fn thread(&self) -> Option<&str> {
        match self {
            Self::Pending { thread, .. }
            | Self::Offered { thread, .. }
            | Self::Granted { thread, .. } => Some(thread),
            Self::Ended { .. } => None,
        }
    }
}

#[derive(Default)]
struct State {
    slots: HashMap<String, Slot>,
    /// Every thread a request has gone out on, ended or not. A thread is
    /// reserved here, under the lock, before its request is sent, so two
    /// calls cannot share one and an ended thread is never used again.
    threads: std::collections::HashSet<String>,
    /// The grants a verified notice revoked. A grant answer naming one, even
    /// one that arrives after the notice, is refused and its token never used.
    revoked: std::collections::HashSet<String>,
    /// The handles whose renewal, check or held request the VTA refused only
    /// for now, until it answers one.
    put_off: HashMap<String, PutOff>,
}

/// A refusal that says nothing about the grant: the VTA is not asked again
/// before `until`, and calls that need it fail with the same refusal.
struct PutOff {
    until: Instant,
    /// Refusals in a row.
    times: u32,
    operation: Operation,
    code: String,
    message: String,
}

impl PutOff {
    fn error(&self, handle: &str) -> HcpError {
        HcpError::PutOff {
            handle: handle.to_string(),
            operation: self.operation,
            code: self.code.clone(),
            message: self.message.clone(),
            retry_after: self.until.saturating_duration_since(Instant::now()),
        }
    }
}

impl State {
    /// Note a refusal that does not end `handle`, and answer the error for
    /// this call. A handle that ended meanwhile stays ended.
    fn put_off(
        &mut self,
        handle: &str,
        operation: Operation,
        refusal: &Refusal,
        token: Option<&str>,
    ) -> HcpError {
        if let Some(Slot::Ended { reason, .. }) = self.slots.get(handle) {
            return HcpError::GrantEnded {
                handle: handle.to_string(),
                reason: reason.clone(),
            };
        }
        let times = self
            .put_off
            .get(handle)
            .map_or(1, |p| p.times.saturating_add(1));
        let wait = match refusal.detail.retry_after {
            Some(asked) => asked.min(RETRY_AFTER_LONGEST),
            None => PUT_OFF_FIRST
                .saturating_mul(1 << (times - 1).min(16))
                .min(PUT_OFF_LONGEST),
        };
        let put_off = PutOff {
            until: Instant::now() + wait,
            times,
            operation,
            code: refusal.code.clone(),
            message: scrub_text(&refusal.message, token),
        };
        let error = put_off.error(handle);
        self.put_off.insert(handle.to_string(), put_off);
        error
    }

    /// Fail, without asking the VTA, while it has put `handle` off.
    fn not_put_off(&self, handle: &str) -> Result<(), HcpError> {
        match self.put_off.get(handle) {
            Some(p) if Instant::now() < p.until => Err(p.error(handle)),
            _ => Ok(()),
        }
    }
}

/// What the VTA answered.
enum Reply {
    /// The request is held: try again after this many seconds.
    Held { retry_after: u64 },
    /// A `#response`: its payload.
    Response(Value),
    /// A `trust-task-error`.
    Refused(Refusal),
}

/// A `trust-task-error`, as far as this client reads it.
struct Refusal {
    code: String,
    message: String,
    /// The VTA marked it `retryable: true`.
    retryable: bool,
    /// What a caller is told beyond the code and message.
    detail: RefusalDetail,
}

impl Refusal {
    fn read(payload: &Value) -> Self {
        let text = |name| payload.get(name).and_then(Value::as_str);
        let code = text("code").unwrap_or("unknown").to_string();
        let detail = refusal_detail(&code, payload);
        Self {
            message: text("message").unwrap_or("").to_string(),
            retryable: payload.get("retryable").and_then(Value::as_bool) == Some(true),
            detail,
            code,
        }
    }

    /// Whether a refusal of a renewal, or of the check of a restored grant, is
    /// final: the grant is revoked, has run out, or is none of this client's
    /// (`hcp/grants/renew`, "Errors"). Every other one, a code this client does
    /// not know among them, is about this attempt only.
    fn is_final(&self) -> bool {
        match code_name(&self.code) {
            "invalidToken" | "grantExpired" | "renewalLapsed" => true,
            "permissionDenied" => !self.retryable,
            name => name.to_ascii_lowercase().contains("revoked"),
        }
    }

    /// Whether a refusal of a held request asked again leaves it held: the VTA
    /// could not answer (`unavailable`, `internalError`, `indeterminate`: the
    /// framework's codes for a failure on its own side), or says to ask again.
    /// Every other one ends it, a code this client does not know among them:
    /// no grant exists yet, and a request that can never succeed must not look
    /// open for good.
    fn keeps_a_held_request(&self) -> bool {
        self.retryable
            || matches!(
                code_name(&self.code),
                "unavailable" | "internalError" | "indeterminate"
            )
    }
}

/// The token to present under a handle, and the grant it is for.
struct Presented {
    token: Token,
    grant_id: Option<String>,
}

// ─── The client ───────────────────────────────────────────────────────────

/// The HCP Context Client. One per identity per process: the mediator permits
/// one socket per DID, so two clients for one identity duel.
pub struct HcpClient {
    did: String,
    vta_did: String,
    key: HolderKey,
    config: HcpConfig,
    wire: OnceCell<Arc<dyn HcpWire>>,
    resolver: OnceCell<TrustTaskVmResolver>,
    state: Mutex<State>,
    stopping: AtomicBool,
    /// Woken when a pushed grant is taken, or a one-scan handle ends.
    pushed: tokio::sync::Notify,
}

impl HcpClient {
    /// A client that connects on first use (or on [`connect`](Self::connect)).
    pub fn new(config: HcpConfig) -> Result<Arc<Self>, HcpError> {
        let key = config.client.holder_key()?;
        Ok(Arc::new(Self {
            did: config.client.did().to_string(),
            vta_did: config.vta_did.clone(),
            key,
            config,
            wire: OnceCell::new(),
            resolver: OnceCell::new(),
            state: Mutex::default(),
            stopping: AtomicBool::new(false),
            pushed: tokio::sync::Notify::new(),
        }))
    }

    /// A client on a wire that is already open, for tests of a host built on
    /// this crate. Notices are verified with a `did:key`-only resolver.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_wire(config: HcpConfig, wire: Arc<dyn HcpWire>) -> Result<Arc<Self>, HcpError> {
        let key = config.client.holder_key()?;
        Ok(Arc::new(Self {
            did: config.client.did().to_string(),
            vta_did: config.vta_did.clone(),
            key,
            config,
            wire: OnceCell::new_with(Some(wire)),
            resolver: OnceCell::new_with(Some(TrustTaskVmResolver::did_key_only())),
            state: Mutex::default(),
            stopping: AtomicBool::new(false),
            pushed: tokio::sync::Notify::new(),
        }))
    }

    /// A client on a wire the open one-scan offer already opened and is
    /// reading ([`crate::open_scan`]): the VTA is the one that fetched, the
    /// listener is the offer's, and `resolver` is the one that checked the fetch.
    pub(crate) fn with_open_wire(
        config: HcpConfig,
        wire: Arc<dyn HcpWire>,
        resolver: TrustTaskVmResolver,
    ) -> Result<Arc<Self>, HcpError> {
        let key = config.client.holder_key()?;
        Ok(Arc::new(Self {
            did: config.client.did().to_string(),
            vta_did: config.vta_did.clone(),
            key,
            config,
            wire: OnceCell::new_with(Some(wire)),
            resolver: OnceCell::new_with(Some(resolver)),
            state: Mutex::default(),
            stopping: AtomicBool::new(false),
            pushed: tokio::sync::Notify::new(),
        }))
    }

    /// Let a held request be resubmitted now, whatever its `retryAfter`, and
    /// end the wait of [`HcpError::PutOff`], for tests that cannot wait it out.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn ready_now(&self, handle: &str) {
        let mut state = self.state.lock().await;
        if let Some(Slot::Pending { retry_at, .. }) = state.slots.get_mut(handle) {
            *retry_at = Instant::now();
        }
        if let Some(put_off) = state.put_off.get_mut(handle) {
            put_off.until = Instant::now();
        }
    }

    /// The client's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The VTA's DID.
    pub fn vta_did(&self) -> &str {
        &self.vta_did
    }

    /// The transport the documents go over (`tsp`, `didcomm`), once connected.
    pub fn transport(&self) -> Option<&'static str> {
        self.wire.get().map(|w| w.transport())
    }

    /// Connect now rather than on first use, and start listening for the
    /// notices the VTA pushes. Idempotent.
    pub async fn connect(self: &Arc<Self>) -> Result<(), HcpError> {
        self.wire().await.map(drop)
    }

    /// Close the connection and stop listening for notices.
    pub async fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(wire) = self.wire.get() {
            wire.shutdown().await;
        }
    }

    fn emit(&self, event: HcpEvent) {
        if let Some(observer) = &self.config.observer {
            observer.on_event(&event);
        }
    }

    /// The open wire, connecting (and starting the notice listener) on first use.
    async fn wire(self: &Arc<Self>) -> Result<Arc<dyn HcpWire>, HcpError> {
        let wire = self
            .wire
            .get_or_try_init(|| async {
                let wire = self.config.connect().await?;
                spawn_notice_listener(Arc::downgrade(self), wire.clone());
                Ok::<_, vta_sdk::error::VtaError>(wire)
            })
            .await
            .map_err(HcpError::Connect)?;
        Ok(wire.clone())
    }

    /// The resolver the VTA's proofs are checked with. One that cannot be built
    /// is tried again by the next call; until then only a DID that carries its
    /// own keys is checked.
    async fn resolver(&self) -> TrustTaskVmResolver {
        self.resolver
            .get_or_try_init(|| async {
                // The host's resolver when it gave one, as for the VTA's own
                // document; the environment's otherwise.
                match &self.config.resolver {
                    Some(r) => Ok(TrustTaskVmResolver::new(r.clone())),
                    None => vta_sdk::resolver::shared_did_resolver_from_env()
                        .await
                        .map(TrustTaskVmResolver::new),
                }
            })
            .await
            .cloned()
            .unwrap_or_else(|_| TrustTaskVmResolver::did_key_only())
    }

    /// A signed `type_uri` document from this client to the VTA.
    async fn document(
        &self,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
    ) -> Result<Value, HcpError> {
        self.sign(self.unsigned(type_uri, payload, thread)).await
    }

    /// An unsigned `type_uri` document from this client to the VTA.
    fn unsigned(&self, type_uri: &str, payload: Value, thread: Option<&str>) -> Value {
        let mut doc = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": self.did,
            "recipient": self.vta_did,
            "issuedAt": crate::one_scan::rfc3339_secs(affinidi_time::now()),
            "payload": payload,
        });
        if let Some(thread) = thread {
            doc["threadId"] = json!(thread);
        }
        doc
    }

    /// `doc`, signed by this client.
    async fn sign(&self, doc: Value) -> Result<Value, HcpError> {
        let mut typed: trust_tasks_rs::TrustTask<Value> = serde_json::from_value(doc)
            .map_err(|e| HcpError::Internal(format!("building the document: {e}")))?;
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &self.key)
            .await
            .map_err(|e| HcpError::Internal(format!("signing the document: {e}")))?;
        serde_json::to_value(&typed)
            .map_err(|e| HcpError::Internal(format!("serialising the document: {e}")))
    }

    /// Sign and send one request; read the VTA's answer. A transport failure
    /// is returned, never resent: retry has one owner, and it is not here.
    async fn send(
        self: &Arc<Self>,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
        token: Option<&str>,
    ) -> Result<Reply, HcpError> {
        self.send_keyed(type_uri, payload, thread, token, None)
            .await
    }

    /// [`send`](Self::send), with `idempotency_key` as the document's
    /// top-level `idempotencyKey` member, which the proof covers: the VTA
    /// dedups the keyed task on it (a lost reply, asked again with the same
    /// key, is answered, not done twice). Still sent once; the caller owns the
    /// retry.
    async fn send_keyed(
        self: &Arc<Self>,
        type_uri: &str,
        payload: Value,
        thread: Option<&str>,
        token: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> Result<Reply, HcpError> {
        // The VTA answers a repeated key with the recorded answer, which names
        // the first attempt's thread. Every attempt under one key therefore
        // rides one thread, named by the key, or a replayed answer would read
        // as one that does not answer its request.
        let keyed_thread = idempotency_key.map(keyed_thread);
        let thread = thread.or(keyed_thread.as_deref());
        let mut unsigned = self.unsigned(type_uri, payload, thread);
        if let Some(key) = idempotency_key {
            unsigned["idempotencyKey"] = json!(key);
        }
        let doc = self.sign(unsigned).await?;
        // SPEC §4.9: the answer names the thread it was sent on, or this
        // document's id when it starts one.
        let expected_thread = match thread {
            Some(t) => t.to_string(),
            None => doc
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        };
        let wire = self.wire().await?;
        let reply = wire
            .exchange(doc)
            .await
            // A transport error can quote what was sent; never let it carry the token.
            .map_err(|e| HcpError::NoAnswer(scrub_text(&e.to_string(), token)))?;
        let read = self.read_reply(&reply, type_uri, &expected_thread)?;
        self.require_signed(&reply, &read, &expected_thread, token)
            .await?;
        Ok(read)
    }

    /// A reply counts only when the VTA signed it for this client: only then
    /// may it grant, hold or end anything. Any other leaves the request
    /// unanswered; what a refusal said is in the error returned. One proof that
    /// verifies is enough. When the VTA's key could not be looked up, the reply
    /// was not checked, and the error is [`HcpError::NotChecked`].
    async fn require_signed(
        &self,
        reply: &Value,
        read: &Reply,
        thread: &str,
        token: Option<&str>,
    ) -> Result<(), HcpError> {
        let why = match reply.get("recipient") {
            Some(named) if !named.is_null() && named.as_str() != Some(self.did.as_str()) => {
                "it names another recipient".to_string()
            }
            _ => match vta_sdk::trust_task_proof::verify_trust_task_issuer(
                reply,
                &self.resolver().await,
            )
            .await
            {
                Ok(signer) if signer == self.vta_did => return Ok(()),
                Ok(signer) => format!("it is signed by {signer}"),
                Err(vta_sdk::trust_task_proof::DiProofError::ResolverFailed(e)) => {
                    tracing::warn!(
                        error = %e,
                        "hcp client: the VTA's key could not be looked up, so its reply was not checked"
                    );
                    return Err(HcpError::NotChecked {
                        thread_id: thread.to_string(),
                    });
                }
                Err(e) => e.to_string(),
            },
        };
        tracing::warn!(
            error = %why,
            "hcp client: a reply the VTA did not sign for this client changes nothing"
        );
        let what = match read {
            Reply::Refused(refused) => {
                format!("a refusal ({}: {})", refused.code, refused.message)
            }
            Reply::Held { .. } | Reply::Response(_) => "a reply".to_string(),
        };
        Err(HcpError::UnexpectedReply(scrub_text(
            &format!(
                "{what} came without the VTA's own proof for this client, so the request counts \
                 as unanswered"
            ),
            token,
        )))
    }

    /// Classify a reply to a request of `request_type`: held, answered or
    /// refused. A reply from anyone but the VTA is not one.
    ///
    /// A next step is read by `vta-sdk`'s [`NextStep`](vta_sdk::next_step::NextStep):
    /// `retryAfter` only from the `expects` entry naming this request and only
    /// within the hint's definition (1–3600 seconds), and a next step that does
    /// not ask for this request to be resubmitted is not a hold to follow.
    fn read_reply(
        &self,
        reply: &Value,
        request_type: &str,
        expected_thread: &str,
    ) -> Result<Reply, HcpError> {
        // The issuer, thread and type are checked here as well, for
        // consistency: they are claims in the document, not proof of who sent
        // it. The sender binding itself is the transport's — on the TSP leg the
        // SDK matches a reply only from the peer the request went to (vta-sdk
        // #3081).
        match reply.get("issuer").and_then(Value::as_str) {
            Some(issuer) if issuer == self.vta_did => {}
            Some(issuer) => {
                return Err(HcpError::UnexpectedReply(format!(
                    "a reply came from {issuer}, not the VTA"
                )));
            }
            None => {
                return Err(HcpError::UnexpectedReply(
                    "a reply named no issuer".to_string(),
                ));
            }
        }
        if expected_thread.is_empty()
            || reply.get("threadId").and_then(Value::as_str) != Some(expected_thread)
        {
            return Err(HcpError::UnexpectedReply(
                "a reply did not answer the request's thread".to_string(),
            ));
        }
        let typ = reply.get("type").and_then(Value::as_str).unwrap_or("");
        let response_type = format!("{request_type}#response");
        if typ != response_type
            && !typ.starts_with(ERROR)
            && !vta_sdk::next_step::NextStep::is_next_step(reply)
        {
            return Err(HcpError::UnexpectedReply(format!(
                "the VTA answered with an unexpected document type `{typ}`"
            )));
        }
        let payload = reply.get("payload").cloned().unwrap_or(Value::Null);
        if let Some(step) = vta_sdk::next_step::NextStep::from_document(reply, request_type) {
            if !step.asks_resubmission_of(request_type) {
                return Err(HcpError::UnexpectedReply(format!(
                    "the VTA answered with a next step this client cannot follow: {step}"
                )));
            }
            let retry_after = step
                .retry_after
                .map_or(DEFAULT_RETRY_AFTER_SECS, |d| d.as_secs());
            return Ok(Reply::Held { retry_after });
        }
        if typ == response_type {
            return Ok(Reply::Response(payload));
        }
        if typ.starts_with(ERROR) {
            return Ok(Reply::Refused(Refusal::read(&payload)));
        }
        Err(HcpError::UnexpectedReply(format!(
            "the VTA answered with an unexpected document type `{typ}`"
        )))
    }

    // ─── Asking for a grant ───────────────────────────────────────────────

    /// Ask the person, through their VTA, for access (`hcp/grants/request`),
    /// on a new thread.
    ///
    /// `payload` is the request as the specification defines it (`access`,
    /// optionally `expiresIn`, `grantType`, `requestingParty`,
    /// `subjectHint`). It never carries a token. The first answer is usually
    /// [`GrantStatus::Pending`]: the person decides on their own device.
    pub async fn request_access(self: &Arc<Self>, payload: Value) -> Result<GrantStatus, HcpError> {
        let thread = format!("urn:uuid:{}", uuid::Uuid::new_v4());
        self.request_access_on(payload, thread).await
    }

    /// [`request_access`](Self::request_access) asking for a persistent
    /// grant (`grantType: persistent`, design note §3.5, step 14).
    ///
    /// Asking is not getting: the person's VTA offers the choice only after
    /// they approve, and the grant is persistent only if they elect it
    /// (`hcp/grants/elect`). One not elected is a temporary grant, and the
    /// answer says which it is ([`GrantInfo::persistent`]). A persistent grant
    /// keeps no token in the store: this client's key renews it.
    ///
    /// # Errors
    ///
    /// [`HcpError::InvalidArguments`] when `payload` already names another
    /// `grantType`.
    pub async fn request_access_persistent(
        self: &Arc<Self>,
        payload: Value,
    ) -> Result<GrantStatus, HcpError> {
        self.request_access(asking_persistence(payload)?).await
    }

    /// [`request_access_persistent`](Self::request_access_persistent) on a
    /// thread the host chose ([`request_access_on`](Self::request_access_on)).
    pub async fn request_access_persistent_on(
        self: &Arc<Self>,
        payload: Value,
        thread_id: impl Into<String>,
    ) -> Result<GrantStatus, HcpError> {
        self.request_access_on(asking_persistence(payload)?, thread_id)
            .await
    }

    /// [`request_access`](Self::request_access) on a thread the host chose
    /// — one it showed the person (in a link, or as the input of a code they
    /// confirm on their device) before the request went. The VTA matches a
    /// resubmission on the thread, so it must not carry another request.
    pub async fn request_access_on(
        self: &Arc<Self>,
        payload: Value,
        thread_id: impl Into<String>,
    ) -> Result<GrantStatus, HcpError> {
        let thread = thread_id.into();
        check_request(&payload)?;
        if thread.trim().is_empty() {
            return Err(HcpError::InvalidArguments("the thread id is empty".into()));
        }
        if thread.chars().any(char::is_control) {
            return Err(HcpError::InvalidArguments(
                "the thread id has a control character".into(),
            ));
        }
        {
            let mut state = self.state.lock().await;
            if state.threads.contains(&thread)
                || state
                    .slots
                    .values()
                    .any(|s| s.thread() == Some(thread.as_str()))
            {
                return Err(HcpError::ThreadInUse { thread_id: thread });
            }
            state.threads.insert(thread.clone());
        }
        let handle = format!("hcp-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let reply = match self
            .send(REQUEST, payload.clone(), Some(&thread), None)
            .await
        {
            Ok(reply) => reply,
            Err(e) => {
                // Nothing was settled on it, so the host may send on it again.
                self.state.lock().await.threads.remove(&thread);
                return Err(e);
            }
        };
        let only_for_now = matches!(&reply, Reply::Refused(r) if r.keeps_a_held_request());
        let settled = self.settle(&handle, thread.clone(), payload, reply).await;
        if only_for_now || matches!(settled, Err(HcpError::UnexpectedReply(_))) {
            // A VTA that could not answer yet, or whose answer could not be
            // used, settled nothing: the host may send on the thread again.
            self.state.lock().await.threads.remove(&thread);
        }
        settled
    }

    /// Where a request stands. A held one is resubmitted once `retryAfter`
    /// has passed — a new document on its own thread with its own payload, as
    /// the VTA's next step asks; never before.
    ///
    /// Resubmission is not a retry: it answers a reply that arrived and asked
    /// for the request again. A transport failure is returned at once. So is a
    /// refusal that is only for now ([`HcpError::PutOff`]); the request stays
    /// held and may be asked again after the wait it names.
    pub async fn access_status(self: &Arc<Self>, handle: &str) -> Result<GrantStatus, HcpError> {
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
                        return Ok(GrantStatus::Pending {
                            handle: handle.to_string(),
                            thread_id: thread.clone(),
                            retry_after: retry_at.duration_since(now),
                        });
                    }
                    (thread.clone(), payload.clone())
                }
                Some(slot) => return Ok(describe(handle, slot)),
            }
        };
        // The lock is not held across the round trip (R1.3).
        let (thread, payload) = resubmit;
        let reply = self
            .send(REQUEST, payload.clone(), Some(&thread), None)
            .await?;
        self.settle(handle, thread, payload, reply).await
    }

    /// Follow a held request until the person decides or `max_wait` has
    /// passed: wait each next step's `retryAfter`, then resubmit
    /// ([`access_status`](Self::access_status)). Answers the grant, or
    /// [`GrantStatus::Pending`] once the next resubmission would fall past
    /// `max_wait`; a refusal or a transport failure ends the wait at once
    /// (after [`HcpError::PutOff`] the request is still held: call again).
    pub async fn wait_for_grant(
        self: &Arc<Self>,
        handle: &str,
        max_wait: Duration,
    ) -> Result<GrantStatus, HcpError> {
        // A wait too long to represent is a wait with no deadline.
        let deadline = Instant::now().checked_add(max_wait);
        loop {
            let status = self.access_status(handle).await?;
            let GrantStatus::Pending { retry_after, .. } = &status else {
                return Ok(status);
            };
            let next = Instant::now().checked_add(*retry_after);
            if let Some(deadline) = deadline
                && next.is_none_or(|next| next > deadline)
            {
                return Ok(status);
            }
            tokio::time::sleep(*retry_after).await;
        }
    }

    /// Record what the VTA answered a grant request, and say so without the token.
    async fn settle(
        &self,
        handle: &str,
        thread: String,
        payload: Value,
        reply: Reply,
    ) -> Result<GrantStatus, HcpError> {
        let mut not_kept = None;
        let (status, event) = {
            let mut state = self.state.lock().await;
            // A concurrent call may have settled this handle already; never
            // undo a grant, nor bring an ended handle back. A token in the
            // reply that is not taken is zeroed as it is dropped.
            if let Some(slot @ (Slot::Granted { .. } | Slot::Ended { .. })) =
                state.slots.get(handle)
            {
                if let Reply::Response(mut response) = reply {
                    drop(take_token(&mut response));
                }
                return match slot {
                    Slot::Ended { reason, .. } => Err(HcpError::GrantEnded {
                        handle: handle.to_string(),
                        reason: reason.clone(),
                    }),
                    _ => Ok(describe(handle, slot)),
                };
            }
            if let Reply::Refused(refused) = &reply
                && refused.keeps_a_held_request()
                && let Some(Slot::Pending { .. }) = state.slots.get(handle)
            {
                // The person may be deciding still: the request stays held.
                let error = state.put_off(handle, Operation::Request, refused, None);
                let until = state.put_off.get(handle).map(|p| p.until);
                if let (Some(Slot::Pending { retry_at, .. }), Some(until)) =
                    (state.slots.get_mut(handle), until)
                {
                    *retry_at = until;
                }
                return Err(error);
            }
            state.put_off.remove(handle);
            match reply {
                Reply::Held { retry_after } => {
                    let wait = Duration::from_secs(retry_after.clamp(1, 3600));
                    state.slots.insert(
                        handle.to_string(),
                        Slot::Pending {
                            thread: thread.clone(),
                            payload,
                            retry_at: Instant::now() + wait,
                        },
                    );
                    let event = HcpEvent::Held {
                        handle: handle.to_string(),
                        thread_id: thread.clone(),
                        retry_after: wait,
                    };
                    let status = GrantStatus::Pending {
                        handle: handle.to_string(),
                        thread_id: thread,
                        retry_after: wait,
                    };
                    (Ok(status), event)
                }
                Reply::Response(mut response) => {
                    let Some(token) = take_token(&mut response) else {
                        return Err(HcpError::UnexpectedReply(
                            "the VTA granted access but sent no access token".into(),
                        ));
                    };
                    scrub(&mut response, Some(token.expose()));
                    let grant = response.get("grant").cloned().unwrap_or(Value::Null);
                    if let Some(grant_id) = grant.get("grantId").and_then(Value::as_str)
                        && state.revoked.contains(grant_id)
                    {
                        // A grant answer that lost the race with its revocation:
                        // the token is dropped (and zeroed) here, never presented.
                        let reason = EndReason::Revoked;
                        state.slots.insert(
                            handle.to_string(),
                            Slot::Ended {
                                grant_id: Some(grant_id.to_string()),
                                reason: reason.clone(),
                            },
                        );
                        drop(state);
                        self.emit(HcpEvent::Ended {
                            handle: handle.to_string(),
                            grant_id: Some(grant_id.to_string()),
                            reason: reason.clone(),
                        });
                        return Err(HcpError::GrantEnded {
                            handle: handle.to_string(),
                            reason,
                        });
                    }
                    let slot = Slot::Granted {
                        thread,
                        persistent: is_persistent(&response, &grant),
                        grant,
                        token_expires_at: response
                            .get("tokenExpiresAt")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                        token,
                        confirmed: false,
                        checked: true,
                    };
                    // Written before the grant is reported as granted. A grant
                    // that cannot be kept still works until the client stops.
                    not_kept = self.keep(handle, &slot);
                    let status = describe(handle, &slot);
                    state.slots.insert(handle.to_string(), slot);
                    let GrantStatus::Granted(info) = &status else {
                        unreachable!("a granted slot describes as granted")
                    };
                    let event = HcpEvent::Granted {
                        handle: handle.to_string(),
                        thread_id: info.thread_id.clone(),
                        grant_id: info.grant_id().map(str::to_string),
                        persistent: info.persistent,
                        token_expires_at: info.token_expires_at.clone(),
                    };
                    (Ok(status), event)
                }
                Reply::Refused(Refusal {
                    code,
                    message,
                    detail,
                    ..
                }) => {
                    let reason = EndReason::Refused { code: code.clone() };
                    state.slots.insert(
                        handle.to_string(),
                        Slot::Ended {
                            grant_id: None,
                            reason: reason.clone(),
                        },
                    );
                    let event = HcpEvent::Ended {
                        handle: handle.to_string(),
                        grant_id: None,
                        reason,
                    };
                    (
                        Err(refusal(Operation::Request, &code, &message, detail, None)),
                        event,
                    )
                }
            }
        };
        self.emit(event);
        if let Some(event) = not_kept {
            self.emit(event);
        }
        status
    }

    // ─── Keeping grants ───────────────────────────────────────────────────

    /// Write the grant in `slot` to the store, when there is one. The event to
    /// report when it could not be written.
    fn keep(&self, handle: &str, slot: &Slot) -> Option<HcpEvent> {
        let store: &GrantStore = self.config.grant_store.as_ref()?;
        let Slot::Granted {
            thread,
            grant,
            token,
            token_expires_at,
            persistent,
            confirmed,
            ..
        } = slot
        else {
            return None;
        };
        let Some(grant_id) = grant.get("grantId").and_then(Value::as_str) else {
            return Some(HcpEvent::NotKept {
                handle: handle.to_string(),
                reason: "the grant names no grantId".into(),
            });
        };
        let record = GrantRecord {
            handle: handle.to_string(),
            vta_did: self.vta_did.clone(),
            thread_id: thread.clone(),
            grant_id: grant_id.to_string(),
            grant: grant.clone(),
            confirmed: *confirmed,
            persistent: *persistent,
            // A persistent grant's token is not kept: the key renews it.
            token: (!*persistent).then(|| token.expose().to_string()),
            token_expires_at: token_expires_at.clone(),
        };
        match store.put(&record) {
            Ok(()) => None,
            Err(e) => {
                tracing::warn!(error = %e, "hcp client: a grant was not kept for a restart");
                Some(HcpEvent::NotKept {
                    handle: handle.to_string(),
                    reason: e.to_string(),
                })
            }
        }
    }

    /// Forget the kept record of a handle that has ended.
    fn unkeep(&self, handle: &str) {
        if let Some(store) = &self.config.grant_store {
            store.remove(handle);
        }
    }

    /// Take back the grants kept by an earlier client over the same store, and
    /// check each at the VTA before it is served from.
    ///
    /// - A record that cannot be read, or that names another VTA, ends its
    ///   handle ([`EndReason::Unreadable`]); so does a temporary grant past its
    ///   end ([`EndReason::Expired`]).
    /// - Each grant that remains is read at the VTA (`hcp/grants/read-own`; a
    ///   persistent grant, which kept no token, is renewed with the client's
    ///   key instead). A revocation made while the client was down ends the
    ///   handle, as a notice would have.
    ///
    /// Answers every restored handle's status. A transport failure, or a
    /// refusal that is only for now ([`HcpError::PutOff`]), is returned as an
    /// error after the others are tried: the handles that could not be checked
    /// yet are kept but not served from, and calling this again checks them.
    /// Idempotent. With no store configured it does nothing.
    pub async fn restore_grants(self: &Arc<Self>) -> Result<Vec<GrantStatus>, HcpError> {
        let Some(store) = self.config.grant_store.as_ref() else {
            return Ok(Vec::new());
        };
        let mut events = Vec::new();
        let mut handles = Vec::new();
        {
            let mut state = self.state.lock().await;
            for (handle, record) in store.load_all() {
                if state.slots.contains_key(&handle) {
                    handles.push(handle);
                    continue;
                }
                let ended = |grant_id: Option<String>, reason: EndReason| {
                    (
                        Slot::Ended {
                            grant_id: grant_id.clone(),
                            reason: reason.clone(),
                        },
                        HcpEvent::Ended {
                            handle: handle.clone(),
                            grant_id,
                            reason,
                        },
                    )
                };
                let (slot, event) = match record {
                    Err(e) => {
                        tracing::warn!(%handle, error = %e, "hcp client: a kept grant is unreadable");
                        store.remove(&handle);
                        ended(None, EndReason::Unreadable)
                    }
                    Ok(r)
                        if grant_expired(r.grant.get("expiresAt"), r.persistent)
                            || (!r.persistent && instant_passed(&r.token_expires_at)) =>
                    {
                        store.remove(&handle);
                        ended(Some(r.grant_id), EndReason::Expired)
                    }
                    Ok(r) if state.revoked.contains(&r.grant_id) => {
                        store.remove(&handle);
                        ended(Some(r.grant_id), EndReason::Revoked)
                    }
                    Ok(r) => {
                        state.threads.insert(r.thread_id.clone());
                        state.slots.insert(
                            handle.clone(),
                            Slot::Granted {
                                thread: r.thread_id,
                                grant: r.grant,
                                token: Token::new(r.token.unwrap_or_default()),
                                // A persistent grant kept no token: with no
                                // end on record it is renewed before use.
                                token_expires_at: if r.persistent {
                                    String::new()
                                } else {
                                    r.token_expires_at
                                },
                                persistent: r.persistent,
                                confirmed: r.confirmed,
                                checked: false,
                            },
                        );
                        handles.push(handle);
                        continue;
                    }
                };
                state.slots.insert(handle.clone(), slot);
                events.push(event);
                handles.push(handle);
            }
        }
        for event in events {
            self.emit(event);
        }
        let mut first_error = None;
        for handle in &handles {
            match self.check_restored(handle).await {
                Ok(()) | Err(HcpError::GrantEnded { .. }) => {}
                Err(e) => {
                    first_error.get_or_insert(e);
                }
            }
        }
        if let Some(e) = first_error {
            return Err(e);
        }
        handles.sort();
        let state = self.state.lock().await;
        Ok(handles
            .iter()
            .filter_map(|h| state.slots.get(h).map(|slot| describe(h, slot)))
            .collect())
    }

    /// Check a restored grant at the VTA before anything is presented under
    /// it. Nothing to do for a handle that is not a restored, unchecked grant.
    async fn check_restored(self: &Arc<Self>, handle: &str) -> Result<(), HcpError> {
        match self.check_restored_inner(handle).await {
            // A refusal that ended the handle is the handle's end, as it is on
            // any later call.
            Err(_)
                if matches!(
                    self.state.lock().await.slots.get(handle),
                    Some(Slot::Ended { .. })
                ) =>
            {
                match self.state.lock().await.slots.get(handle) {
                    Some(Slot::Ended { reason, .. }) => Err(HcpError::GrantEnded {
                        handle: handle.to_string(),
                        reason: reason.clone(),
                    }),
                    _ => Ok(()),
                }
            }
            other => other,
        }
    }

    async fn check_restored_inner(self: &Arc<Self>, handle: &str) -> Result<(), HcpError> {
        enum Plan {
            Skip,
            Renew(String),
            NoGrantId,
            ReadOwn(Presented),
        }
        let plan = {
            let state = self.state.lock().await;
            match state.slots.get(handle) {
                Some(Slot::Granted {
                    checked: false,
                    grant,
                    persistent,
                    token_expires_at,
                    token,
                    ..
                }) => {
                    let grant_id = grant
                        .get("grantId")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    match grant_id {
                        // A persistent grant kept no token: its key renews it.
                        Some(id) if *persistent && runs_out_soon(token_expires_at) => {
                            Plan::Renew(id)
                        }
                        None => Plan::NoGrantId,
                        grant_id => Plan::ReadOwn(Presented {
                            token: token.duplicate(),
                            grant_id,
                        }),
                    }
                }
                _ => Plan::Skip,
            }
        };
        match plan {
            Plan::Skip => return Ok(()),
            Plan::Renew(grant_id) => {
                self.renew(handle, &grant_id).await?;
            }
            Plan::NoGrantId => {
                self.forget(handle, EndReason::Unreadable).await;
                return Err(HcpError::GrantEnded {
                    handle: handle.to_string(),
                    reason: EndReason::Unreadable,
                });
            }
            Plan::ReadOwn(presented) => {
                let token = presented.token.expose();
                self.state.lock().await.not_put_off(handle)?;
                let payload = json!({ "accessToken": token });
                let reply = self
                    .send(GRANTS_READ_OWN, payload, None, Some(token))
                    .await?;
                if let Reply::Refused(refused) = &reply {
                    if !refused.is_final() {
                        return Err(self.state.lock().await.put_off(
                            handle,
                            Operation::ReadGrant,
                            refused,
                            Some(token),
                        ));
                    }
                    let code = refused.code.clone();
                    self.forget(handle, EndReason::TokenRefused { code }).await;
                }
                self.answered(handle, &presented, Operation::ReadGrant, reply)
                    .await?;
            }
        }
        let mut state = self.state.lock().await;
        state.put_off.remove(handle);
        if let Some(slot @ Slot::Granted { .. }) = state.slots.get_mut(handle) {
            if let Slot::Granted { checked, .. } = slot {
                *checked = true;
            }
            self.keep(handle, slot);
        }
        Ok(())
    }

    /// Record that the visitor confirmed what arrived under `handle` (design
    /// note §3.2), and keep it with the grant across a restart. The host
    /// decides what an unconfirmed connection may do; the client only holds the
    /// fact.
    pub async fn confirm_grant(&self, handle: &str) -> Result<(), HcpError> {
        let mut state = self.state.lock().await;
        match state.slots.get_mut(handle) {
            Some(slot @ Slot::Granted { .. }) => {
                if let Slot::Granted { confirmed, .. } = slot {
                    *confirmed = true;
                }
                let event = self.keep(handle, slot);
                drop(state);
                if let Some(event) = event {
                    self.emit(event);
                }
                Ok(())
            }
            Some(Slot::Ended { reason, .. }) => Err(HcpError::GrantEnded {
                handle: handle.to_string(),
                reason: reason.clone(),
            }),
            Some(_) => Err(HcpError::NotGranted {
                handle: handle.to_string(),
            }),
            None => Err(unknown_handle(handle)),
        }
    }

    // ─── Under a grant ────────────────────────────────────────────────────

    /// The token to present under `handle`, renewed first when it is a
    /// persistent grant's and about to run out. The lock is not held across
    /// the renewal's round trip (R1.3).
    async fn grant_token(self: &Arc<Self>, handle: &str) -> Result<Presented, HcpError> {
        // A grant restored from the store is read at the VTA before it is
        // served from.
        self.check_restored(handle).await?;
        let (presented, renew) = {
            let mut state = self.state.lock().await;
            // A token past its end is never presented (HCP: a temporary
            // grant's token is not renewed; no grant is used at its expiresAt).
            // Both fail closed: an end that cannot be read counts as passed.
            // A persistent grant's token is renewed instead (`runs_out_soon`,
            // which fails closed the same way).
            if let Some(Slot::Granted {
                grant,
                token_expires_at,
                persistent,
                ..
            }) = state.slots.get(handle)
                && (grant_expired(grant.get("expiresAt"), *persistent)
                    || (!*persistent && instant_passed(token_expires_at)))
            {
                let grant_id = grant
                    .get("grantId")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let reason = EndReason::Expired;
                state.slots.insert(
                    handle.to_string(),
                    Slot::Ended {
                        grant_id: grant_id.clone(),
                        reason: reason.clone(),
                    },
                );
                drop(state);
                self.unkeep(handle);
                self.emit(HcpEvent::Ended {
                    handle: handle.to_string(),
                    grant_id,
                    reason: reason.clone(),
                });
                return Err(HcpError::GrantEnded {
                    handle: handle.to_string(),
                    reason,
                });
            }
            match state.slots.get(handle) {
                None => return Err(unknown_handle(handle)),
                Some(Slot::Granted {
                    token,
                    token_expires_at,
                    persistent,
                    grant,
                    ..
                }) => {
                    let grant_id = grant
                        .get("grantId")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    let renew = (*persistent && runs_out_soon(token_expires_at))
                        .then(|| grant_id.clone())
                        .flatten();
                    (
                        Presented {
                            token: token.duplicate(),
                            grant_id,
                        },
                        renew,
                    )
                }
                Some(Slot::Pending { .. } | Slot::Offered { .. }) => {
                    return Err(HcpError::NotGranted {
                        handle: handle.to_string(),
                    });
                }
                Some(Slot::Ended { reason, .. }) => {
                    return Err(HcpError::GrantEnded {
                        handle: handle.to_string(),
                        reason: reason.clone(),
                    });
                }
            }
        };
        match renew {
            Some(grant_id) => Ok(Presented {
                token: self.renew(handle, &grant_id).await?,
                grant_id: Some(grant_id),
            }),
            None => Ok(presented),
        }
    }

    /// End a granted handle now, dropping (and zeroing) its token, and say so.
    async fn forget(&self, handle: &str, reason: EndReason) {
        let grant_id = {
            let mut state = self.state.lock().await;
            state.put_off.remove(handle);
            let Some(Slot::Granted { grant, .. }) = state.slots.get(handle) else {
                return;
            };
            let grant_id = grant
                .get("grantId")
                .and_then(Value::as_str)
                .map(str::to_string);
            state.slots.insert(
                handle.to_string(),
                Slot::Ended {
                    grant_id: grant_id.clone(),
                    reason: reason.clone(),
                },
            );
            grant_id
        };
        self.unkeep(handle);
        self.emit(HcpEvent::Ended {
            handle: handle.to_string(),
            grant_id,
            reason,
        });
    }

    /// Report the directives an answer under a grant carried.
    fn report_directives(&self, handle: &str, grant_id: Option<&str>, payload: &Value) {
        if let Some(directives) = payload.get("directives").and_then(Value::as_array) {
            self.emit(HcpEvent::Directives {
                handle: handle.to_string(),
                grant_id: grant_id.map(str::to_string),
                directives: directives.clone(),
            });
        }
    }

    /// Query the person's context under a grant (`hcp/entries/query`).
    pub async fn query(
        self: &Arc<Self>,
        handle: &str,
        args: QueryArgs,
    ) -> Result<Answer, HcpError> {
        let presented = self.grant_token(handle).await?;
        let token = presented.token.expose();
        let mut payload = Map::new();
        payload.insert("query".into(), json!(args.query));
        payload.insert("purpose".into(), json!(args.purpose));
        payload.insert("accessToken".into(), json!(token));
        if let Some(categories) = args.categories.filter(|c| !c.is_empty()) {
            payload.insert("categories".into(), json!(categories));
        }
        if let Some(max) = args.max_entries {
            payload.insert("maxEntries".into(), json!(max));
        }
        if let Some(description) = args.purpose_description {
            payload.insert("purposeDescription".into(), json!(description));
        }
        let reply = self
            .send(QUERY, Value::Object(payload), None, Some(token))
            .await?;
        self.answered(handle, &presented, Operation::Query, reply)
            .await
    }

    /// Turn the reply to a request under a grant into its answer.
    async fn answered(
        &self,
        handle: &str,
        presented: &Presented,
        operation: Operation,
        reply: Reply,
    ) -> Result<Answer, HcpError> {
        let token = presented.token.expose();
        match reply {
            Reply::Response(mut response) => {
                scrub(&mut response, Some(token));
                self.report_directives(handle, presented.grant_id.as_deref(), &response);
                Ok(Answer {
                    handle: handle.to_string(),
                    payload: response,
                })
            }
            Reply::Refused(Refusal {
                code,
                message,
                detail,
                ..
            }) => {
                if refuses_the_token(&code) {
                    self.forget(handle, EndReason::TokenRefused { code: code.clone() })
                        .await;
                }
                Err(refusal(operation, &code, &message, detail, Some(token)))
            }
            Reply::Held { .. } => Err(HcpError::UnexpectedReply(format!(
                "the VTA answered {operation} with a next step"
            ))),
        }
    }

    /// Send `request` (the task's payload, without a token) under the grant
    /// `handle`: the token is added here, the payload checked against the
    /// pinned schema of `P`, and the answer returned scrubbed of the token.
    async fn under_grant<P: trust_tasks_rs::Payload>(
        self: &Arc<Self>,
        handle: &str,
        type_uri: &str,
        operation: Operation,
        request: Value,
        idempotency_key: Option<&str>,
    ) -> Result<Answer, HcpError> {
        let Value::Object(mut payload) = request else {
            return Err(HcpError::InvalidArguments(format!(
                "the {} request is a JSON object",
                operation.task()
            )));
        };
        if payload.contains_key("accessToken") {
            return Err(HcpError::TokenInRequest);
        }
        let presented = self.grant_token(handle).await?;
        let token = presented.token.expose();
        payload.insert("accessToken".into(), json!(token));
        let payload = Value::Object(payload);
        if let Err(e) = vta_sdk::schema_cache::check_payload::<P>(&payload) {
            return Err(HcpError::InvalidRequest {
                task: operation.task(),
                detail: scrub_text(&e.to_string(), Some(token)),
            });
        }
        let reply = self
            .send_keyed(type_uri, payload, None, Some(token), idempotency_key)
            .await?;
        self.answered(handle, &presented, operation, reply).await
    }

    /// Write a new entry into the person's context under a grant that holds
    /// the `write` action (`hcp/entries/create/0.2`).
    ///
    /// `idempotency_key` names this one logical write. A caller that got no
    /// answer (`HcpError::NoAnswer`) asks again with **the same key and the
    /// same request**: the VTA, which may have done the first, answers it from
    /// its record and creates nothing twice. The client never resends on its
    /// own (the retry owner is the caller). A key the VTA would ignore (empty
    /// after trimming, or over 255 characters) is refused here, since an
    /// ignored key would silently turn a retry into a second entry.
    ///
    /// Whether the grant allows the write is the VTA's to say, never this
    /// client's: a grant without `write`, or for another purpose or category,
    /// is refused by the VTA (`permissionDenied`, HCP's `scope-denied`) and the
    /// refusal is returned as [`HcpError::Refused`].
    pub async fn create_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
        idempotency_key: &str,
    ) -> Result<Answer, HcpError> {
        if idempotency_key.trim().is_empty() || idempotency_key.trim().len() > 255 {
            return Err(HcpError::InvalidArguments(
                "the idempotency key is 1 to 255 characters".to_string(),
            ));
        }
        if request.get("idempotencyKey").is_some() {
            return Err(HcpError::InvalidArguments(
                "the idempotency key is an argument, not a member of the request".to_string(),
            ));
        }
        self.under_grant::<vta_sdk::specs::hcp::entries::create::v0_2::Payload>(
            handle,
            ENTRIES_CREATE,
            Operation::CreateEntry,
            request,
            Some(idempotency_key.trim()),
        )
        .await
    }

    /// Read one entry under a grant (`hcp/entries/get/0.3`), by `entryId` or
    /// `ref`, for a `purpose` the grant names.
    pub async fn get_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Answer, HcpError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::get::v0_3::Payload>(
            handle,
            ENTRIES_GET,
            Operation::GetEntry,
            request,
            None,
        )
        .await
    }

    /// Write the next version of an entry under a grant
    /// (`hcp/entries/revise/0.3`).
    pub async fn revise_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Answer, HcpError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::revise::v0_3::Payload>(
            handle,
            ENTRIES_REVISE,
            Operation::ReviseEntry,
            request,
            None,
        )
        .await
    }

    /// Withdraw an entry under a grant (`hcp/entries/withdraw/0.3`).
    pub async fn withdraw_entry(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Answer, HcpError> {
        self.under_grant::<vta_sdk::specs::hcp::entries::withdraw::v0_3::Payload>(
            handle,
            ENTRIES_WITHDRAW,
            Operation::WithdrawEntry,
            request,
            None,
        )
        .await
    }

    /// Report, under a grant, that the agent told an organization what
    /// entries said (`hcp/shares/report/0.1`).
    ///
    /// The report goes under an idempotency key made from `request` itself, so
    /// the VTA records one share however often the same report is sent. A
    /// caller that got no answer asks again with the same request, `sharedAt`
    /// included; another share is another request. The VTA refuses a repeat
    /// (`taskFailed`) and records nothing more when the grant's token was
    /// renewed in between, or the report is sent under another grant.
    pub async fn report_share(
        self: &Arc<Self>,
        handle: &str,
        request: Value,
    ) -> Result<Answer, HcpError> {
        let key = share_key(&request)?;
        self.under_grant::<vta_sdk::specs::hcp::shares::report::v0_1::Payload>(
            handle,
            SHARES_REPORT,
            Operation::ReportShare,
            request,
            Some(&key),
        )
        .await
    }

    /// The grant `handle` stands for, as the VTA holds it now, and the
    /// directives that apply (`hcp/grants/read-own/0.1`).
    pub async fn read_grant(self: &Arc<Self>, handle: &str) -> Result<Answer, HcpError> {
        self.under_grant::<vta_sdk::specs::hcp::grants::read_own::v0_1::Payload>(
            handle,
            GRANTS_READ_OWN,
            Operation::ReadGrant,
            json!({}),
            None,
        )
        .await
    }

    /// Give up the grant `handle` stands for (`hcp/grants/relinquish/0.1`);
    /// its token is forgotten once the VTA confirms.
    pub async fn relinquish(self: &Arc<Self>, handle: &str) -> Result<Answer, HcpError> {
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
            return Err(HcpError::UnexpectedReply(format!(
                "{handle} holds no grant id to relinquish"
            )));
        };
        let out = self
            .under_grant::<vta_sdk::specs::hcp::grants::relinquish::v0_1::Payload>(
                handle,
                GRANTS_RELINQUISH,
                Operation::Relinquish,
                json!({ "grantId": grant_id }),
                None,
            )
            .await?;
        // Dropping the slot's token zeroes it.
        self.state.lock().await.slots.insert(
            handle.to_string(),
            Slot::Ended {
                grant_id: Some(grant_id.clone()),
                reason: EndReason::Relinquished,
            },
        );
        self.unkeep(handle);
        self.emit(HcpEvent::Ended {
            handle: handle.to_string(),
            grant_id: Some(grant_id),
            reason: EndReason::Relinquished,
        });
        Ok(out)
    }

    /// Renew a persistent grant's token (`hcp/grants/renew`), keep the new one
    /// and answer it. A final refusal ([`Refusal::is_final`]) ends the handle.
    /// Any other refusal, or a next step, fails this call and keeps the handle
    /// and its record; the VTA is asked again on the first use after the wait.
    async fn renew(self: &Arc<Self>, handle: &str, grant_id: &str) -> Result<Token, HcpError> {
        self.state.lock().await.not_put_off(handle)?;
        let reply = self
            .send(RENEW, json!({ "grantId": grant_id }), None, None)
            .await?;
        let (result, event) = {
            let mut state = self.state.lock().await;
            match reply {
                Reply::Response(mut response) => {
                    let Some(token) = take_token(&mut response) else {
                        return Err(HcpError::UnexpectedReply(
                            "the VTA renewed the grant but sent no access token".into(),
                        ));
                    };
                    state.put_off.remove(handle);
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
                        *held = token.duplicate();
                        *token_expires_at = expires.clone();
                    }
                    if let Some(slot) = state.slots.get(handle) {
                        self.keep(handle, slot);
                    }
                    let event = HcpEvent::Renewed {
                        handle: handle.to_string(),
                        grant_id: grant_id.to_string(),
                        token_expires_at: expires,
                    };
                    (Ok(token), event)
                }
                Reply::Refused(refused) if !refused.is_final() => {
                    return Err(state.put_off(handle, Operation::Renew, &refused, None));
                }
                Reply::Refused(Refusal {
                    code,
                    message,
                    detail,
                    ..
                }) => {
                    state.put_off.remove(handle);
                    let reason = EndReason::RenewalRefused { code: code.clone() };
                    state.slots.insert(
                        handle.to_string(),
                        Slot::Ended {
                            grant_id: Some(grant_id.to_string()),
                            reason: reason.clone(),
                        },
                    );
                    self.unkeep(handle);
                    let event = HcpEvent::Ended {
                        handle: handle.to_string(),
                        grant_id: Some(grant_id.to_string()),
                        reason,
                    };
                    (
                        Err(refusal(Operation::Renew, &code, &message, detail, None)),
                        event,
                    )
                }
                Reply::Held { .. } => {
                    let refused = Refusal {
                        code: "unavailable".into(),
                        message: "the VTA answered a renewal with a next step".into(),
                        retryable: true,
                        detail: RefusalDetail::default(),
                    };
                    return Err(state.put_off(handle, Operation::Renew, &refused, None));
                }
            }
        };
        self.emit(event);
        result
    }

    // ─── What the client holds ────────────────────────────────────────────

    /// Where `handle` stands, from what this client holds: nothing is sent.
    pub async fn status(&self, handle: &str) -> Option<GrantStatus> {
        let state = self.state.lock().await;
        state.slots.get(handle).map(|slot| describe(handle, slot))
    }

    /// Every handle this client holds, by handle, and where it stands.
    pub async fn grants(&self) -> Vec<GrantStatus> {
        let state = self.state.lock().await;
        let mut handles: Vec<&String> = state.slots.keys().collect();
        handles.sort();
        handles
            .into_iter()
            .map(|h| describe(h, &state.slots[h]))
            .collect()
    }

    /// A held grant, usable now, that permits `action` on `categories` for
    /// `purpose` ([`GrantInfo::covers`]): for a host choosing which grant a
    /// request goes under. The first by handle when several do.
    pub async fn grant_covering(
        &self,
        action: &str,
        categories: &[&str],
        purpose: &str,
    ) -> Option<GrantInfo> {
        self.grants().await.into_iter().find_map(|s| match s {
            GrantStatus::Granted(info)
                if !info.token_expired()
                    && !grant_expired(info.grant.get("expiresAt"), info.persistent)
                    && info.covers(action, categories, purpose) =>
            {
                Some(info)
            }
            _ => None,
        })
    }

    // ─── What the VTA pushes ──────────────────────────────────────────────

    /// One document the VTA pushed or asked:
    ///
    /// - a `hcp/grants/revoked` notice is verified, applied once per
    ///   `noticeId`, and acknowledged on every attempt;
    /// - a one-scan fetch (`hcp/grants/fetch-request`) is checked and answered
    ///   with the offered request, handed over once;
    /// - a one-scan push (`hcp/grants/issued`) is checked, its grant recorded,
    ///   and then acknowledged.
    ///
    /// Anything else is ignored. The client's own listener calls this; a host
    /// reading the inbox itself may too.
    pub async fn handle_inbound(self: &Arc<Self>, doc: Value) {
        self.handle_inbound_at(doc, affinidi_time::now()).await;
    }

    /// [`handle_inbound`](Self::handle_inbound) as if read at `now`, for the
    /// freshness checks of a one-scan fetch and push.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn handle_inbound_as_of(self: &Arc<Self>, doc: Value, now: SystemTime) {
        self.handle_inbound_at(doc, now).await;
    }

    pub(crate) async fn handle_inbound_at(self: &Arc<Self>, doc: Value, now: SystemTime) {
        self.prune_offers(now).await;
        match doc.get("type").and_then(Value::as_str) {
            Some(REVOKED) => self.on_revoked(doc).await,
            Some(FETCH_REQUEST) => self.on_fetch(doc, now).await,
            Some(ISSUED) => self.on_issued(doc, now).await,
            kind => {
                tracing::debug!(
                    document_type = kind.unwrap_or("-"),
                    "hcp client: ignoring an inbound document it does not handle"
                );
            }
        }
    }

    async fn on_revoked(self: &Arc<Self>, doc: Value) {
        if doc.get("issuer").and_then(Value::as_str) != Some(self.vta_did.as_str()) {
            tracing::warn!("hcp client: a revocation notice not issued by the VTA — ignored");
            self.emit(HcpEvent::NoticeIgnored { reason: "issuer" });
            return;
        }
        match vta_sdk::trust_task_proof::verify_trust_task_issuer(&doc, &self.resolver().await)
            .await
        {
            Ok(signer) if signer == self.vta_did => {}
            Ok(signer) | Err(vta_sdk::trust_task_proof::DiProofError::NotIssuer { signer }) => {
                tracing::warn!(%signer, "hcp client: a revocation notice signed by someone else — ignored");
                self.emit(HcpEvent::NoticeIgnored { reason: "signer" });
                return;
            }
            Err(e) => {
                tracing::warn!(error = %e, "hcp client: a revocation notice failed verification — ignored");
                self.emit(HcpEvent::NoticeIgnored { reason: "proof" });
                return;
            }
        }
        let payload = &doc["payload"];
        let (Some(notice_id), Some(grant_id)) = (
            payload.get("noticeId").and_then(Value::as_str),
            payload.get("grantId").and_then(Value::as_str),
        ) else {
            tracing::warn!("hcp client: a revocation notice with no noticeId or grantId — ignored");
            self.emit(HcpEvent::NoticeIgnored {
                reason: "malformed",
            });
            return;
        };
        let first = {
            let mut state = self.state.lock().await;
            let log = &self.config.notice_log;
            if log.seen(notice_id) {
                None
            } else {
                let mut handles = Vec::new();
                for (handle, slot) in state.slots.iter_mut() {
                    let matches = matches!(
                        slot,
                        Slot::Granted { grant, .. }
                            if grant.get("grantId").and_then(Value::as_str) == Some(grant_id)
                    );
                    if matches {
                        // Dropping the slot drops (and zeroes) its token: stop and purge.
                        *slot = Slot::Ended {
                            grant_id: Some(grant_id.to_string()),
                            reason: EndReason::Revoked,
                        };
                        handles.push(handle.clone());
                    }
                }
                for handle in &handles {
                    self.unkeep(handle);
                }
                log.record(notice_id, grant_id);
                state.revoked.insert(grant_id.to_string());
                handles.sort();
                tracing::info!(
                    grant_id,
                    purged = handles.len(),
                    "hcp client: grant revoked; its token is forgotten"
                );
                Some(handles)
            }
        };
        // Acknowledge every attempt: the acknowledgement is what stops the repeats.
        self.acknowledge(&doc, notice_id).await;
        // Told after the acknowledgement, so a host that stops on it never cuts it off.
        if let Some(handles) = first {
            self.emit(HcpEvent::Revoked {
                notice_id: notice_id.to_string(),
                grant_id: grant_id.to_string(),
                handles,
            });
        }
    }

    async fn acknowledge(self: &Arc<Self>, notice: &Value, notice_id: &str) {
        let thread = notice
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
                tracing::warn!(error = %e, "hcp client: could not sign the acknowledgement");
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
                tracing::warn!(error = %e, "hcp client: no wire for the acknowledgement")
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
            match wire.next_inbound(LISTEN_SECS).await {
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

/// `payload` with `grantType: persistent`: what a host sends to ask for a
/// persistent grant through [`HcpClient::request_access`] or a connect scan's
/// request. A `grantType` already there must be `persistent`.
///
/// # Errors
///
/// [`HcpError::InvalidArguments`] when `payload` is not an object or names
/// another `grantType`.
pub fn asking_persistence(mut payload: Value) -> Result<Value, HcpError> {
    let Some(object) = payload.as_object_mut() else {
        return Err(HcpError::InvalidArguments(
            "the request is a JSON object with at least `access`".into(),
        ));
    };
    match object.get("grantType") {
        None => {}
        Some(Value::String(t)) if t == "persistent" => {}
        Some(_) => {
            return Err(HcpError::InvalidArguments(
                "the request names a `grantType` other than `persistent`".into(),
            ));
        }
    }
    object.insert("grantType".into(), Value::String("persistent".into()));
    Ok(payload)
}

/// A grant request's payload, as `hcp/grants/request/0.3` defines it.
pub(crate) fn check_request(payload: &Value) -> Result<(), HcpError> {
    if !payload.is_object() {
        return Err(HcpError::InvalidArguments(
            "the request is a JSON object with at least `access`".into(),
        ));
    }
    vta_sdk::schema_cache::check_payload::<vta_sdk::specs::hcp::grants::request::v0_3::Payload>(
        payload,
    )
    .map_err(|e| HcpError::InvalidRequest {
        task: Operation::Request.task(),
        detail: e.to_string(),
    })
}

fn unknown_handle(handle: &str) -> HcpError {
    HcpError::UnknownHandle {
        handle: handle.to_string(),
    }
}

/// A VTA refusal, its message scrubbed of `token` (a message can quote the
/// request it refuses).
fn refusal(
    operation: Operation,
    code: &str,
    message: &str,
    mut detail: RefusalDetail,
    token: Option<&str>,
) -> HcpError {
    // A token could have the shape of a reason.
    if let Some(token) = token.filter(|t| !t.is_empty()) {
        detail.reason = detail.reason.filter(|r| !r.contains(token));
    }
    HcpError::Refused {
        operation,
        code: code.to_string(),
        message: scrub_text(message, token),
        detail,
    }
}

/// The parts of an error payload a host acts on. Each is kept only in the
/// shape it should have, so neither can carry free text (or a quoted token).
/// `retryAfter` is kept only on an `unavailable`, and only while it is ahead.
fn refusal_detail(code: &str, payload: &Value) -> RefusalDetail {
    let retry_after = payload
        .get("retryAfter")
        .and_then(Value::as_str)
        .filter(|_| code_name(code) == "unavailable")
        .and_then(|at| affinidi_time::parse_rfc3339(at).ok())
        .and_then(|at| at.duration_since(affinidi_time::now()).ok())
        .filter(|wait| !wait.is_zero());
    let reason = payload
        .pointer("/details/reason")
        .and_then(Value::as_str)
        .filter(|r| {
            (1..=64).contains(&r.len()) && r.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-')
        })
        .map(str::to_string);
    RefusalDetail {
        retry_after,
        reason,
    }
}

/// Take the `accessToken` out of a grant or renewal response.
/// The string is moved into the token, not copied, so no unzeroed copy is
/// left behind when the response is dropped.
fn take_token(response: &mut Value) -> Option<Token> {
    match response.as_object_mut()?.remove("accessToken")? {
        Value::String(text) => Some(Token::new(text)),
        _ => None,
    }
}

/// A handle's state: never its token.
fn describe(handle: &str, slot: &Slot) -> GrantStatus {
    match slot {
        Slot::Pending {
            thread, retry_at, ..
        } => GrantStatus::Pending {
            handle: handle.to_string(),
            thread_id: thread.clone(),
            retry_after: retry_at.saturating_duration_since(Instant::now()),
        },
        Slot::Offered {
            thread,
            expires_at,
            handed_over,
            ..
        } => GrantStatus::Offered {
            handle: handle.to_string(),
            thread_id: thread.clone(),
            fetched: handed_over.is_some(),
            code_expires_at: *expires_at,
        },
        Slot::Granted {
            thread,
            grant,
            token_expires_at,
            persistent,
            confirmed,
            ..
        } => GrantStatus::Granted(GrantInfo {
            handle: handle.to_string(),
            thread_id: thread.clone(),
            grant: grant.clone(),
            persistent: *persistent,
            token_expires_at: token_expires_at.clone(),
            confirmed: *confirmed,
        }),
        Slot::Ended { grant_id, reason } => GrantStatus::Ended {
            handle: handle.to_string(),
            grant_id: grant_id.clone(),
            reason: reason.clone(),
        },
    }
}

/// Whether a grant response is for a persistent grant: the person elected it
/// (`election`, request 0.2) or the grant says so.
fn is_persistent(response: &Value, grant: &Value) -> bool {
    response.get("election").and_then(Value::as_str) == Some("persistent")
        || grant.get("grantType").and_then(Value::as_str) == Some("persistent")
}

/// A refusal code's own name: its last segment, after the task or profile
/// that declares it.
fn code_name(code: &str) -> &str {
    code.rsplit([':', '/']).next().unwrap_or(code)
}

/// Whether a refusal says the token itself is dead: the VTA answers
/// `hcp:invalidToken` for a token it no longer honours (revoked, expired or
/// unknown) and `grantRevoked` for a revoked grant. Either ends the grant here.
fn refuses_the_token(code: &str) -> bool {
    code.ends_with("invalidToken") || code.ends_with("grantRevoked")
}

/// The idempotency key of one share report: a digest of the report, whatever
/// the order of its members. The access token is no part of it, so a report
/// sent again under a renewed token is known as the same one.
fn share_key(request: &Value) -> Result<String, HcpError> {
    use base64::Engine as _;
    use sha2::Digest as _;
    let canonical = serde_json_canonicalizer::to_vec(request)
        .map_err(|e| HcpError::InvalidArguments(format!("the report cannot be encoded: {e}")))?;
    Ok(format!(
        "share:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(canonical))
    ))
}

/// The thread every attempt under idempotency `key` rides: the key, encoded so
/// any key is a thread with no control character.
fn keyed_thread(key: &str) -> String {
    use base64::Engine as _;
    format!(
        "urn:hcp:idempotency:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
    )
}

/// Whether an RFC 3339 instant is now or past. One that does not read
/// (empty, because the response left it out, or malformed) counts as passed:
/// an expiry check fails closed.
fn instant_passed(at: &str) -> bool {
    affinidi_time::parse_rfc3339(at).map_or(true, |t| t <= affinidi_time::now())
}

/// Whether a grant's `expiresAt` has passed. It is required; `null` means
/// no expiry, and only for a persistent grant (HCP 6.1.4, 6.1.5). Absent,
/// `null` on a temporary grant, or anything that is not a readable instant
/// counts as passed: an expiry check fails closed.
fn grant_expired(expires_at: Option<&Value>, persistent: bool) -> bool {
    match (expires_at, persistent) {
        (Some(Value::Null), true) => false,
        (Some(Value::String(at)), _) => instant_passed(at),
        _ => true,
    }
}

/// Whether a token expiring at `expires_at` has less than [`RENEW_MARGIN`] left.
/// An instant that does not parse counts as run out.
fn runs_out_soon(expires_at: &str) -> bool {
    // A margin past the clock's range reads as run out, failing closed.
    affinidi_time::parse_rfc3339(expires_at).map_or(true, |t| {
        affinidi_time::now()
            .checked_add(RENEW_MARGIN)
            .is_none_or(|soon| t <= soon)
    })
}

mod fetch;
pub use fetch::Offer;

#[cfg(test)]
mod tests;
