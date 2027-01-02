//! Pushing a signed Trust Task to a peer, over whichever transport the peer
//! speaks — TSP, then DIDComm, then REST — durably, with escalation.
//!
//! # Why
//!
//! The DID document is authoritative for which protocols a party speaks, and
//! the protocol used is the highest-preference one present in both parties'
//! documents, TSP over DIDComm over REST
//! (`docs/05-design-notes/tsp-enablement.md`). This module is that rule for
//! pushes a node originates — a removal notice, a consent request, a granted
//! notice — shared by every node type so each does not re-derive it. The node
//! supplies what is its own through a [`PushContext`]: where push records
//! live, its outbox, its resolver, and its messaging handle.
//!
//! # How
//!
//! [`push_trust_task`] takes a **signed** Trust Task document and a delivery
//! deadline, and:
//!
//! 1. **Selects** ([`plan`]): resolves the recipient's DID document and matches
//!    on service `type` — `TSPTransport`, `DIDCommMessaging`, and for REST only
//!    `TrustTaskHTTPS`, the one type that claims to accept Trust Task
//!    documents (HTTPS binding 0.2 §6.2). A recipient advertising none of them
//!    (a `did:key` wallet) is reached over DIDComm through the node's own
//!    mediator. One that advertises only transports this node does not speak
//!    is refused, never silently downgraded.
//! 2. **Records** the push in [`PushContext::records`] — which the node
//!    encrypts at rest under its storage key — with the document, the plan,
//!    and the deadline.
//! 3. **Queues** the first attempt on the delivery layer's durable outbox. A
//!    DIDComm attempt is packed and queued as ciphertext, as before. A TSP or
//!    REST attempt is queued as the push's **id only**, pinned to the
//!    [`TspPushTransport`] or [`RestPushTransport`], which loads the document
//!    from the encrypted record when it sends. So nothing in the outbox is
//!    readable at rest, whichever transport it is for, and a TSP relationship
//!    the peer lost is re-established on the next try.
//!
//! # Evidence and escalation (VTI-TRN-030, -040, -041, -042)
//!
//! A queued attempt is not a delivery. [`sweep`] watches each push:
//!
//! - **Delivered** by the outbox — the message was collected from the mediator
//!   (class 3, both DIDComm and TSP when the recipient is on this node's
//!   mediator) — records the push delivered and names the evidence.
//! - **Sent over REST** — the recipient's own server answered 2xx, a protocol
//!   reply (class 2) — confirms it the same way.
//! - **Failed or unconfirmed** at the attempt's window — no evidence — re-resolves
//!   the recipient and queues the next transport it offers. With none left, the
//!   push is marked failed and logged for the operator.
//! - **Receipted** — the recipient's delivery layer sent a
//!   `messaging/receipt/0.1` for the attempt (class 1). Every DIDComm and TSP
//!   attempt asks for one, under its outbox key (`delivery_id` header, TSP
//!   envelope `deliveryId`; VTI-TRN-060), and the delivery layer settles the
//!   entry `Delivered` only from the addressed party (VTI-TRN-062).
//! - **Unconfirmable** — the attempt was relayed to the recipient's own
//!   mediator, which this node's mediator cannot answer for, and the recipient
//!   is not known to send receipts (`ReceiptReach`). No evidence class was ever
//!   available on that path, so the push records `unconfirmable` and is not
//!   escalated: re-sending over another transport would hand the recipient a
//!   second copy of something it may have had for an hour (VTI-TRN-042 as
//!   amended, VTI-TRN-064). A recipient known to send receipts is escalated as
//!   below — for it, silence means something.
//! - **Refused** — the attempt's hand-off has failed
//!   [`FAILED_SENDS_BEFORE_ESCALATION`] times inside its window — moves to the
//!   next transport the recipient offers at once. The window is for silence
//!   (an accepted message not yet collected); a transport that keeps saying no
//!   is not silent, and waiting out an hour of its refusals delays the push for
//!   nothing.
//!
//! Each attempt but the last gets at most [`ATTEMPT_WINDOW`]; the last gets
//! what remains of the deadline. The recipient may receive a document more than
//! once across transports; it deduplicates by the document `id`, which every
//! resend of one document carries unchanged (VTI-TRN-043).
//!
//! # Freshness: a push outlives the document it started with
//!
//! A push's deadline runs to hours or days — thirty for a removal notice — but
//! a VTI consumer accepts a document only for
//! [`VTI_ACCEPTANCE_WINDOW`]'s ten minutes after its
//! `issuedAt`, plus its sixty seconds of skew tolerance (VTI-OPS-024), and refuses anything
//! older as `expired`. An attempt queued after that — an escalation an hour
//! in, an attempt re-queued after a crash, a hop the mediator refused for
//! twenty minutes, or a copy the recipient collected on reconnecting the next
//! morning — would deliver a document the recipient refuses, and nothing here
//! would learn of it.
//!
//! Re-signing the same document under the same `id` is not the fix. SPEC §8.4
//! defines a retry as the bit-for-bit identical document, and §7.2 item 11
//! requires a consumer that already accepted an `id` to refuse different
//! content under it with `idConflict` — a re-stamped `issuedAt` and a new proof
//! are different content.
//!
//! What keeps most pushes inside the window is **a stated expiry**
//! (VTI-TRN-048). A document stating an `expiresAt` is accepted until then, up
//! to thirty days after its `issuedAt`, whatever the ten-minute maximum age
//! (VTI-OPS-024, VTI-OPS-028). So a node signs a pushed document with
//! [`state_delivery_expiry`] — an `expiresAt` at the push's deadline — and a
//! copy a mediator holds while its recipient is offline is still acceptable
//! when collected. The two predicates below place a document by that
//! acceptance end, not by `issuedAt` alone.
//!
//! Where a document is still past its acceptance end — it states no expiry, or
//! the deadline runs past the thirty-day horizon — the engine issues a **new
//! attempt** (SPEC §8.4, last paragraph) whenever
//! it would otherwise put a document past its acceptance window on the wire:
//! a fresh `id`, a fresh `issuedAt`, the node's proof again
//! ([`PushReissuer`]), and everything else unchanged. The attempt stays in the
//! original's thread — its `threadId`, or the original's `id` where the
//! original opened the thread — so a reply correlates as it would have, and an
//! `idempotencyKey` the original carried rides every attempt (VTI-OPS-064), so a
//! consumer that keys the task performs it once however many attempts reach
//! it. A task without a key is one whose repeat is harmless (VTI-OPS-060); a
//! task whose repeat leaves a second artefact must carry one.
//!
//! Where it happens:
//!
//! - **Queuing** any attempt — the first, an escalation, a re-queue — with a
//!   document already past the window.
//! - **An attempt still waiting to be handed off** when its document crosses
//!   the window: it is superseded by a new attempt on the same transport,
//!   inside the same attempt window.
//! - **A copy collected after the window** (a recipient that was offline):
//!   collection is evidence the recipient is online now, and not that it
//!   accepted what it collected, so a new attempt follows on the same
//!   transport.
//!
//! What it cannot reach: a copy held by a mediator is sealed and out of this
//! node's hands until the recipient collects it, so a recipient offline past
//! the window receives one refused copy before the new attempt.
//! [`MAX_REISSUES`] bounds how many new attempts one push may make.
//!
//! # Which window (VTI-TRN-045)
//!
//! VTI-TRN-045 orders the window a sender assumes: the recipient's own, from
//! its authenticated `trust-task-discovery/0.3` answer where it advertises one
//! (a per-type entry over the response-level value); otherwise the window the
//! task's specification states; otherwise a documented constant. The engine
//! applies the last, [`VTI_ACCEPTANCE_WINDOW`] — the same value both VTI nodes
//! apply as consumers and advertise as responders (VTI-TRN-047) — to every
//! recipient.
//!
//! It does not ask. A lookup here would be a request/reply exchange with the
//! recipient, and the engine has none: every push is one-way, and neither node
//! lends it a correlated reply path. It would buy little, too:
//!
//! - The recipients are approvers' devices, members' wallets and requesters,
//!   none of which serves `trust-task-discovery` today, so every lookup would
//!   end in the fallback after a timeout.
//! - The window matters only for a document the engine *holds* — a recipient
//!   offline, a mediator refusing hops — which is exactly when a lookup cannot
//!   be answered. A cached answer would have to have been learnt earlier.
//! - The engine never sees an `expired` refusal (a REST attempt reports only
//!   its HTTP status, and a DIDComm or TSP reply arrives at the node's inbound
//!   router), so discovery 0.3's rule 7 — re-ask after an unexpected
//!   refusal — would have no trigger.
//!
//! What remains open is recorded against VTI-TRN-045 in the specification's
//! divergence register (Appendix F.3): the engine reads no advertised window.
//! The day a recipient advertises one, the seam is the two predicates below,
//! which already take the window from one value rather than two constants.

use std::sync::Arc;
use std::time::Duration;

use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_messaging_core::{
    ConnState, DeliveryScope, Inbound, InboundAck, MessageTransport, MessagingError, SendReceipt,
    TransportKind,
};
use affinidi_messaging_delivery::MessagingService;
use affinidi_messaging_delivery::{Delivery, OutboxEntry, OutboxState, UnconfirmedReason};
use affinidi_tdk::messaging::ATM;
use futures_util::stream::BoxStream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::watch;
use tracing::{debug, info, warn};
use vta_sdk::protocol::matching::{
    DIDCOMM_SERVICE_TYPE, Protocol, ServiceCapabilities, TRUST_TASK_HTTPS_SERVICE_TYPE,
};

use crate::capability_client::TRUST_TASK_ENVELOPE_TYPE;
use crate::error::AppError;
use crate::store::KeyspaceHandle;
use crate::trust_task::acceptance::{EXPIRY_HORIZON, VTI_ACCEPTANCE_WINDOW};
use crate::tsp_reach::{SeenOn, TspReachability};

/// What a node lends the push engine: the stores and handles that are its own.
#[derive(Clone, Copy)]
pub struct PushContext<'a> {
    /// Where push records live. Encrypt it at rest: a record holds the
    /// document until the push finishes.
    pub records: &'a KeyspaceHandle,
    /// The delivery layer's outbox keyspace, read for evidence.
    pub outbox: &'a KeyspaceHandle,
    /// Resolves the recipient's DID document. `None` treats every recipient
    /// as advertising nothing, so it is reached over DIDComm.
    pub resolver: Option<&'a DIDCacheClient>,
    /// The node's messaging, when it is running. Without it only REST can be
    /// attempted, and no attempt can be queued at all.
    pub messaging: Option<PushMessaging<'a>>,
    /// Whether this build and configuration can send over TSP.
    pub tsp: bool,
    /// Which transport each peer was last seen sending to this node on. A
    /// recipient whose document advertises no transport at all is reached
    /// over TSP first when it is fresh here; a push that repeats until answered
    /// also plans by the transport it last spoke; and an attempt in flight
    /// over DIDComm moves to TSP when the recipient is seen on TSP after it
    /// was queued. The sweep persists the sightings in [`Self::records`].
    /// `None` learns nothing.
    pub learned_tsp: Option<&'a TspReachability>,
    /// Signs the new attempts the engine issues when a push outlives its
    /// document's acceptance window (see the module docs). `None` never
    /// re-issues: a document past the window is still sent, and refused.
    pub reissuer: Option<&'a dyn PushReissuer>,
}

/// A node's signature on a new attempt at a push (SPEC §8.4).
///
/// The engine builds the attempt ([`new_attempt`]); only the node holds the key
/// that signed the original, so only the node can sign it again.
#[async_trait::async_trait]
pub trait PushReissuer: Send + Sync {
    /// Attach this node's proof to `next`, a new attempt at `previous`.
    /// `previous` still carries its own proof, so an implementation can sign
    /// `next` the way `previous` was signed.
    async fn sign_new_attempt(&self, previous: &Value, next: &mut Value) -> Result<(), AppError>;

    /// Whether the node still owes the recipient `document`, a push made with
    /// [`push_trust_task_until_answered`]. Asked before every scheduled
    /// attempt and on every sweep: `false` — the recipient answered it, or
    /// refused it for good — ends the push ([`WITHDRAWN`]) with no further
    /// attempt. A plain push is never asked.
    async fn still_owed(&self, document: &Value) -> bool {
        let _ = document;
        true
    }

    /// One attempt at `document`, a push made with
    /// [`push_trust_task_until_answered`], settled with `evidence`: what the
    /// node may tell whoever is waiting on the answer (an HCP notice's
    /// delivery, `hcp/disclosures/summary` 0.2). Called once per settled
    /// attempt, before the next is scheduled. A plain push is never reported.
    async fn attempt_settled(&self, document: &Value, evidence: AttemptEvidence) {
        let _ = (document, evidence);
    }

    /// Strip from `document` what the node must not keep once the push has
    /// ended — a bearer token it carried (`hcp/grants/issued`: "keeps no copy
    /// of any token it sent") — before the finished record is stored for its
    /// retention. Called once, as the push settles, whatever the outcome;
    /// what remains is still the record of the push. The default keeps the
    /// document whole.
    async fn redact_settled(&self, document: &mut Value) {
        let _ = document;
    }
}

/// The evidence one attempt at a push made with
/// [`push_trust_task_until_answered`] settled with (VTI-TRN-041), as
/// [`PushReissuer::attempt_settled`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttemptEvidence {
    /// The recipient's delivery layer sent a receipt for it: the only way an
    /// attempt relayed to the recipient's own mediator settles delivered.
    Receipt,
    /// Collected from this node's mediator (or receipted while held there).
    Collected,
    /// The recipient's own server answered 2xx (REST).
    Reply,
    /// Relayed where no evidence class was available (VTI-TRN-042 as
    /// amended).
    Unconfirmable,
    /// Settled with no evidence: its window passed, or no transport was left.
    None,
}

impl AttemptEvidence {
    fn of(evidence: &str) -> Self {
        match evidence {
            RECEIPT => Self::Receipt,
            "collected" => Self::Collected,
            "reply" => Self::Reply,
            UNCONFIRMABLE => Self::Unconfirmable,
            _ => Self::None,
        }
    }
}

/// The evidence an attempt relayed to the recipient's own mediator settles
/// delivered with: only the recipient's receipt can settle such an entry. A
/// plain push records it as `collected`, the class it always has.
const RECEIPT: &str = "receipt";

/// The node's running messaging.
#[derive(Clone, Copy)]
pub struct PushMessaging<'a> {
    /// The delivery layer every attempt is queued on.
    pub service: &'a MessagingService,
    /// Packs DIDComm attempts.
    pub atm: &'a ATM,
    /// The node's own DID, the sender of every push.
    pub own_did: &'a str,
}

/// The longest any attempt but the last waits for evidence before the push
/// moves to the next transport. Long enough for a device that checks in
/// hourly; short enough that a transport the recipient stopped reading does
/// not hold a removal notice for its whole thirty-day window.
pub const ATTEMPT_WINDOW: Duration = Duration::from_secs(60 * 60);

/// How many failed hand-offs an attempt may have before the push moves to the
/// next transport without waiting out [`ATTEMPT_WINDOW`].
///
/// The window exists for *silence*: an attempt the next hop accepted whose
/// recipient has not collected it yet, which may simply be offline. A
/// hand-off that **fails** — the transport's `send` returns an error, such as
/// a TSP relay to a peer's mediator this node's mediator cannot reach — is not
/// silence. It is the transport saying no, and the delivery layer retries it
/// with backoff capped at a minute, so an hour's window is sixty refusals
/// before the next transport is tried. Five failed sends span roughly fifteen
/// to thirty seconds of the delivery layer's backoff (1 s, 2 s, 4 s, 8 s): long
/// enough that a mediator restart or a dropped socket does not move a push off
/// its preferred transport, short enough that a transport that cannot send at
/// all does not hold it for the hour.
///
/// A destination queue-full refusal is back-pressure, not failure — the
/// delivery layer does not count it in `attempts` — so it never triggers this.
/// And the last transport a recipient offers keeps retrying to the deadline:
/// there is nothing to move to, and the peer's advertisement is never
/// downgraded past.
pub const FAILED_SENDS_BEFORE_ESCALATION: u32 = 5;

/// Whether an attempt has failed often enough to move on before its window
/// closes ([`FAILED_SENDS_BEFORE_ESCALATION`]). Only a `Queued` attempt — one
/// still being retried because its hand-off failed — qualifies: a `Sent` one is
/// silence, which is the window's to judge, and a terminal one is handled on
/// its own arm. `has_next` is whether the push has a transport left to try.
fn failed_before_window(state: Option<OutboxState>, failed_sends: u32, has_next: bool) -> bool {
    has_next
        && matches!(state, Some(OutboxState::Queued))
        && failed_sends >= FAILED_SENDS_BEFORE_ESCALATION
}

/// How long an attempt may be missing from the outbox before the sweep
/// concludes it was never queued. The record is written before the entry, so a
/// sweep landing between the two sees no entry — which means "not queued yet",
/// never "delivered" or "failed".
const ENQUEUE_GRACE: Duration = Duration::from_secs(30);

/// How long a finished push's record is kept, as the record of which evidence
/// its delivery rests on (VTI-TRN-041), before the sweep removes it.
const FINISHED_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The most new attempts one push may issue (see the module docs). Each is a
/// signature — a KMS decrypt on a TEE node — so a transport that refuses every
/// hop for a thirty-day deadline must not re-sign every ten minutes for all of
/// it. Enough for an hour of refused hops on two transports, and a late
/// collection besides.
pub const MAX_REISSUES: u32 = 12;

/// The first wait between attempts at a push made with
/// [`push_trust_task_until_answered`], doubled after every attempt
/// ([`answer_backoff`]): attempts go out about 0, 1, 3, 7, 15, 31 and 63
/// minutes after the first, so at least five within the first hour (HCP 9.9).
pub const ANSWER_FIRST_BACKOFF: Duration = Duration::from_secs(60);

/// The longest wait between attempts at a push made with
/// [`push_trust_task_until_answered`].
pub const ANSWER_MAX_BACKOFF: Duration = Duration::from_secs(4 * 60 * 60);

/// The shortest round a push made with [`push_trust_task_until_answered`]
/// gives its attempts: each round lasts its [`answer_backoff`], never less.
pub const MIN_ANSWER_ROUND: Duration = ANSWER_FIRST_BACKOFF;

/// The shortest window any attempt is given: a sweep pass is thirty seconds
/// apart, so a shorter window could not be judged before it closed.
pub const MIN_ATTEMPT_WINDOW: Duration = Duration::from_secs(30);

/// How long an attempt over DIDComm must have been queued before a TSP
/// sighting of its recipient moves it to TSP. A peer that announces on TSP
/// every few seconds then moves an attempt once a minute at most.
pub const REPLAN_AFTER: Duration = Duration::from_secs(60);

/// How long after a TSP attempt at a push made with
/// [`push_trust_task_until_answered`] was queued a TSP frame from its
/// recipient counts as the recipient back on a new session, so the attempt,
/// handed off and still unsettled, is sent again at once
/// ([`resend_on_reconnect`]). A frame sooner than this is taken as the session
/// the attempt went out on.
pub const RESEND_AFTER_RECONNECT: Duration = Duration::from_secs(5);

/// The [`PushOutcome::evidence`] of a push made with
/// [`push_trust_task_until_answered`] that the node stopped owing: the
/// recipient answered it, or refused it for good.
pub const WITHDRAWN: &str = "withdrawn";

/// The [`PushOutcome::evidence`] of a push made with
/// [`push_trust_task_until_answered`] that ended without an answer: its
/// deadline passed, or comes before the next attempt would start. In the
/// second case the node may still owe it, and take a later answer.
pub const UNANSWERED: &str = "unanswered";

/// How long to wait after attempt `sent` (counting from 1) before the next:
/// [`ANSWER_FIRST_BACKOFF`], doubled per attempt, capped at
/// [`ANSWER_MAX_BACKOFF`].
pub fn answer_backoff(sent: u32) -> Duration {
    let doublings = sent.saturating_sub(1).min(16);
    ANSWER_FIRST_BACKOFF
        .saturating_mul(1u32 << doublings)
        .min(ANSWER_MAX_BACKOFF)
}

/// Transport ids the TSP and REST transports are registered under.
/// Kept at their original values so attempts queued before the move to
/// `vti-common` still drain after an upgrade.
pub const TSP_TRANSPORT_ID: &str = "member-push-tsp";
pub const REST_TRANSPORT_ID: &str = "member-push-rest";

const RECORD_PREFIX: &str = "push:";

/// A push in flight or recently finished.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PushRecord {
    id: String,
    recipient: String,
    /// The signed Trust Task document every attempt sends: unchanged across
    /// resends, and replaced only by a new attempt ([`new_attempt`]) once it is
    /// past its acceptance window.
    document: Value,
    /// How many new attempts this push has issued ([`MAX_REISSUES`]).
    #[serde(default)]
    reissues: u32,
    /// Transports still to try after the current one, in preference order.
    remaining: Vec<Protocol>,
    /// The transport of the attempt in flight.
    current: Protocol,
    /// The outbox key of the attempt in flight.
    attempt_key: String,
    attempt: u32,
    /// The recipient's TSP mediator, when it advertises one.
    #[serde(default)]
    peer_tsp_mediator: Option<String>,
    /// The recipient's Trust-Task HTTPS base, when it advertises one.
    #[serde(default)]
    rest_base: Option<String>,
    /// Overall deadline, epoch milliseconds.
    deadline_ms: u64,
    /// When the attempt in flight was queued, epoch milliseconds.
    #[serde(default)]
    queued_at_ms: u64,
    /// The attempt sent again because its recipient came back on TSP
    /// ([`resend_on_reconnect`]): that attempt is never sent again so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resent_on_reconnect: Option<u32>,
    #[serde(default)]
    outcome: Option<PushOutcome>,
    /// Present for a push made with [`push_trust_task_until_answered`]: it is
    /// settled by the recipient's answer, never by delivery evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    until_answered: Option<UntilAnswered>,
}

/// The schedule of a push that repeats until its recipient answers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct UntilAnswered {
    /// Attempts made so far, the first included.
    sent: u32,
    /// When the next attempt is due, epoch milliseconds; `None` while an
    /// attempt is in flight.
    #[serde(default)]
    next_at_ms: Option<u64>,
    /// When the round in flight ends, epoch milliseconds: its first attempt's
    /// queuing plus [`answer_backoff`]. Every attempt of the round fits inside
    /// it, and the next round starts at it at the earliest. `None` on a record
    /// written before rounds were bounded: its attempts get the old windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    round_ends_ms: Option<u64>,
}

impl UntilAnswered {
    /// A round of attempt `sent` starting at `now_ms`.
    fn round(sent: u32, now_ms: u64) -> Self {
        let length = answer_backoff(sent).max(MIN_ANSWER_ROUND);
        Self {
            sent,
            next_at_ms: None,
            round_ends_ms: Some(now_ms.saturating_add(length.as_millis() as u64)),
        }
    }
}

/// How a push ended.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct PushOutcome {
    delivered: bool,
    via: Protocol,
    /// The class of evidence a delivery rests on (VTI-TRN-041): `collected`
    /// (transport evidence the recipient collected it, or its delivery
    /// layer's receipt) or `reply` (the recipient's own server acknowledged
    /// it). `none` for a failure, and `unconfirmable` for an attempt relayed
    /// where no evidence class was available at all (VTI-TRN-042 as amended):
    /// not delivered as far as this node can know, and not a failure either.
    evidence: String,
    at_ms: u64,
}

fn record_key(id: &str) -> String {
    format!("{RECORD_PREFIX}{id}")
}

fn now_ms() -> u64 {
    // Before the epoch reads as 0, as it did.
    affinidi_time::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

// ─── freshness ───────────────────────────────────────────────────────────

/// The document's `issuedAt`, when it carries a readable one.
fn issued_at(doc: &Value) -> Option<std::time::SystemTime> {
    affinidi_time::parse_rfc3339(doc.get("issuedAt")?.as_str()?).ok()
}

/// The document's `expiresAt`, when it carries a readable one.
fn expires_at(doc: &Value) -> Option<std::time::SystemTime> {
    affinidi_time::parse_rfc3339(doc.get("expiresAt")?.as_str()?).ok()
}

/// The document's **acceptance end** at a recipient applying
/// [`VTI_ACCEPTANCE_WINDOW`] (VTI-TRN-044's definition, from VTI-OPS-024): its
/// `expiresAt`, no later than the thirty-day horizon (VTI-OPS-028), where it
/// states one; otherwise `issuedAt` plus the maximum age. `None` with no
/// readable `issuedAt` — the document cannot be placed in any window — or
/// where that end lies past what the platform holds, which no clock reaches.
///
/// The window is VTI-TRN-045's documented constant, its last tier, for every
/// recipient; see the module docs (*Which window*) for why the engine reads no
/// advertised one.
fn acceptance_end(doc: &Value) -> Option<std::time::SystemTime> {
    let issued = issued_at(doc)?;
    match expires_at(doc) {
        Some(expiry) => Some(
            issued
                .checked_add(EXPIRY_HORIZON)
                .map_or(expiry, |horizon| expiry.min(horizon)),
        ),
        None => issued.checked_add(VTI_ACCEPTANCE_WINDOW.max_age),
    }
}

/// Whether the recipient has stopped accepting `doc` by `now`, before its skew
/// tolerance: its acceptance end, past which the engine will not put it on the
/// wire again (VTI-TRN-046's SHOULD NOT). A document with no readable
/// `issuedAt` is never judged past one — it is sent as it is.
fn past_acceptance(doc: &Value, now: std::time::SystemTime) -> bool {
    acceptance_end(doc).is_some_and(|end| now >= end)
}

/// Whether the recipient refuses `doc` at `now`, skew tolerance included: at
/// or past the end of its acceptance window (VTI-TRN-044), which is half-open
/// as `trust-tasks-rs` applies it. A copy collected from this point was
/// refused, whatever the collection evidence says.
fn refused_when_collected(doc: &Value, now: std::time::SystemTime) -> bool {
    acceptance_end(doc)
        .and_then(|end| end.checked_add(VTI_ACCEPTANCE_WINDOW.clock_skew))
        .is_some_and(|edge| now >= edge)
}

/// State the push's deadline on an **unsigned** document as its `expiresAt`
/// (**VTI-TRN-048**), before it is signed and handed to [`push_trust_task`]
/// with the same `deliver_by`.
///
/// A document that states no expiry is acceptable for the recipient's maximum
/// age — ten minutes — so a delivery lasting a day would depend on a chain of
/// new attempts each reaching the recipient before it went stale. One stating
/// the deadline is acceptable for as long as the push runs, up to the
/// thirty-day horizon (VTI-OPS-028), so a copy a mediator holds while its
/// recipient is offline is still acceptable when collected. Each new attempt
/// carries it unchanged ([`new_attempt`]), and so the recipient's record of
/// the idempotency key lasts as long as any of them can be accepted
/// (VTI-OPS-066).
///
/// The expiry is the close of the delivery window and no later — a document
/// stated to stand longer than its sender pursues it asks the recipient to
/// remember it for nothing — counted from the document's `issuedAt` (or `now`
/// without one) and rounded down to whole seconds. An `expiresAt` the
/// document already states is kept where it is earlier: the task said the
/// request lapses then. Refused on a signed document, whose proof the change
/// would break.
pub fn state_delivery_expiry(
    doc: &mut Value,
    deliver_by: Duration,
    now: std::time::SystemTime,
) -> Result<(), AppError> {
    let obj = doc
        .as_object_mut()
        .ok_or_else(|| AppError::Validation("a Trust Task document is a JSON object".into()))?;
    if obj.contains_key("proof") {
        return Err(AppError::Internal(
            "the delivery expiry is stated before signing; this document is already signed".into(),
        ));
    }
    let from = obj
        .get("issuedAt")
        .and_then(Value::as_str)
        .and_then(|s| affinidi_time::parse_rfc3339(s).ok())
        .unwrap_or(now);
    let out_of_range = || AppError::Validation("the delivery window is out of range".into());
    let deadline = from
        .checked_add(deliver_by)
        .map(vta_sdk::tt_time::truncate_to_seconds)
        .ok_or_else(out_of_range)?;
    // Written before anything changes: a deadline RFC 3339 cannot write is
    // refused, never stated as something else.
    let deadline_text = vta_sdk::tt_time::rfc3339_secs(deadline).map_err(|_| out_of_range())?;
    let stated = obj
        .get("expiresAt")
        .and_then(Value::as_str)
        .and_then(|s| affinidi_time::parse_rfc3339(s).ok());
    if stated.is_some_and(|t| t <= deadline) {
        return Ok(());
    }
    obj.insert("expiresAt".into(), Value::String(deadline_text));
    Ok(())
}

/// A **new attempt** at `previous` (SPEC §8.4): a fresh `id`, a fresh
/// `issuedAt`, no `proof` — sign it before sending — and every other member
/// unchanged, including any `idempotencyKey`, which every attempt at one
/// logical operation must carry (VTI-OPS-064).
///
/// The attempt stays in `previous`'s thread. Where `previous` carried a
/// `threadId` it is kept; where `previous` opened the thread, SPEC §4.9 names
/// that thread by `previous`'s `id`, so the attempt carries that `id` as its
/// `threadId`. Without it a new attempt would open a new exchange, and an
/// answer keyed to the original — a presentation challenge committed to the
/// original `id`, a reply the sender waits on — would never correlate.
///
/// `issuedAt` is whole seconds (VTI-KEY-107). Refused when `previous` states an
/// `expiresAt` that has passed: the producer said the request lapses then, and
/// a new attempt would override it.
pub fn new_attempt(previous: &Value, now: std::time::SystemTime) -> Result<Value, AppError> {
    let obj = previous
        .as_object()
        .ok_or_else(|| AppError::Validation("a Trust Task document is a JSON object".into()))?;
    let previous_id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AppError::Validation("the document carries no id".into()))?;
    if let Some(stated) = obj.get("expiresAt").and_then(Value::as_str)
        && affinidi_time::parse_rfc3339(stated).is_ok_and(|expires_at| expires_at <= now)
    {
        return Err(AppError::Validation(format!(
            "{previous_id} lapsed at its own expiresAt ({stated}); a new attempt would \
             outlive what its producer asked"
        )));
    }
    let mut next = obj.clone();
    if !next.contains_key("threadId") {
        next.insert("threadId".into(), Value::String(previous_id.to_string()));
    }
    next.insert(
        "id".into(),
        Value::String(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
    );
    next.insert(
        "issuedAt".into(),
        Value::String(
            vta_sdk::tt_time::rfc3339_secs(now)
                .map_err(|e| AppError::Validation(format!("issuedAt cannot be written: {e}")))?,
        ),
    );
    next.remove("proof");
    Ok(Value::Object(next))
}

/// Whether [`reissue`] could replace the push's document now — checked before a
/// sweep sets out to, so a push that cannot re-issue (no signer, spent, or past
/// its own `expiresAt`) waits quietly instead of warning every pass.
fn may_reissue(ctx: &PushContext<'_>, record: &PushRecord, now: std::time::SystemTime) -> bool {
    let lapsed = record
        .document
        .get("expiresAt")
        .and_then(Value::as_str)
        .and_then(|s| affinidi_time::parse_rfc3339(s).ok())
        .is_some_and(|t| t <= now);
    ctx.reissuer.is_some() && record.reissues < MAX_REISSUES && !lapsed
}

/// Replace the push's document with a signed new attempt at it. `false` — and
/// the document unchanged — when this node cannot sign one, the push has spent
/// [`MAX_REISSUES`], or the document may not be re-issued; the caller then
/// carries on with what it has, which is what the engine did before it could
/// re-issue at all.
async fn reissue(ctx: &PushContext<'_>, record: &mut PushRecord) -> bool {
    reissue_with(ctx, record, true).await
}

/// [`reissue`]; `counted` holds it to [`MAX_REISSUES`]. A push made with
/// [`push_trust_task_until_answered`] issues one new attempt per scheduled
/// attempt, bounded by its schedule and deadline instead, so those are not
/// counted.
async fn reissue_with(ctx: &PushContext<'_>, record: &mut PushRecord, counted: bool) -> bool {
    let Some(signer) = ctx.reissuer else {
        warn!(
            push = %record.id,
            recipient = %record.recipient,
            "push document is past its acceptance window and this node cannot re-issue it; \
             the recipient will refuse it as expired"
        );
        return false;
    };
    if counted && record.reissues >= MAX_REISSUES {
        warn!(
            push = %record.id,
            recipient = %record.recipient,
            reissues = record.reissues,
            "push has issued as many new attempts as it may; sending the document it has"
        );
        return false;
    }
    let mut next = match new_attempt(&record.document, affinidi_time::now()) {
        Ok(next) => next,
        Err(e) => {
            warn!(push = %record.id, error = %e, "cannot issue a new attempt at the push");
            return false;
        }
    };
    if let Err(e) = signer.sign_new_attempt(&record.document, &mut next).await {
        warn!(push = %record.id, error = %e, "could not sign a new attempt at the push");
        return false;
    }
    let previous = record
        .document
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let next_id = next
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    record.document = next;
    if counted {
        record.reissues += 1;
    }
    info!(
        push = %record.id,
        recipient = %record.recipient,
        previous = %previous,
        next = %next_id,
        "push outlived its document's acceptance window; issued a new attempt"
    );
    true
}

/// What the recipient's DID document says it can be reached over.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Reach {
    tsp_mediator: Option<String>,
    didcomm: bool,
    rest_base: Option<String>,
}

impl Reach {
    fn advertises_anything(&self) -> bool {
        self.tsp_mediator.is_some() || self.didcomm || self.rest_base.is_some()
    }

    fn from_document(doc: &Value) -> Self {
        let caps = ServiceCapabilities::from_did_document(doc);
        Reach {
            tsp_mediator: caps.tsp,
            didcomm: caps.didcomm.is_some(),
            rest_base: trust_task_https_base(doc),
        }
    }
}

/// The `TrustTaskHTTPS` service endpoint, if advertised. REST reaches a peer
/// only through this type: it is the one that claims to accept Trust Task
/// documents, and an application REST API advertised under another type never
/// agreed to (HTTPS binding 0.2 §6.2).
///
/// An endpoint that is not `https://` (or `http://` to an exact loopback host
/// — [`vta_sdk::protocol::matching::is_https_or_loopback`]) is refused and logged, the same
/// rule [`ServiceCapabilities::from_did_document`] applies to a `VTARest`/
/// `TrustTaskHTTPS` candidate: a peer advertising plain `http://` must not
/// receive a signed Trust Task in the clear. The refusal makes this function
/// report no REST endpoint at all — `plan`/`choose` then simply do not offer
/// REST for this peer, and the push fails closed if no other transport is
/// shared.
fn trust_task_https_base(doc: &Value) -> Option<String> {
    let uri = doc.get("service")?.as_array()?.iter().find_map(|svc| {
        let typed = match svc.get("type")? {
            Value::String(t) => t == TRUST_TASK_HTTPS_SERVICE_TYPE,
            Value::Array(ts) => ts
                .iter()
                .any(|t| t.as_str() == Some(TRUST_TASK_HTTPS_SERVICE_TYPE)),
            _ => false,
        };
        if !typed {
            return None;
        }
        match svc.get("serviceEndpoint")? {
            Value::String(uri) if !uri.is_empty() => Some(uri.clone()),
            Value::Object(o) => o.get("uri").and_then(Value::as_str).map(str::to_string),
            _ => None,
        }
    })?;
    if vta_sdk::protocol::matching::is_https_or_loopback(&uri) {
        Some(uri)
    } else {
        let did = doc.get("id").and_then(|v| v.as_str()).unwrap_or_default();
        warn!(
            did,
            endpoint = %uri,
            "ignoring a plaintext http:// TrustTaskHTTPS endpoint advertised to a non-loopback host"
        );
        None
    }
}

/// What this node can send over right now.
struct Ours {
    tsp: bool,
    didcomm: bool,
    rest: bool,
}

fn ours(ctx: &PushContext<'_>) -> Ours {
    let messaging_up = ctx.messaging.is_some();
    Ours {
        tsp: messaging_up && ctx.tsp,
        didcomm: messaging_up,
        rest: true,
    }
}

/// The transports to try, in order, for `recipient`: the ones both sides
/// speak, TSP > DIDComm > REST.
///
/// A recipient that advertises no transport at all — a `did:key` wallet — is
/// reached over DIDComm through the node's own mediator. One that advertises
/// transports this node cannot use is refused: never a silent downgrade past
/// what the peer said it speaks.
///
/// `until_answered` plans a push that repeats until answered by what the
/// recipient last spoke ([`Learned::for_answered`]); any other push by
/// freshness alone.
async fn plan(
    ctx: &PushContext<'_>,
    recipient: &str,
    until_answered: bool,
) -> Result<(Vec<Protocol>, Reach), AppError> {
    let reach = resolve_reach(ctx, recipient).await;
    let ours = ours(ctx);
    let learned = match ctx.learned_tsp {
        Some(seen) if until_answered => Learned::for_answered(seen, recipient),
        Some(seen) => Learned::fresh_only(seen, recipient),
        None => Learned::default(),
    };
    let plan = choose(&reach, &ours, learned);
    if plan.is_empty() {
        return Err(AppError::Validation(format!(
            "no matching protocol for {recipient}: it advertises {} and this node can \
             send over {}",
            describe_reach(&reach),
            describe_ours(&ours)
        )));
    }
    Ok((plan, reach))
}

/// What this node has learned about a recipient whose document advertises
/// nothing, as it bears on the plan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Learned {
    /// Try TSP first, DIDComm behind it.
    tsp_first: bool,
    /// Try TSP after DIDComm.
    tsp_behind: bool,
}

impl Learned {
    /// Any push: TSP first only on a fresh sighting, so a phone that toggled
    /// back to DIDComm is never held on a silent TSP attempt for long.
    fn fresh_only(seen: &TspReachability, did: &str) -> Self {
        Self {
            tsp_first: seen.fresh(did),
            tsp_behind: false,
        }
    }

    /// A push that repeats until answered: by the transport the recipient last
    /// spoke, however long ago (within the sighting horizon) and across
    /// restarts — TSP first when that was TSP, and behind DIDComm when it has
    /// spoken TSP at all. Its rounds are short, so a stale guess costs one
    /// round, not the deadline.
    fn for_answered(seen: &TspReachability, did: &str) -> Self {
        let tsp_first = seen.fresh(did) || seen.last_seen(did) == Some(SeenOn::Tsp);
        Self {
            tsp_first,
            tsp_behind: !tsp_first && seen.ever_tsp(did),
        }
    }
}

/// The transports both sides speak, TSP > DIDComm > REST.
///
/// A recipient that advertises nothing is reached over DIDComm through this
/// node's mediator — over TSP first when [`Learned`] says so, and over TSP
/// after DIDComm when it says that. DIDComm stays behind TSP in the first
/// plan, because a peer that switched back to DIDComm since gives no error on
/// TSP, only silence, and escalation is what recovers from silence.
fn choose(reach: &Reach, ours: &Ours, learned: Learned) -> Vec<Protocol> {
    let mut plan = Vec::new();
    for p in Protocol::PREFERENCE_ORDER {
        let both = match p {
            Protocol::Tsp => ours.tsp && reach.tsp_mediator.is_some(),
            Protocol::Didcomm => ours.didcomm && reach.didcomm,
            Protocol::Rest => ours.rest && reach.rest_base.is_some(),
        };
        if both {
            plan.push(p);
        }
    }
    if plan.is_empty() && !reach.advertises_anything() {
        if ours.tsp && learned.tsp_first {
            plan.push(Protocol::Tsp);
        }
        if ours.didcomm {
            plan.push(Protocol::Didcomm);
        }
        if ours.tsp && learned.tsp_behind && !learned.tsp_first {
            plan.push(Protocol::Tsp);
        }
    }
    plan
}

fn describe_reach(r: &Reach) -> String {
    let mut v = Vec::new();
    if r.tsp_mediator.is_some() {
        v.push("tsp");
    }
    if r.didcomm {
        v.push(DIDCOMM_SERVICE_TYPE);
    }
    if r.rest_base.is_some() {
        v.push(TRUST_TASK_HTTPS_SERVICE_TYPE);
    }
    if v.is_empty() {
        "nothing".into()
    } else {
        v.join(", ")
    }
}

fn describe_ours(o: &Ours) -> String {
    let mut v = Vec::new();
    if o.tsp {
        v.push("tsp");
    }
    if o.didcomm {
        v.push("didcomm");
    }
    if o.rest {
        v.push("rest");
    }
    v.join(", ")
}

/// Resolve the recipient's advertised transports. An unresolvable DID reads as
/// advertising nothing — the same as a `did:key` — so a push to it still goes
/// the way pushes always went, over the shared mediator. Bounded (VTI-TRN-050).
async fn resolve_reach(ctx: &PushContext<'_>, recipient: &str) -> Reach {
    let Some(resolver) = ctx.resolver else {
        return Reach::default();
    };
    match tokio::time::timeout(Duration::from_secs(15), resolver.resolve(recipient)).await {
        Ok(Ok(resolved)) => serde_json::to_value(&resolved.doc)
            .map(|doc| Reach::from_document(&doc))
            .unwrap_or_default(),
        Ok(Err(e)) => {
            debug!(recipient, error = %e, "could not resolve the push recipient; using the shared mediator");
            Reach::default()
        }
        Err(_) => {
            debug!(
                recipient,
                "resolving the push recipient timed out; using the shared mediator"
            );
            Reach::default()
        }
    }
}

/// Push a **signed** Trust Task document to `recipient`, over the best
/// transport both sides speak, durably, with escalation to the next transport
/// when an attempt produces no evidence of delivery.
///
/// `Ok` means the first attempt is durably queued (VTI-TRN-030) — not that it
/// was delivered. The outcome is recorded by [`sweep`].
pub async fn push_trust_task(
    ctx: &PushContext<'_>,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
) -> Result<String, AppError> {
    push(ctx, recipient, document, deliver_by, false).await
}

/// [`push_trust_task`] for a document the recipient must **answer** — an HCP
/// revocation notice, which counts as delivered only when the client
/// acknowledges it (hcp.md §8; `hcp/grants/revoked`, "Delivery rules carried
/// from HCP"). The same engine, one retry owner, with one difference: delivery
/// evidence — a mediator's hand-off, a collection, a receipt, a 2xx — does not
/// settle the push. Each attempt that settles, delivered or not, is followed by
/// another after [`answer_backoff`], every one a **new attempt** (a fresh `id`
/// and `issuedAt`, signed again by the node's [`PushReissuer`], the `threadId`
/// and payload unchanged), until:
///
/// - the node no longer owes it ([`PushReissuer::still_owed`]: the recipient
///   acknowledged it, or refused it for good) — [`WITHDRAWN`]; or
/// - `deliver_by` passes, or comes before the next attempt would start —
///   [`UNANSWERED`]. No attempt is queued after it, and
///   the attempt in flight is never given a window past it.
///
/// Escalation across transports works as for any push.
pub async fn push_trust_task_until_answered(
    ctx: &PushContext<'_>,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
) -> Result<String, AppError> {
    push(ctx, recipient, document, deliver_by, true).await
}

async fn push(
    ctx: &PushContext<'_>,
    recipient: &str,
    document: Value,
    deliver_by: Duration,
    until_answered: bool,
) -> Result<String, AppError> {
    let (plan, reach) = plan(ctx, recipient, until_answered).await?;
    let id = uuid::Uuid::new_v4().to_string();
    let mut remaining = plan;
    let current = remaining.remove(0);
    let mut record = PushRecord {
        id: id.clone(),
        recipient: recipient.to_string(),
        document,
        remaining,
        current,
        attempt_key: String::new(),
        attempt: 0,
        peer_tsp_mediator: reach.tsp_mediator,
        rest_base: reach.rest_base,
        deadline_ms: now_ms().saturating_add(deliver_by.as_millis() as u64),
        queued_at_ms: 0,
        resent_on_reconnect: None,
        outcome: None,
        reissues: 0,
        until_answered: until_answered.then(|| UntilAnswered::round(1, now_ms())),
    };
    // An attempt that cannot even be queued moves straight on; only when no
    // transport will take it is the push refused.
    loop {
        match queue_attempt(ctx, &mut record, None).await {
            Ok(()) => break,
            Err(e) if !record.remaining.is_empty() => {
                warn!(
                    recipient,
                    via = %record.current,
                    error = %e,
                    "could not queue a push on its preferred transport; trying the next"
                );
                record.current = record.remaining.remove(0);
                record.attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
    info!(recipient, via = %record.current, push = %id, "trust-task push queued");
    Ok(id)
}

/// How a push ended, once it has: `(delivered, via, evidence)`, where
/// `evidence` is the class the delivery rests on (VTI-TRN-041). `None` while
/// it is still in flight, or once its record has been swept.
pub async fn outcome(
    records: &KeyspaceHandle,
    id: &str,
) -> Result<Option<(bool, Protocol, String)>, AppError> {
    Ok(load_record(records, id)
        .await?
        .and_then(|r| r.outcome)
        .map(|o| (o.delivered, o.via, o.evidence)))
}

/// The `threadId` of every push not yet settled: an attempt in flight, or one
/// waiting for its next attempt. A push the engine has ended, and a push whose
/// document carries no `threadId`, is not listed.
///
/// For a node that starts a push again for a thread whose first push may never
/// have been queued (an HCP revocation notice): it pushes only a thread not
/// listed here, so the engine stays the one retry owner of each thread.
pub async fn unsettled_threads(
    records: &KeyspaceHandle,
) -> Result<std::collections::HashSet<String>, AppError> {
    let mut threads = std::collections::HashSet::new();
    for (_, bytes) in records
        .prefix_iter_raw(RECORD_PREFIX.as_bytes().to_vec())
        .await?
    {
        let Ok(record) = serde_json::from_slice::<PushRecord>(&bytes) else {
            continue;
        };
        if record.outcome.is_some() {
            continue;
        }
        if let Some(thread) = record.document.get("threadId").and_then(Value::as_str) {
            threads.insert(thread.to_owned());
        }
    }
    Ok(threads)
}

/// Queue the attempt `record.current`, and store the record.
///
/// `window_end_ms` pins when the attempt's window closes, for an attempt that
/// supersedes one on the same transport: the transport keeps the window it was
/// given, rather than a fresh one each time its document is renewed — which,
/// for a transport refusing every hop, would hold the push on it forever.
/// `None` gives the attempt its share of what is left of the deadline.
///
/// A document already past its acceptance window is replaced by a new attempt
/// first (see the module docs): whatever the reason this attempt is late, the
/// document it would carry is one every VTI consumer refuses.
async fn queue_attempt(
    ctx: &PushContext<'_>,
    record: &mut PushRecord,
    window_end_ms: Option<u64>,
) -> Result<(), AppError> {
    if past_acceptance(&record.document, affinidi_time::now()) {
        reissue(ctx, record).await;
    }
    let messaging = ctx.messaging;
    let now = now_ms();
    let window_ms = attempt_window_ms(record, now, window_end_ms);
    let window = Duration::from_millis(window_ms);
    record.attempt_key = format!("{}:{}:{}", record.id, record.attempt, record.current);
    record.queued_at_ms = now;
    if record.current == Protocol::Tsp
        && record.until_answered.is_some()
        && let Some(seen) = ctx.learned_tsp
    {
        seen.watch(&record.recipient);
    }
    // The record is written before the attempt is queued, so a transport that
    // drains the entry at once finds what it has to send.
    store_record(ctx, record).await?;

    let delivery = Delivery::Guaranteed {
        idempotency_key: Some(record.attempt_key.clone()),
        ordering_key: None,
        deliver_by: window,
    };
    let messaging = messaging
        .ok_or_else(|| AppError::Internal("messaging not running — cannot push".into()))?;
    match record.current {
        Protocol::Didcomm => {
            let envelope = affinidi_tdk::didcomm::Message::build(
                format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                TRUST_TASK_ENVELOPE_TYPE.to_string(),
                record.document.clone(),
            )
            .from(messaging.own_did.to_string())
            .to(record.recipient.clone())
            .finalize();
            // Ask the recipient's delivery layer for a receipt under the
            // attempt's own outbox key, so the receipt settles this entry and
            // no other (VTI-TRN-060). Not derived from the content, and every
            // retry of the attempt carries the same id.
            let envelope =
                affinidi_tdk::messaging::delivery::request_receipt(envelope, &record.attempt_key)
                    .map_err(|e| AppError::Internal(format!("ask for a receipt: {e}")))?;
            let packed = crate::didcomm_pack::pack_authcrypt(
                messaging.atm,
                &envelope,
                &record.recipient,
                messaging.own_did,
            )
            .await
            .map_err(|e| {
                AppError::Internal(format!("DIDComm pack for {} failed: {e}", record.recipient))
            })?;
            messaging
                .service
                .send(&record.recipient, packed.into_bytes(), delivery)
                .await
                .map_err(|e| AppError::Internal(format!("queue DIDComm push: {e}")))?;
        }
        Protocol::Tsp | Protocol::Rest => {
            let transport = if record.current == Protocol::Tsp {
                TSP_TRANSPORT_ID
            } else {
                REST_TRANSPORT_ID
            };
            // The id only: the transport reads the document from the encrypted
            // record at send time, so the outbox holds nothing readable.
            messaging
                .service
                .send_via(
                    transport,
                    &record.recipient,
                    record.id.clone().into_bytes(),
                    delivery,
                )
                .await
                .map_err(|e| AppError::Internal(format!("queue {} push: {e}", record.current)))?;
        }
    }
    Ok(())
}

/// How long the attempt `record.current`, queued at `now`, waits for evidence.
///
/// `window_end_ms` pins it for an attempt superseding one on the same
/// transport. Otherwise the last transport gets whatever is left, and every
/// other one its share of it, capped at [`ATTEMPT_WINDOW`], so a short deadline
/// still leaves room to escalate: a 15-minute consent request tries each of
/// three transports for five minutes, where taking the whole deadline first
/// would never reach the second. For a push that repeats until answered,
/// "what is left" is what is left of its round, so the next round comes on
/// its schedule however long the deadline: a silent attempt never holds the
/// rounds back (HCP 9.9); its attempts get at least [`MIN_ATTEMPT_WINDOW`]
/// unless the deadline is nearer.
fn attempt_window_ms(record: &PushRecord, now: u64, window_end_ms: Option<u64>) -> u64 {
    if let Some(end) = window_end_ms {
        return end.saturating_sub(now).max(1_000);
    }
    let deadline_left = record.deadline_ms.saturating_sub(now).max(1_000);
    // Never past the deadline. A push that repeats until answered also gives
    // each attempt long enough to be judged, since its round, not its
    // deadline, bounds the windows; a plain push keeps its shares as they were.
    let floor = if record.until_answered.is_some() {
        (MIN_ATTEMPT_WINDOW.as_millis() as u64).min(deadline_left)
    } else {
        1_000
    };
    let budget_end_ms = record
        .until_answered
        .and_then(|u| u.round_ends_ms)
        .map_or(record.deadline_ms, |end| end.min(record.deadline_ms));
    let remaining_ms = budget_end_ms.saturating_sub(now).max(floor);
    if record.remaining.is_empty() {
        remaining_ms
    } else {
        let share = remaining_ms / (record.remaining.len() as u64 + 1);
        share
            .min(ATTEMPT_WINDOW.as_millis() as u64)
            .max(floor)
            .min(remaining_ms)
    }
}

async fn store_record(ctx: &PushContext<'_>, record: &PushRecord) -> Result<(), AppError> {
    ctx.records.insert(record_key(&record.id), record).await
}

async fn load_record(ks: &KeyspaceHandle, id: &str) -> Result<Option<PushRecord>, AppError> {
    ks.get(record_key(id)).await
}

/// One pass over every push: settle what has evidence, escalate what has none,
/// and drop finished records past their retention. The retention sweeper runs
/// it on a timer.
pub async fn sweep(ctx: &PushContext<'_>) -> Result<(), AppError> {
    use affinidi_messaging_delivery::OutboxStore as _;
    let Some(messaging) = ctx.messaging else {
        return Ok(());
    };
    let outbox = crate::outbox_store::VtiOutboxStore::new(ctx.outbox.clone());
    let receipt_reach = messaging.service.receipt_reach();
    if let Some(seen) = ctx.learned_tsp
        && let Err(e) = seen.persist(ctx.records).await
    {
        warn!(error = %e, "could not persist transport sightings; retrying next pass");
    }
    let now = now_ms();
    // The recipients a TSP frame from which should wake the next pass.
    let mut watched = std::collections::HashSet::new();
    for (_, bytes) in ctx
        .records
        .prefix_iter_raw(RECORD_PREFIX.as_bytes().to_vec())
        .await?
    {
        let Ok(mut record) = serde_json::from_slice::<PushRecord>(&bytes) else {
            continue;
        };
        if let Some(outcome) = &record.outcome {
            if now.saturating_sub(outcome.at_ms) > FINISHED_RETENTION.as_millis() as u64 {
                ctx.records.remove(record_key(&record.id)).await?;
            }
            continue;
        }
        if record.until_answered.is_some() && !answer_pass(ctx, &outbox, &mut record, now).await? {
            continue;
        }
        let entry = outbox
            .get(&record.attempt_key)
            .await
            .map_err(|e| AppError::Internal(format!("read push delivery state: {e}")))?;
        // An attempt still queued or sent at its own deadline has produced no
        // evidence in its window. Treated here, rather than after the delivery
        // layer's own settle pass, so escalation is not held for it.
        let expired = entry.as_ref().is_some_and(|e| now >= e.deliver_by_ms);
        let observed = entry.as_ref().is_some_and(|e| e.outbox_observed);
        let window_end_ms = entry.as_ref().map(|e| e.deliver_by_ms);
        let failed_sends = entry.as_ref().map_or(0, |e| e.attempts);
        let no_evidence_path = entry
            .as_ref()
            .is_some_and(|e| no_evidence_path(e, &receipt_reach, now));
        // A relayed entry is never polled, so only a receipt settles it.
        let delivered_by = if entry
            .as_ref()
            .is_some_and(|e| e.scope == DeliveryScope::Relayed)
        {
            RECEIPT
        } else {
            "collected"
        };
        let entry_state = entry.map(|e| e.state);
        let clock = affinidi_time::now();
        if !expired && resend_on_reconnect(ctx, &record, entry_state, now) {
            if resend(ctx, &mut record, window_end_ms).await? {
                continue;
            }
        } else if !expired
            && awaits_reconnect(
                ctx,
                &record,
                entry_state.map(|s| {
                    if s == OutboxState::Queued {
                        OutboxState::Sent
                    } else {
                        s
                    }
                }),
            )
        {
            // Queued too: the drain hands it off before the next pass.
            watched.insert(record.recipient.clone());
        }
        if !expired
            && replan_on_sighting(ctx, &record, entry_state, now)
            && move_to_tsp(ctx, &outbox, &mut record).await?
        {
            continue;
        }
        match entry_state {
            // The transport keeps refusing the hand-off. That is a definitive
            // answer, not silence, so the push moves on now rather than at the
            // end of its window (`FAILED_SENDS_BEFORE_ESCALATION`). Ahead of the
            // re-issue arm below: re-signing a document for a transport that
            // cannot send it gains nothing, and the escalated attempt re-issues
            // anyway if it has to.
            state
                if !expired
                    && failed_before_window(state, failed_sends, !record.remaining.is_empty()) =>
            {
                escalate_after_failures(ctx, &outbox, &mut record, failed_sends).await?;
            }
            // Collected, but only after every VTI consumer had stopped
            // accepting the document: the recipient was offline past the
            // window, is online now, and refused what it collected. Collection
            // is evidence of the first and not of acceptance, so a new attempt
            // follows on the transport the recipient just proved it reads.
            Some(OutboxState::Delivered)
                if record.current != Protocol::Rest
                    && now < record.deadline_ms
                    && refused_when_collected(&record.document, clock)
                    && may_reissue(ctx, &record, clock) =>
            {
                warn!(
                    push = %record.id,
                    recipient = %record.recipient,
                    via = %record.current,
                    "push collected after its acceptance window closed; the recipient refused \
                     it as expired, so a new attempt follows"
                );
                if reissue(ctx, &mut record).await {
                    record.attempt += 1;
                    if let Err(e) = queue_attempt(ctx, &mut record, None).await {
                        warn!(push = %record.id, error = %e, "could not queue the new attempt");
                        escalate(ctx, &mut record).await?;
                    }
                } else {
                    finish(ctx, &mut record, true, "collected").await?;
                }
            }
            Some(OutboxState::Delivered) => {
                finish(ctx, &mut record, true, delivered_by).await?;
            }
            // REST has no collection signal, and needs none: a 2xx is the
            // recipient's own server acknowledging the document.
            Some(OutboxState::Sent) if record.current == Protocol::Rest => {
                let _ = messaging.service.confirm(&record.attempt_key).await;
                finish(ctx, &mut record, true, "reply").await?;
            }
            // Still waiting to be handed off — the mediator or the recipient's
            // server has refused every hop so far — and its document has now
            // crossed the acceptance window, so the hop that finally succeeds
            // would carry a refused document. Superseded by a new attempt on
            // the same transport, inside the same window.
            //
            // Not a `Sent` attempt: that copy is sealed and held by a mediator,
            // out of this node's reach, and a copy per window for an offline
            // recipient would fill the mediator's queue for them. The arm above
            // picks it up when it is collected.
            Some(OutboxState::Queued)
                if !expired
                    && past_acceptance(&record.document, clock)
                    && may_reissue(ctx, &record, clock) =>
            {
                if reissue(ctx, &mut record).await {
                    record.attempt += 1;
                    if let Err(e) = queue_attempt(ctx, &mut record, window_end_ms).await {
                        warn!(push = %record.id, error = %e, "could not queue the new attempt");
                        escalate(ctx, &mut record).await?;
                    }
                }
            }
            Some(OutboxState::Queued | OutboxState::Sent) if !expired => {}
            // Not in the outbox. Just queued, and the entry is not written yet:
            // wait. Long past that: the enqueue never happened (the process
            // died between the record and the entry), so queue this same
            // attempt again rather than give up on a transport never tried.
            None if now.saturating_sub(record.queued_at_ms) < ENQUEUE_GRACE.as_millis() as u64 => {}
            None => {
                warn!(
                    push = %record.id,
                    attempt = %record.attempt_key,
                    "push attempt was never queued; queuing it again"
                );
                if let Err(e) = queue_attempt(ctx, &mut record, None).await {
                    warn!(push = %record.id, error = %e, "could not re-queue the push");
                    escalate(ctx, &mut record).await?;
                }
            }
            // Handed off, relayed to the recipient's own mediator, and the
            // recipient is not known to send receipts: its window passed with
            // no evidence class ever available. Recorded, not escalated
            // (VTI-TRN-042 as amended, VTI-TRN-064).
            Some(OutboxState::Sent | OutboxState::Unconfirmed) if no_evidence_path => {
                finish(ctx, &mut record, false, UNCONFIRMABLE).await?;
            }
            Some(OutboxState::Queued | OutboxState::Sent)
            | Some(OutboxState::Failed | OutboxState::Unconfirmed) => {
                // Why this attempt is being given up on — the one fact needed
                // to tell a lost message from a slow one afterwards.
                debug!(
                    push = %record.id,
                    attempt = %record.attempt_key,
                    state = ?entry_state,
                    expired,
                    observed,
                    "push attempt ended without delivery evidence"
                );
                escalate(ctx, &mut record).await?;
            }
            // A state this build does not know yet: wait rather than escalate,
            // which could send a second copy of something already delivered.
            Some(_) => {}
        }
    }
    if let Some(seen) = ctx.learned_tsp {
        seen.set_watched(watched);
    }
    Ok(())
}

/// No evidence inside the attempt's window: re-resolve the recipient and try
/// the next transport it offers (VTI-TRN-042). "A dead mediator is not a dead
/// peer", so the re-resolution comes first.
async fn escalate(ctx: &PushContext<'_>, record: &mut PushRecord) -> Result<(), AppError> {
    if now_ms() >= record.deadline_ms {
        return finish(ctx, record, false, "none").await;
    }
    // A recipient that now offers nothing we speak leaves nothing to escalate to.
    let (next, reach) = next_transports(ctx, record).await;
    record.peer_tsp_mediator = reach.tsp_mediator;
    record.rest_base = reach.rest_base;
    if next.is_empty() {
        return finish(ctx, record, false, "none").await;
    }
    warn!(
        recipient = %record.recipient,
        from = %record.current,
        to = %next[0],
        "push produced no delivery evidence in its window; escalating"
    );
    move_to(ctx, record, next).await
}

/// The attempt in flight has failed [`FAILED_SENDS_BEFORE_ESCALATION`] hand-offs
/// inside its window: move to the next transport the recipient still offers
/// now, rather than when the window closes (VTI-TRN-042 — a transport that
/// refuses is one that "yields no evidence", and there is no reason to wait for
/// more refusals).
///
/// Unlike [`escalate`], running out of transports here does not finish the
/// push: the attempt in flight is still being retried and still inside its
/// window, so it is left to carry on, and the window decides as it always did.
async fn escalate_after_failures(
    ctx: &PushContext<'_>,
    outbox: &crate::outbox_store::VtiOutboxStore,
    record: &mut PushRecord,
    failed_sends: u32,
) -> Result<(), AppError> {
    let (next, reach) = next_transports(ctx, record).await;
    if next.is_empty() {
        debug!(
            push = %record.id,
            via = %record.current,
            failed_sends,
            "push attempt keeps failing but the recipient offers no other transport; retrying it"
        );
        return Ok(());
    }
    // Stop the delivery layer retrying the attempt being left, so the push has
    // one attempt in flight. A hand-off racing this can still land; the
    // recipient deduplicates by document id (VTI-TRN-043), and that attempt's
    // evidence is no longer read.
    abandon_attempt(outbox, &record.attempt_key).await;
    record.peer_tsp_mediator = reach.tsp_mediator;
    record.rest_base = reach.rest_base;
    warn!(
        recipient = %record.recipient,
        from = %record.current,
        to = %next[0],
        failed_sends,
        "push attempt's hand-off keeps failing; escalating before its window closes"
    );
    move_to(ctx, record, next).await
}

/// What is left of the push's plan, kept only where the recipient — resolved
/// again, since "a dead mediator is not a dead peer" — still offers it, and
/// never the transport of the attempt in flight. With what it resolved to.
async fn next_transports(ctx: &PushContext<'_>, record: &PushRecord) -> (Vec<Protocol>, Reach) {
    let (fresh, reach) = plan(ctx, &record.recipient, record.until_answered.is_some())
        .await
        .unwrap_or_default();
    let tried = record.current;
    let next = record
        .remaining
        .iter()
        .copied()
        .filter(|p| *p != tried && fresh.contains(p))
        .collect();
    (next, reach)
}

/// Queue the first of `next` as the push's attempt in flight.
async fn move_to(
    ctx: &PushContext<'_>,
    record: &mut PushRecord,
    next: Vec<Protocol>,
) -> Result<(), AppError> {
    record.remaining = next;
    record.current = record.remaining.remove(0);
    record.attempt += 1;
    if let Err(e) = queue_attempt(ctx, record, None).await {
        warn!(recipient = %record.recipient, error = %e, "could not queue the escalated push");
        return finish(ctx, record, false, "none").await;
    }
    Ok(())
}

/// Whether the attempt in flight waits on its recipient coming back on TSP: an
/// attempt at a push made with [`push_trust_task_until_answered`], over TSP,
/// handed off with no evidence yet, and not itself a resend.
fn awaits_reconnect(
    ctx: &PushContext<'_>,
    record: &PushRecord,
    state: Option<OutboxState>,
) -> bool {
    ctx.learned_tsp.is_some()
        && record.until_answered.is_some()
        && record.current == Protocol::Tsp
        && state == Some(OutboxState::Sent)
        && record.resent_on_reconnect != Some(record.attempt)
}

/// Whether the attempt in flight should be sent again now, on TSP: it
/// [awaits a reconnect](awaits_reconnect), and its recipient has sent this
/// node a TSP frame at least [`RESEND_AFTER_RECONNECT`] after it was queued.
/// The recipient's own session to its mediator is not visible to this node;
/// a proven TSP frame from it after the send is the first sign of a session
/// newer than the one the attempt may have been lost on. A copy handed off
/// to a session that then dropped is otherwise only replaced by the next
/// round, a minute or more later.
fn resend_on_reconnect(
    ctx: &PushContext<'_>,
    record: &PushRecord,
    state: Option<OutboxState>,
    now: u64,
) -> bool {
    let Some(seen) = ctx.learned_tsp else {
        return false;
    };
    let after = record
        .queued_at_ms
        .saturating_add(RESEND_AFTER_RECONNECT.as_millis() as u64);
    awaits_reconnect(ctx, record, state)
        && now >= after
        && seen.tsp_seen_after(&record.recipient, after)
}

/// Send the attempt in flight again on TSP, as a new document (a fresh `id`,
/// `issuedAt` and proof, on the same thread, as every attempt at such a push
/// is), inside the window the attempt was given. The copy already handed off
/// stays with the mediator. `false` when no new document can be signed, so
/// the ordinary pass judges the attempt.
async fn resend(
    ctx: &PushContext<'_>,
    record: &mut PushRecord,
    window_end_ms: Option<u64>,
) -> Result<bool, AppError> {
    if !reissue_with(ctx, record, false).await {
        return Ok(false);
    }
    record.attempt += 1;
    record.resent_on_reconnect = Some(record.attempt);
    info!(
        push = %record.id,
        recipient = %record.recipient,
        "push recipient back on TSP since its attempt was handed off; sending it again"
    );
    if let Err(e) = queue_attempt(ctx, record, window_end_ms).await {
        warn!(push = %record.id, error = %e, "could not queue the resend");
        escalate(ctx, record).await?;
    }
    Ok(true)
}

/// Whether the attempt in flight should move to TSP now: it is over DIDComm,
/// not yet collected, queued at least [`REPLAN_AFTER`] ago, and its recipient
/// has sent this node a TSP frame since it was queued — proof, newer than the
/// plan, that it is listening on TSP (VTI-TRN-042: a transport that yields no
/// evidence is left for one the recipient offers).
fn replan_on_sighting(
    ctx: &PushContext<'_>,
    record: &PushRecord,
    state: Option<OutboxState>,
    now: u64,
) -> bool {
    let Some(seen) = ctx.learned_tsp else {
        return false;
    };
    ours(ctx).tsp
        && record.current == Protocol::Didcomm
        && record.peer_tsp_mediator.is_none()
        && matches!(state, Some(OutboxState::Queued | OutboxState::Sent))
        && now.saturating_sub(record.queued_at_ms) >= REPLAN_AFTER.as_millis() as u64
        && seen.tsp_seen_after(&record.recipient, record.queued_at_ms)
}

/// Move the attempt in flight to TSP, keeping DIDComm behind it. `false` when
/// the recipient, resolved again, no longer leaves TSP to try (it now
/// advertises transports of its own), so the ordinary pass judges the attempt.
///
/// The DIDComm copy already handed off stays with the mediator; the recipient
/// deduplicates by document id (VTI-TRN-043).
async fn move_to_tsp(
    ctx: &PushContext<'_>,
    outbox: &crate::outbox_store::VtiOutboxStore,
    record: &mut PushRecord,
) -> Result<bool, AppError> {
    let Ok((fresh, reach)) = plan(ctx, &record.recipient, record.until_answered.is_some()).await
    else {
        return Ok(false);
    };
    if fresh.first() != Some(&Protocol::Tsp) {
        return Ok(false);
    }
    abandon_attempt(outbox, &record.attempt_key).await;
    record.peer_tsp_mediator = reach.tsp_mediator;
    record.rest_base = reach.rest_base;
    info!(
        push = %record.id,
        recipient = %record.recipient,
        "push recipient seen on TSP since its DIDComm attempt was queued; moving it to TSP"
    );
    move_to(ctx, record, fresh).await?;
    Ok(true)
}

/// Settle an attempt the push has moved on from, so the delivery layer stops
/// retrying it. Only a `Queued` attempt is touched: one already handed off is
/// the mediator's, and a terminal one is already settled. Best-effort — a
/// failure leaves the attempt retrying until its own window closes, which is
/// what happened before a push could move on early.
async fn abandon_attempt(outbox: &crate::outbox_store::VtiOutboxStore, attempt_key: &str) {
    use affinidi_messaging_delivery::OutboxStore as _;
    match outbox.get(attempt_key).await {
        Ok(Some(mut entry)) if entry.state == OutboxState::Queued => {
            entry.state = OutboxState::Failed;
            if let Err(e) = outbox.put(entry).await {
                warn!(attempt = %attempt_key, error = %e, "could not settle the abandoned push attempt");
            }
        }
        Ok(_) => {}
        Err(e) => {
            warn!(attempt = %attempt_key, error = %e, "could not read the abandoned push attempt")
        }
    }
}

/// Replace the document of every push `issuer` signed whose attempt is not
/// yet handed off with a new attempt at it, signed by `reissuer` with the key
/// it holds now, after `issuer`'s keys were rotated: the document already
/// signed carries a proof by a retired key, which every recipient resolving
/// the current DID document refuses. A TSP or REST attempt loads the
/// document from the record when it sends, so the queued attempt sends the
/// new one; a DIDComm attempt was queued sealed, so it is settled `Failed`
/// and [`sweep`] escalates with the new document. An attempt already handed
/// off is out of this node's hands, as for a copy a mediator holds.
///
/// Not counted against [`MAX_REISSUES`]: a key rotation, not the window,
/// makes the new attempt necessary. A push whose new attempt cannot be
/// signed is left as it was. Returns how many pushes were re-issued.
pub async fn reissue_unsent(
    records: &KeyspaceHandle,
    outbox: &KeyspaceHandle,
    reissuer: &dyn PushReissuer,
    issuer: &str,
) -> Result<usize, AppError> {
    use affinidi_messaging_delivery::OutboxStore as _;
    let outbox = crate::outbox_store::VtiOutboxStore::new(outbox.clone());
    let mut reissued = 0;
    for (_, bytes) in records
        .prefix_iter_raw(RECORD_PREFIX.as_bytes().to_vec())
        .await?
    {
        let Ok(mut record) = serde_json::from_slice::<PushRecord>(&bytes) else {
            continue;
        };
        if record.outcome.is_some()
            || record.document.get("issuer").and_then(Value::as_str) != Some(issuer)
        {
            continue;
        }
        let state = outbox
            .get(&record.attempt_key)
            .await
            .map_err(|e| AppError::Internal(format!("read push delivery state: {e}")))?
            .map(|e| e.state);
        if !matches!(state, None | Some(OutboxState::Queued)) {
            continue;
        }
        let mut next = match new_attempt(&record.document, affinidi_time::now()) {
            Ok(next) => next,
            Err(e) => {
                warn!(push = %record.id, error = %e, "cannot issue a new attempt at the push");
                continue;
            }
        };
        if let Err(e) = reissuer.sign_new_attempt(&record.document, &mut next).await {
            warn!(push = %record.id, error = %e, "could not sign a new attempt at the push");
            continue;
        }
        record.document = next;
        records.insert(record_key(&record.id), &record).await?;
        if record.current == Protocol::Didcomm && state == Some(OutboxState::Queued) {
            abandon_attempt(&outbox, &record.attempt_key).await;
        }
        info!(
            push = %record.id,
            recipient = %record.recipient,
            "a push signed by a rotated key was re-issued, signed by its successor"
        );
        reissued += 1;
    }
    Ok(reissued)
}

/// The [`PushOutcome::evidence`] of an attempt that had no evidence path.
pub const UNCONFIRMABLE: &str = "unconfirmable";

/// Whether `entry` had no class of delivery evidence available: relayed to its
/// recipient's own mediator (which this node's mediator cannot answer for),
/// and the recipient not known to send receipts — or already settled so by
/// the delivery layer's own sweep.
fn no_evidence_path(
    entry: &OutboxEntry,
    reach: &affinidi_messaging_delivery::ReceiptReach,
    now_ms: u64,
) -> bool {
    entry.unconfirmed_reason == Some(UnconfirmedReason::NoEvidencePath)
        || (entry.scope == DeliveryScope::Relayed && !reach.sends_receipts(&entry.dest_did, now_ms))
}

/// The id the recipient's mediator stores push `id`'s attempt in flight under,
/// once that attempt has been handed off and the transport reported one — the
/// hop id the delivery layer records. A sender asking the recipient's mediator
/// to wake it names the queued message by this id (`messaging/wake/request`,
/// VTI-TRN-070). `None` while the attempt is still queued, for a transport that
/// reports no id (cross-mediator TSP, REST), or once the push is finished.
pub async fn stored_message_id(
    records: &KeyspaceHandle,
    outbox: &KeyspaceHandle,
    id: &str,
) -> Result<Option<String>, AppError> {
    use affinidi_messaging_delivery::OutboxStore as _;
    let Some(record) = load_record(records, id).await? else {
        return Ok(None);
    };
    if record.outcome.is_some() {
        return Ok(None);
    }
    let entry = crate::outbox_store::VtiOutboxStore::new(outbox.clone())
        .get(&record.attempt_key)
        .await
        .map_err(|e| AppError::Internal(format!("read push delivery state: {e}")))?;
    Ok(entry
        .filter(|e| e.state == OutboxState::Sent)
        .and_then(|e| e.hop_id))
}

/// The part of a sweep pass only a push made with
/// [`push_trust_task_until_answered`] has. `false` when it has dealt with the
/// record this pass (ended it, or is waiting for its next attempt); `true` when
/// an attempt is in flight and the ordinary pass should judge it.
async fn answer_pass(
    ctx: &PushContext<'_>,
    outbox: &crate::outbox_store::VtiOutboxStore,
    record: &mut PushRecord,
    now: u64,
) -> Result<bool, AppError> {
    let Some(schedule) = record.until_answered else {
        return Ok(true);
    };
    // Answered (or refused for good): nothing more is sent, and the attempt in
    // flight, if it has not been handed off, is withdrawn.
    let owed = match ctx.reissuer {
        Some(node) => node.still_owed(&record.document).await,
        None => true,
    };
    if !owed {
        abandon_attempt(outbox, &record.attempt_key).await;
        // A node stops owing a push at its deadline too, and then it was not
        // answered.
        let evidence = if now >= record.deadline_ms {
            UNANSWERED
        } else {
            WITHDRAWN
        };
        settle(ctx, record, false, evidence).await?;
        return Ok(false);
    }
    let Some(next_at) = schedule.next_at_ms else {
        return Ok(true);
    };
    if now >= record.deadline_ms {
        settle(ctx, record, false, UNANSWERED).await?;
        return Ok(false);
    }
    if now < next_at {
        return Ok(false);
    }
    // The next attempt: always a new document (a fresh `id` and `issuedAt`),
    // on the best transport the recipient offers now.
    if !reissue_with(ctx, record, false).await {
        // No signature, no attempt; try again on the next pass.
        return Ok(false);
    }
    if let Ok((fresh, reach)) = plan(ctx, &record.recipient, true).await
        && !fresh.is_empty()
    {
        let mut fresh = fresh;
        record.current = fresh.remove(0);
        record.remaining = fresh;
        record.peer_tsp_mediator = reach.tsp_mediator;
        record.rest_base = reach.rest_base;
    }
    record.attempt += 1;
    record.until_answered = Some(UntilAnswered::round(
        schedule.sent.saturating_add(1),
        now_ms(),
    ));
    if let Err(e) = queue_attempt(ctx, record, None).await {
        warn!(push = %record.id, error = %e, "could not queue the next attempt; rescheduling");
        schedule_next(ctx, record).await?;
    }
    Ok(false)
}

/// Schedule the next attempt at a push made with
/// [`push_trust_task_until_answered`], after [`answer_backoff`], or end it
/// [`UNANSWERED`] when that would fall at or after its deadline.
async fn schedule_next(ctx: &PushContext<'_>, record: &mut PushRecord) -> Result<(), AppError> {
    let Some(schedule) = record.until_answered else {
        return Ok(());
    };
    // The next round starts when this one ends — or, for a record written
    // before rounds were bounded, a backoff after this attempt settled.
    let now = now_ms();
    let next_at = schedule.round_ends_ms.map_or_else(
        || now.saturating_add(answer_backoff(schedule.sent).as_millis() as u64),
        |end| end.max(now),
    );
    if next_at >= record.deadline_ms {
        return settle(ctx, record, false, UNANSWERED).await;
    }
    record.until_answered = Some(UntilAnswered {
        next_at_ms: Some(next_at),
        ..schedule
    });
    debug!(
        push = %record.id,
        attempts = schedule.sent,
        "attempt settled without an answer; the next is scheduled"
    );
    store_record(ctx, record).await
}

/// An attempt settled — collected, receipted, answered 2xx, unconfirmable, or
/// out of transports. A plain push ends here; one made with
/// [`push_trust_task_until_answered`] is settled only by its answer or its
/// deadline, so it schedules its next attempt instead.
async fn finish(
    ctx: &PushContext<'_>,
    record: &mut PushRecord,
    delivered: bool,
    evidence: &str,
) -> Result<(), AppError> {
    if record.until_answered.is_some()
        && let Some(node) = ctx.reissuer
    {
        node.attempt_settled(&record.document, AttemptEvidence::of(evidence))
            .await;
    }
    if record.until_answered.is_some() && now_ms() < record.deadline_ms {
        return schedule_next(ctx, record).await;
    }
    let evidence = if record.until_answered.is_some() {
        UNANSWERED
    } else if evidence == RECEIPT {
        "collected"
    } else {
        evidence
    };
    settle(
        ctx,
        record,
        delivered && record.until_answered.is_none(),
        evidence,
    )
    .await
}

/// Record how a push ended, for good.
async fn settle(
    ctx: &PushContext<'_>,
    record: &mut PushRecord,
    delivered: bool,
    evidence: &str,
) -> Result<(), AppError> {
    record.outcome = Some(PushOutcome {
        delivered,
        via: record.current,
        evidence: evidence.to_string(),
        at_ms: now_ms(),
    });
    // A finished record is kept for its retention; what the node must not
    // keep that long leaves the document now.
    if let Some(node) = ctx.reissuer {
        node.redact_settled(&mut record.document).await;
    }
    if delivered {
        info!(
            recipient = %record.recipient,
            via = %record.current,
            evidence,
            "trust-task push delivered"
        );
    } else if evidence == UNCONFIRMABLE {
        // Not a loss: the path offered no evidence to wait for.
        info!(
            recipient = %record.recipient,
            via = %record.current,
            "push unconfirmable: relayed to the recipient's own mediator, and the recipient \
             is not known to send receipts; not escalated"
        );
    } else if evidence == WITHDRAWN {
        // Not a loss: the recipient's answer ended it, or the node no longer
        // owes it. What the answer was is the node's to report.
        info!(
            recipient = %record.recipient,
            last_via = %record.current,
            "push ended: it was answered, or is no longer owed; nothing more is sent"
        );
    } else if evidence == UNANSWERED {
        warn!(
            recipient = %record.recipient,
            last_via = %record.current,
            "push ended without an answer: its deadline has passed, or comes before the \
             next attempt"
        );
    } else {
        // Surfaced to the operator: every transport the recipient offers has
        // been tried inside the deadline without evidence (VTI-TRN-042).
        warn!(
            recipient = %record.recipient,
            last_via = %record.current,
            "push could not be confirmed on any transport the recipient offers"
        );
    }
    store_record(ctx, record).await
}

// ─── transports ──────────────────────────────────────────────────────────

/// Loads the document a TSP/REST outbox entry names. The entry carries the
/// push id only.
async fn document_for(ks: &KeyspaceHandle, packed: &[u8]) -> Result<PushRecord, MessagingError> {
    let id = std::str::from_utf8(packed)
        .map_err(|_| MessagingError::Transport("push entry is not a push id".into()))?;
    load_record(ks, id)
        .await
        .map_err(|e| MessagingError::Transport(format!("read push record: {e}")))?
        .ok_or_else(|| MessagingError::Transport(format!("no push record {id}")))
}

/// Sends a push over TSP, sealed at send time from the encrypted push
/// record, and reports the collection-evidence id the mediator will list.
///
/// A recipient on this node's mediator is sealed and routed through it, and
/// the returned `hop_id` is the id the mediator lists the message under in
/// this node's outbox — `sha256` of the stored (base64url) form of the
/// inner message — so the delivery layer's existing outbox poll sees it
/// collected. A recipient on another mediator is sent nested, for metadata
/// privacy; no mediator reports collection for that, so it carries no
/// `hop_id` and its entry is scoped [`DeliveryScope::Relayed`]: only the
/// recipient's receipt is evidence for it.
///
/// Every send asks for a receipt: the TSP binding envelope carries the
/// attempt's outbox key as `deliveryId` (VTI-TRN-060).
#[cfg(feature = "tsp")]
pub struct TspPushTransport {
    atm: Arc<affinidi_tdk::messaging::ATM>,
    profile: Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
    mediator_did: String,
    pushes: KeyspaceHandle,
    conn: watch::Receiver<ConnState>,
    /// The scope of the last send to each recipient, taken by
    /// [`MessageTransport::delivery_scope`], which the delivery layer asks right
    /// after the send it describes. Only this transport knows it: it chose the
    /// route from the push record.
    scopes: std::sync::Mutex<std::collections::HashMap<String, DeliveryScope>>,
}

#[cfg(feature = "tsp")]
impl TspPushTransport {
    /// A transport sending pushes as `profile` through `mediator_did`, reading
    /// each document from `pushes` ([`PushContext::records`]). `conn` is the
    /// DIDComm socket's state: TSP sends go to the same mediator, so it is
    /// reachable exactly when that socket is.
    pub fn new(
        atm: Arc<affinidi_tdk::messaging::ATM>,
        profile: Arc<affinidi_tdk::messaging::profiles::ATMProfile>,
        mediator_did: String,
        pushes: KeyspaceHandle,
        conn: watch::Receiver<ConnState>,
    ) -> Self {
        Self {
            atm,
            profile,
            mediator_did,
            pushes,
            conn,
            scopes: Default::default(),
        }
    }

    fn remember_scope(&self, dest: &str, scope: DeliveryScope) {
        self.scopes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(dest.to_string(), scope);
    }
}

#[cfg(feature = "tsp")]
#[async_trait::async_trait]
impl MessageTransport for TspPushTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::Tsp
    }

    async fn send(&self, dest: &str, packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
        use affinidi_tdk::messaging::protocols::tsp::{SendReadiness, invite_refusal_is_benign};

        let record = document_for(&self.pushes, &packed).await?;
        // The binding envelope, asking for a receipt under the attempt's outbox
        // key (TSP binding 0.2 §2.1, VTI-TRN-060).
        let body = affinidi_tdk::messaging::delivery::tsp_envelope(
            &record.document,
            Some(&record.attempt_key),
        )
        .map_err(|e| MessagingError::Transport(format!("TSP envelope: {e}")))?;
        let tsp = self.atm.tsp();
        let err = |e: affinidi_tdk::messaging::errors::ATMError| {
            MessagingError::Transport(format!("TSP send to {dest}: {e}"))
        };

        // Re-establish a relationship the peer (or this node) lost, as
        // `send_reestablishing` does — open-coded because that call seals
        // internally and so gives no access to the bytes the evidence id is
        // computed over.
        if matches!(
            tsp.send_readiness(&self.profile, dest).await.map_err(err)?,
            SendReadiness::Reestablish
        ) && let Err(e) = tsp.form_relationship_routed(&self.profile, dest).await
        {
            let after = tsp.send_readiness(&self.profile, dest).await.map_err(err)?;
            if !invite_refusal_is_benign(after) {
                return Err(err(e));
            }
        }

        match record.peer_tsp_mediator.as_deref() {
            Some(peer_mediator) if peer_mediator != self.mediator_did => {
                tsp.send_nested_routed(
                    &self.profile,
                    &[self.mediator_did.clone(), peer_mediator.to_string()],
                    dest,
                    &body,
                )
                .await
                .map_err(err)?;
                // Relayed to the peer's own mediator: this node's mediator can
                // never report on it, so the status poll is not asked
                // (VTI-TRN-064 item 3) and only a receipt is evidence.
                self.remember_scope(dest, DeliveryScope::Relayed);
                Ok(SendReceipt {
                    via: TransportKind::Tsp,
                    hop_id: None,
                })
            }
            _ => {
                let inner = tsp.pack(&self.profile, dest, &body).await.map_err(err)?;
                tsp.send_routed_opaque(
                    &self.profile,
                    &[self.mediator_did.clone(), dest.to_string()],
                    &inner,
                )
                .await
                .map_err(err)?;
                self.remember_scope(dest, DeliveryScope::Local);
                Ok(SendReceipt {
                    via: TransportKind::Tsp,
                    hop_id: Some(sha256_hex(tsp.encode(&inner).as_bytes())),
                })
            }
        }
    }

    async fn delivery_scope(&self, dest: &str) -> DeliveryScope {
        self.scopes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(dest)
            .unwrap_or_default()
    }

    fn connection_state(&self) -> watch::Receiver<ConnState> {
        self.conn.clone()
    }

    fn inbound(&self) -> BoxStream<'static, Inbound> {
        // Inbound TSP already arrives on the DIDComm socket's frame stream.
        Box::pin(futures_util::stream::empty())
    }

    async fn ack(&self, _ack: InboundAck) -> Result<(), MessagingError> {
        Ok(())
    }
}

#[cfg(feature = "tsp")]
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

/// Decides whether [`RestPushTransport`] may POST to a URL built from a
/// recipient's advertised `TrustTaskHTTPS` endpoint. `Err` carries the reason.
///
/// The endpoint is written by whoever controls the recipient's DID document,
/// so a node must not dial it from inside its own network unchecked. A VTA or
/// VTC passes `vta_sdk::http::guard_peer_endpoint` under the same
/// `EndpointPolicy` its HTTP client was built for; this crate takes it as a
/// function so it does not carry the HTTP client stack itself.
pub type RestEndpointGuard = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// Sends a push over the HTTPS binding: `POST {base}/trust-tasks` with
/// the signed document as the body (HTTPS binding 0.2 §2, §6.1). No bearer
/// token — this node holds none for the recipient's server — so the
/// document's own proof is what authenticates it (§2 item 2).
pub struct RestPushTransport {
    http: reqwest::Client,
    guard: RestEndpointGuard,
    pushes: KeyspaceHandle,
    // REST has no connection to lose: each send is its own request, and a
    // failed one is an `Err` from `send`. Held so the receiver never reads a
    // closed channel.
    _conn_tx: watch::Sender<ConnState>,
    conn: watch::Receiver<ConnState>,
}

impl RestPushTransport {
    /// `http` fetches foreign URLs, so give it the node's foreign-fetch
    /// profile (bounded timeouts, no redirects, a resolver that refuses
    /// non-public answers). `guard` vets each URL before it is dialled: the
    /// client's resolver never sees an IP-literal host, so the guard is what
    /// keeps a recipient from pointing the node at a loopback or
    /// private-network address. Build both from the same endpoint policy.
    pub fn new(pushes: KeyspaceHandle, http: reqwest::Client, guard: RestEndpointGuard) -> Self {
        let (tx, rx) = watch::channel(ConnState::Connected);
        Self {
            http,
            guard,
            pushes,
            _conn_tx: tx,
            conn: rx,
        }
    }
}

#[async_trait::async_trait]
impl MessageTransport for RestPushTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::Rest
    }

    async fn send(&self, dest: &str, packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
        let record = document_for(&self.pushes, &packed).await?;
        let base = record.rest_base.as_deref().ok_or_else(|| {
            MessagingError::Transport(format!("{dest} advertises no TrustTaskHTTPS endpoint"))
        })?;
        let url = format!("{}/trust-tasks", base.trim_end_matches('/'));
        if let Err(reason) = (self.guard)(&url) {
            warn!(dest, endpoint = %base, %reason, "not dialling a recipient's REST endpoint");
            return Err(MessagingError::NoEndpoint(format!(
                "{dest}: its TrustTaskHTTPS endpoint is not one this node will dial: {reason}"
            )));
        }
        let resp = self
            .http
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .json(&record.document)
            .send()
            .await
            .map_err(|e| MessagingError::Transport(format!("POST {url}: {e}")))?;
        if !resp.status().is_success() {
            return Err(MessagingError::Transport(format!(
                "POST {url} answered {}",
                resp.status()
            )));
        }
        Ok(SendReceipt {
            via: TransportKind::Rest,
            hop_id: None,
        })
    }

    fn connection_state(&self) -> watch::Receiver<ConnState> {
        self.conn.clone()
    }

    fn inbound(&self) -> BoxStream<'static, Inbound> {
        Box::pin(futures_util::stream::empty())
    }

    async fn ack(&self, _ack: InboundAck) -> Result<(), MessagingError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc(services: Value) -> Value {
        json!({ "id": "did:example:peer", "service": services })
    }

    /// Selection is by service `type`, never by `#id`.
    #[test]
    fn reach_matches_on_service_type() {
        let d = doc(json!([
            { "id": "#whatever", "type": "TSPTransport", "serviceEndpoint": "did:example:med" },
            { "id": "#x", "type": "DIDCommMessaging", "serviceEndpoint": { "uri": "did:example:med" } },
            { "id": "#y", "type": "TrustTaskHTTPS", "serviceEndpoint": "https://peer.example/" },
        ]));
        let r = Reach::from_document(&d);
        assert_eq!(r.tsp_mediator.as_deref(), Some("did:example:med"));
        assert!(r.didcomm);
        assert_eq!(r.rest_base.as_deref(), Some("https://peer.example/"));
    }

    /// An application REST API is not a Trust Task endpoint: only
    /// `TrustTaskHTTPS` makes REST a candidate for a push.
    #[test]
    fn only_trust_task_https_counts_as_rest() {
        let d = doc(json!([
            { "id": "#rest", "type": "VTARest", "serviceEndpoint": "https://vta.example" },
        ]));
        let r = Reach::from_document(&d);
        assert!(r.rest_base.is_none());
        assert!(!r.advertises_anything());
    }

    /// A peer advertising `TrustTaskHTTPS` over plain `http://` is not
    /// reachable over REST at all — a signed Trust Task is not encrypted, and
    /// this node must not send one in the clear.
    #[test]
    fn a_plaintext_trust_task_https_endpoint_is_not_a_rest_candidate() {
        let d = doc(json!([
            { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": "http://peer.example/" },
        ]));
        let r = Reach::from_document(&d);
        assert!(r.rest_base.is_none());
        assert!(!r.advertises_anything());
    }

    /// Lookalike hosts are ordinary DNS names, not loopback, and are refused
    /// exactly like any other plaintext endpoint.
    #[test]
    fn plaintext_lookalike_loopback_is_not_a_rest_candidate() {
        for endpoint in ["http://127.0.0.1.evil.com/", "http://localhost.evil/"] {
            let d = doc(json!([
                { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": endpoint },
            ]));
            let r = Reach::from_document(&d);
            assert!(r.rest_base.is_none(), "{endpoint}");
        }
    }

    /// Plain `http://` to exact loopback is still a candidate, for local
    /// development.
    #[test]
    fn plaintext_http_to_loopback_is_still_a_rest_candidate() {
        let d = doc(json!([
            { "id": "#tt", "type": "TrustTaskHTTPS", "serviceEndpoint": "http://127.0.0.1:8100/" },
        ]));
        let r = Reach::from_document(&d);
        assert_eq!(r.rest_base.as_deref(), Some("http://127.0.0.1:8100/"));
    }

    pub(super) fn ours_all() -> Ours {
        Ours {
            tsp: true,
            didcomm: true,
            rest: true,
        }
    }

    /// A peer that advertises nothing but spoke TSP to this node recently is
    /// tried over TSP first, with DIDComm behind it for escalation.
    #[test]
    fn a_silent_peer_seen_on_tsp_is_tried_over_tsp_then_didcomm() {
        let silent = Reach::default();
        assert_eq!(
            choose(
                &silent,
                &ours_all(),
                Learned {
                    tsp_first: true,
                    tsp_behind: false
                }
            ),
            vec![Protocol::Tsp, Protocol::Didcomm]
        );
        assert_eq!(
            choose(&silent, &ours_all(), Learned::default()),
            vec![Protocol::Didcomm]
        );
    }

    /// What a peer advertises wins over what was learned: learning only fills
    /// in for a document that says nothing.
    #[test]
    fn learned_reach_never_overrides_an_advertised_document() {
        let didcomm_only = Reach {
            didcomm: true,
            ..Reach::default()
        };
        assert_eq!(
            choose(
                &didcomm_only,
                &ours_all(),
                Learned {
                    tsp_first: true,
                    tsp_behind: false
                }
            ),
            vec![Protocol::Didcomm]
        );
    }

    #[test]
    fn a_node_without_tsp_ignores_learned_reach() {
        let ours = Ours {
            tsp: false,
            ..ours_all()
        };
        assert_eq!(
            choose(
                &Reach::default(),
                &ours,
                Learned {
                    tsp_first: true,
                    tsp_behind: false
                }
            ),
            vec![Protocol::Didcomm]
        );
    }

    fn signed_at(issued_at: std::time::SystemTime) -> Value {
        json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": "https://trusttasks.org/spec/credential-exchange/issue/0.1",
            "issuer": "did:example:vtc",
            "recipient": "did:example:member",
            "issuedAt": vta_sdk::tt_time::stamp_secs(issued_at),
            "idempotencyKey": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "payload": { "credential": "x" },
            "proof": { "type": "DataIntegrityProof", "proofPurpose": "authentication" },
        })
    }

    /// The engine stops putting a document on the wire at the consumer's
    /// window, and judges a collected copy refused only once the consumer's
    /// skew tolerance has passed too.
    #[test]
    fn a_document_is_past_acceptance_at_the_window_and_refused_after_the_skew() {
        // Whole seconds, as `issuedAt` is on the wire.
        let window = VTI_ACCEPTANCE_WINDOW;
        let issued = vta_sdk::tt_time::truncate_to_seconds(affinidi_time::now() - window.max_age);
        let doc = signed_at(issued);
        let at_window = issued + window.max_age;
        assert!(!past_acceptance(
            &doc,
            at_window - std::time::Duration::from_secs(1)
        ));
        assert!(past_acceptance(&doc, at_window));
        assert!(!refused_when_collected(
            &doc,
            at_window + window.clock_skew - std::time::Duration::from_secs(1)
        ));
        assert!(refused_when_collected(&doc, at_window + window.clock_skew));
    }

    /// **VTI-TRN-048 / VTI-OPS-028.** A document stating an expiry is
    /// acceptable until it, past the maximum age, and no later than the
    /// horizon: the engine places it there, not at `issuedAt + max_age`.
    #[test]
    fn a_stated_expiry_moves_the_acceptance_end() {
        let window = VTI_ACCEPTANCE_WINDOW;
        let issued = vta_sdk::tt_time::truncate_to_seconds(affinidi_time::now());
        let mut doc = signed_at(issued);
        let day = issued + std::time::Duration::from_secs(86_400);
        doc["expiresAt"] = json!(vta_sdk::tt_time::stamp_secs(day));
        assert!(!past_acceptance(
            &doc,
            issued + std::time::Duration::from_secs(3_600)
        ));
        assert!(past_acceptance(&doc, day));
        assert!(!refused_when_collected(
            &doc,
            day + window.clock_skew - std::time::Duration::from_secs(1)
        ));
        assert!(refused_when_collected(&doc, day + window.clock_skew));

        let year = issued + std::time::Duration::from_secs(86_400 * 365);
        doc["expiresAt"] = json!(vta_sdk::tt_time::stamp_secs(year));
        assert_eq!(acceptance_end(&doc), Some(issued + EXPIRY_HORIZON));
    }

    /// **VTI-TRN-048.** The deadline is stated as the expiry, counted from
    /// `issuedAt`, in whole seconds; an earlier expiry the task already states
    /// is kept; and a signed document is refused rather than broken.
    #[test]
    fn the_delivery_deadline_is_stated_as_the_expiry() {
        let issued = vta_sdk::tt_time::truncate_to_seconds(affinidi_time::now());
        let mut doc = signed_at(issued);
        doc.as_object_mut().unwrap().remove("proof");
        let mut stated = doc.clone();
        state_delivery_expiry(
            &mut stated,
            Duration::from_secs(86_400),
            affinidi_time::now(),
        )
        .unwrap();
        assert_eq!(
            expires_at(&stated),
            Some(issued + std::time::Duration::from_secs(86_400))
        );
        assert!(
            stated["expiresAt"].as_str().unwrap().ends_with('Z')
                && !stated["expiresAt"].as_str().unwrap().contains('.'),
            "whole seconds"
        );

        let soon = issued + std::time::Duration::from_secs(3_600);
        let mut earlier = doc.clone();
        earlier["expiresAt"] = json!(vta_sdk::tt_time::stamp_secs(soon));
        state_delivery_expiry(
            &mut earlier,
            Duration::from_secs(86_400),
            affinidi_time::now(),
        )
        .unwrap();
        assert_eq!(
            expires_at(&earlier),
            Some(soon),
            "the earlier expiry stands"
        );

        let mut later = doc.clone();
        later["expiresAt"] = json!(vta_sdk::tt_time::stamp_secs(
            issued + std::time::Duration::from_secs(86_400 * 9)
        ));
        state_delivery_expiry(
            &mut later,
            Duration::from_secs(86_400),
            affinidi_time::now(),
        )
        .unwrap();
        assert_eq!(
            expires_at(&later),
            Some(issued + std::time::Duration::from_secs(86_400)),
            "no later than the close of the delivery window"
        );

        let mut signed = signed_at(issued);
        assert!(
            state_delivery_expiry(&mut signed, Duration::from_secs(60), affinidi_time::now())
                .is_err()
        );
    }

    /// A document with no `issuedAt` cannot be placed in any window, so it is
    /// never replaced: the engine sends what it was given.
    #[test]
    fn a_document_without_an_issued_at_is_never_past_acceptance() {
        let doc = json!({ "id": "urn:uuid:x", "type": "t", "payload": {} });
        let far = affinidi_time::now() + std::time::Duration::from_secs(86_400 * 365);
        assert!(!past_acceptance(&doc, far));
        assert!(!refused_when_collected(&doc, far));
    }

    /// SPEC §8.4: anything that changes the bytes is a new document and must
    /// carry a fresh `id` — re-signing under the old one is the `idConflict`
    /// case of §7.2 item 11. Everything else carries over, the key included
    /// (VTI-OPS-064), and the proof is cleared for the node to sign again.
    #[test]
    fn a_new_attempt_has_a_fresh_id_and_issued_at_and_keeps_the_key_and_payload() {
        let issued = affinidi_time::now() - std::time::Duration::from_secs(3_600 * 2);
        let previous = signed_at(issued);
        let now = affinidi_time::now();
        let next = new_attempt(&previous, now).expect("a new attempt");

        assert_ne!(next["id"], previous["id"], "a fresh id");
        assert!(next["id"].as_str().unwrap().starts_with("urn:uuid:"));
        assert_eq!(
            issued_at(&next).map(affinidi_time::unix_seconds),
            Some(affinidi_time::unix_seconds(now)),
            "a fresh issuedAt, in whole seconds"
        );
        assert!(!past_acceptance(&next, now));
        assert!(
            next.get("proof").is_none(),
            "unsigned until the node signs it"
        );
        for member in ["type", "issuer", "recipient", "payload", "idempotencyKey"] {
            assert_eq!(next[member], previous[member], "{member} carries over");
        }
    }

    /// A new attempt stays in the original's thread: the original's own `id`
    /// where it opened the thread, its `threadId` where it had one.
    #[test]
    fn a_new_attempt_stays_in_the_original_thread() {
        let previous = signed_at(affinidi_time::now() - std::time::Duration::from_secs(3_600));
        let next = new_attempt(&previous, affinidi_time::now()).unwrap();
        assert_eq!(next["threadId"], previous["id"]);

        let again = new_attempt(&next, affinidi_time::now()).unwrap();
        assert_eq!(
            again["threadId"], previous["id"],
            "a second attempt stays in the same thread, not the first attempt's"
        );
    }

    /// A producer that said its request lapses at `expiresAt` is not
    /// overridden by a new attempt past it.
    #[test]
    fn a_document_past_its_own_expiry_is_not_re_issued() {
        let now = affinidi_time::now();
        let mut previous = signed_at(now - std::time::Duration::from_secs(3_600));
        previous["expiresAt"] = json!(
            vta_sdk::tt_time::rfc3339_offset(now - std::time::Duration::from_secs(60)).unwrap()
        );
        assert!(new_attempt(&previous, now).is_err());
    }

    /// VTI-TRN-042: an attempt whose hand-off keeps failing moves on after
    /// `FAILED_SENDS_BEFORE_ESCALATION` refusals, not at the end of its window.
    #[test]
    fn vti_trn_042_repeated_failed_hand_offs_escalate_before_the_window() {
        let queued = Some(OutboxState::Queued);
        assert!(!failed_before_window(
            queued,
            FAILED_SENDS_BEFORE_ESCALATION - 1,
            true
        ));
        assert!(failed_before_window(
            queued,
            FAILED_SENDS_BEFORE_ESCALATION,
            true
        ));
        assert!(failed_before_window(
            queued,
            FAILED_SENDS_BEFORE_ESCALATION + 10,
            true
        ));
    }

    /// The last transport a recipient offers is never abandoned early: there is
    /// nothing to move to, and it keeps retrying to the deadline.
    #[test]
    fn the_last_transport_keeps_retrying_however_often_it_fails() {
        assert!(!failed_before_window(
            Some(OutboxState::Queued),
            u32::MAX,
            false
        ));
    }

    /// Only a refused hand-off counts. An attempt the next hop accepted (`Sent`)
    /// is silence, the window's to judge; a terminal one has its own arm; one
    /// not in the outbox yet has no failures to count.
    #[test]
    fn only_a_queued_attempt_escalates_on_failures() {
        for state in [
            None,
            Some(OutboxState::Sent),
            Some(OutboxState::Delivered),
            Some(OutboxState::Unconfirmed),
            Some(OutboxState::Failed),
        ] {
            assert!(
                !failed_before_window(state, u32::MAX, true),
                "{state:?} must not escalate on its failure count"
            );
        }
    }

    /// The default leaves room for a mediator restart and stays well inside a
    /// minute of the delivery layer's backoff (1 s, 2 s, 4 s, 8 s, …), far short of
    /// `ATTEMPT_WINDOW`.
    #[test]
    fn the_failure_threshold_is_bounded_well_inside_the_window() {
        let backoff_to_threshold: u64 = (1..FAILED_SENDS_BEFORE_ESCALATION)
            .map(affinidi_messaging_delivery::drain::backoff_ms)
            .sum();
        const {
            assert!(
                FAILED_SENDS_BEFORE_ESCALATION >= 3,
                "one blip must not escalate"
            )
        };
        assert!(
            backoff_to_threshold < 60_000,
            "escalation after failures must not take a minute: {backoff_to_threshold} ms"
        );
        assert!(Duration::from_millis(backoff_to_threshold) < ATTEMPT_WINDOW / 60);
    }

    #[test]
    fn a_document_without_services_advertises_nothing() {
        assert!(!Reach::from_document(&json!({ "id": "did:key:z6Mk" })).advertises_anything());
    }

    /// `unsettled_threads` lists the thread of a push in flight and of one
    /// waiting for its next attempt, never one the engine has ended.
    #[tokio::test]
    async fn unsettled_threads_lists_only_pushes_the_engine_still_owns() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::store::test_fixture::open_with_keyspaces(dir.path(), &["pushes"]).unwrap();
        let ks = store.keyspace("pushes").unwrap();
        let record = |id: &str, thread: Option<&str>, ended: bool| {
            let mut document = serde_json::json!({ "type": "x" });
            if let Some(t) = thread {
                document["threadId"] = t.into();
            }
            PushRecord {
                id: id.into(),
                recipient: "did:example:peer".into(),
                document,
                reissues: 0,
                until_answered: Some(UntilAnswered {
                    sent: 1,
                    next_at_ms: None,
                    round_ends_ms: None,
                }),
                remaining: Vec::new(),
                current: Protocol::Didcomm,
                attempt_key: String::new(),
                attempt: 0,
                peer_tsp_mediator: None,
                rest_base: None,
                deadline_ms: u64::MAX,
                queued_at_ms: 0,
                resent_on_reconnect: None,
                outcome: ended.then(|| PushOutcome {
                    delivered: false,
                    via: Protocol::Didcomm,
                    evidence: UNANSWERED.into(),
                    at_ms: now_ms(),
                }),
            }
        };
        for r in [
            record("a", Some("urn:uuid:in-flight"), false),
            record("b", Some("urn:uuid:ended"), true),
            record("c", None, false),
        ] {
            ks.insert(record_key(&r.id), &r).await.unwrap();
        }
        let threads = unsettled_threads(&ks).await.unwrap();
        assert_eq!(
            threads,
            std::collections::HashSet::from(["urn:uuid:in-flight".to_string()])
        );
    }

    /// The URL guard runs before anything is dialled: a refused endpoint is
    /// reported as having no usable endpoint, not as a failed connection.
    #[tokio::test]
    async fn rest_push_refuses_an_endpoint_its_guard_refuses_before_dialling() {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::store::test_fixture::open_with_keyspaces(dir.path(), &["pushes"]).unwrap();
        let ks = store.keyspace("pushes").unwrap();
        let record = PushRecord {
            id: "p1".into(),
            recipient: "did:example:peer".into(),
            document: serde_json::json!({ "type": "x" }),
            reissues: 0,
            until_answered: None,
            remaining: Vec::new(),
            current: Protocol::Rest,
            attempt_key: String::new(),
            attempt: 0,
            peer_tsp_mediator: None,
            // Port 9 (discard) on loopback: nothing should ever connect.
            rest_base: Some("http://127.0.0.1:9".into()),
            deadline_ms: u64::MAX,
            queued_at_ms: 0,
            resent_on_reconnect: None,
            outcome: None,
        };
        ks.insert(record_key(&record.id), &record).await.unwrap();

        let refusing = RestPushTransport::new(
            ks.clone(),
            reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            Arc::new(|url: &str| Err(format!("{url} is loopback"))),
        );
        let err = refusing
            .send("did:example:peer", b"p1".to_vec())
            .await
            .unwrap_err();
        assert!(matches!(err, MessagingError::NoEndpoint(_)), "{err:?}");

        // The same record with a guard that admits it is dialled (and fails to
        // connect), so the refusal above came from the guard.
        let admitting = RestPushTransport::new(
            ks,
            reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            Arc::new(|_: &str| Ok(())),
        );
        let err = admitting
            .send("did:example:peer", b"p1".to_vec())
            .await
            .unwrap_err();
        assert!(matches!(err, MessagingError::Transport(_)), "{err:?}");
    }
}

/// Receipts, delivery scope and the `unconfirmable` outcome (#2553;
/// VTI-TRN-042 as amended, VTI-TRN-060 – 064).
#[cfg(test)]
mod receipt_tests {
    use super::*;
    use affinidi_messaging_core::{OutboxStatus, ReceivedMessage};
    use affinidi_messaging_delivery::{OutboxEntry, OutboxStore as _, RECEIPT_TASK_TYPE};
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    const ALICE: &str = "did:example:alice";
    const MALLORY: &str = "did:example:mallory";
    const OWN: &str = "did:example:node";

    /// A transport fed by the test: inbound from a channel, and a scripted
    /// status answer for each hop id it is asked about.
    struct Scripted {
        conn: watch::Receiver<ConnState>,
        inbound: Mutex<Option<mpsc::UnboundedReceiver<Inbound>>>,
        status: HashMap<String, OutboxStatus>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl MessageTransport for Scripted {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }
        async fn send(&self, _dest: &str, _packed: Vec<u8>) -> Result<SendReceipt, MessagingError> {
            Err(MessagingError::Transport("not in this test".into()))
        }
        fn connection_state(&self) -> watch::Receiver<ConnState> {
            self.conn.clone()
        }
        fn inbound(&self) -> BoxStream<'static, Inbound> {
            let rx = self.inbound.lock().unwrap().take();
            match rx {
                Some(rx) => Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
                    rx.recv().await.map(|item| (item, rx))
                })),
                None => Box::pin(futures_util::stream::empty()),
            }
        }
        async fn ack(&self, _ack: InboundAck) -> Result<(), MessagingError> {
            Ok(())
        }
        async fn outbox_status(
            &self,
            hop_ids: &[String],
        ) -> Result<Option<HashMap<String, OutboxStatus>>, MessagingError> {
            self.asked.lock().unwrap().extend(hop_ids.iter().cloned());
            Ok(Some(
                hop_ids
                    .iter()
                    .filter_map(|id| self.status.get(id).map(|s| (id.clone(), *s)))
                    .collect(),
            ))
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        records: KeyspaceHandle,
        outbox_ks: KeyspaceHandle,
        outbox: Arc<crate::outbox_store::VtiOutboxStore>,
        service: MessagingService,
        transport: Arc<Scripted>,
        inbound: mpsc::UnboundedSender<Inbound>,
        atm: ATM,
        _conn: watch::Sender<ConnState>,
    }

    async fn fixture(status: HashMap<String, OutboxStatus>) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store =
            crate::store::test_fixture::open_with_keyspaces(dir.path(), &["pushes", "outbox"])
                .unwrap();
        let records = store.keyspace("pushes").unwrap();
        let outbox_ks = store.keyspace("outbox").unwrap();
        let outbox = Arc::new(crate::outbox_store::VtiOutboxStore::new(outbox_ks.clone()));
        let (conn_tx, conn) = watch::channel(ConnState::Connected);
        let (tx, rx) = mpsc::unbounded_channel();
        let transport = Arc::new(Scripted {
            conn,
            inbound: Mutex::new(Some(rx)),
            status,
            asked: Arc::default(),
        });
        let service = MessagingService::new(transport.clone(), outbox.clone());
        let tdk = affinidi_tdk::common::TDKSharedState::new(
            affinidi_tdk::common::config::TDKConfig::builder()
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let atm = ATM::new(
            affinidi_tdk::messaging::config::ATMConfig::builder()
                .build()
                .unwrap(),
            Arc::new(tdk),
        )
        .await
        .unwrap();
        Fixture {
            _dir: dir,
            records,
            outbox_ks,
            outbox,
            service,
            transport,
            inbound: tx,
            atm,
            _conn: conn_tx,
        }
    }

    impl Fixture {
        fn ctx(&self) -> PushContext<'_> {
            PushContext {
                records: &self.records,
                outbox: &self.outbox_ks,
                resolver: None,
                messaging: Some(PushMessaging {
                    service: &self.service,
                    atm: &self.atm,
                    own_did: OWN,
                }),
                tsp: false,
                learned_tsp: None,
                reissuer: None,
            }
        }

        /// A DIDComm push to `ALICE` whose one attempt `p1:0:didcomm` was
        /// handed off, with `scope`, and whose window `expired` or not.
        async fn sent_push(&self, scope: DeliveryScope, expired: bool) {
            let key = "p1:0:didcomm";
            let record = PushRecord {
                id: "p1".into(),
                recipient: ALICE.into(),
                document: json!({ "id": "urn:uuid:doc", "type": "x" }),
                reissues: 0,
                remaining: Vec::new(),
                current: Protocol::Didcomm,
                attempt_key: key.into(),
                attempt: 0,
                peer_tsp_mediator: None,
                rest_base: None,
                deadline_ms: now_ms() + 3_600_000,
                queued_at_ms: now_ms(),
                resent_on_reconnect: None,
                outcome: None,
                until_answered: None,
            };
            self.records
                .insert(record_key(&record.id), &record)
                .await
                .unwrap();
            let deliver_by = if expired {
                now_ms() - 1_000
            } else {
                now_ms() + 600_000
            };
            let mut entry = OutboxEntry::new(key, ALICE, b"sealed".to_vec(), now_ms(), deliver_by)
                .with_scope(scope);
            entry.state = OutboxState::Sent;
            entry.hop_id = Some("hop-1".into());
            self.outbox.put(entry).await.unwrap();
        }

        /// Make push `p1` one that repeats until answered: attempts `sent`,
        /// the next due at `next_at_ms`, ending at `deadline_ms`.
        async fn until_answered(&self, sent: u32, next_at_ms: Option<u64>, deadline_ms: u64) {
            let mut record = load_record(&self.records, "p1").await.unwrap().unwrap();
            record.until_answered = Some(UntilAnswered {
                sent,
                next_at_ms,
                round_ends_ms: None,
            });
            record.deadline_ms = deadline_ms;
            record.document = json!({
                "id": "urn:uuid:attempt-1",
                "type": "https://trusttasks.org/spec/hcp/grants/revoked/0.1",
                "threadId": "urn:uuid:notice",
                "issuedAt": "2026-01-01T00:00:00Z",
                "payload": { "noticeId": "urn:uuid:notice" },
                "proof": { "proofValue": "old" },
            });
            self.records
                .insert(record_key("p1"), &record)
                .await
                .unwrap();
        }

        async fn record(&self) -> PushRecord {
            load_record(&self.records, "p1").await.unwrap().unwrap()
        }

        async fn state(&self) -> OutboxState {
            self.outbox
                .get("p1:0:didcomm")
                .await
                .unwrap()
                .unwrap()
                .state
        }

        async fn outcome(&self) -> Option<(bool, Protocol, String)> {
            outcome(&self.records, "p1").await.unwrap()
        }

        /// A `messaging/receipt/0.1` for `confirms`, from `sender`, as the
        /// transport delivers it: sender authenticated.
        fn receipt_from(&self, sender: &str, confirms: &str) {
            let payload = serde_json::to_vec(&json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": RECEIPT_TASK_TYPE,
                "payload": { "confirms": confirms },
            }))
            .unwrap();
            let message = ReceivedMessage {
                id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                sender: Some(sender.into()),
                recipient: OWN.into(),
                payload,
                protocol: affinidi_messaging_core::Protocol::DIDComm,
                verified: true,
                encrypted: true,
            };
            self.inbound
                .send(Inbound::new(message, None, InboundAck(sender.into())))
                .unwrap();
        }
    }

    /// Long enough for a receipt that will be refused to have been refused.
    /// Only for the negative case: there is no state change to wait for.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    impl Fixture {
        /// Waits until the receipt just handed to the transport from `sender`
        /// has been handled: the attempt reads `Delivered` and `sender` is
        /// recorded as sending receipts, which the delivery layer does just
        /// after. A fixed sleep lost this race on loaded CI runners.
        async fn receipt_handled(&self, sender: &str) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while self.state().await != OutboxState::Delivered
                || !self
                    .service
                    .receipt_reach()
                    .sends_receipts(sender, now_ms())
            {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the receipt from {sender} was not handled within 10s"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }

    /// VTI-TRN-062: a receipt settles a push's attempt `Delivered` only when
    /// its authenticated sender is the party the attempt was addressed to.
    #[tokio::test]
    async fn vti_trn_062_a_receipt_settles_only_from_the_addressed_party() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;

        f.receipt_from(MALLORY, "p1:0:didcomm");
        settle().await;
        assert_eq!(
            f.state().await,
            OutboxState::Sent,
            "a stranger's receipt settles nothing"
        );
        assert!(!f.service.receipt_reach().sends_receipts(MALLORY, now_ms()));

        f.receipt_from(ALICE, "p1:0:didcomm");
        f.receipt_handled(ALICE).await;
        assert_eq!(f.state().await, OutboxState::Delivered);
        assert!(
            f.service.receipt_reach().sends_receipts(ALICE, now_ms()),
            "the recipient is now known to send receipts"
        );

        sweep(&f.ctx()).await.unwrap();
        let (delivered, via, _) = f.outcome().await.expect("finished");
        assert!(delivered);
        assert_eq!(via, Protocol::Didcomm);
    }

    /// VTI-TRN-042 as amended / VTI-TRN-064: relayed to the recipient's own
    /// mediator, no receipt, and the recipient not known to send any: the
    /// window passes with no evidence class ever available. Recorded
    /// `unconfirmable`, and not escalated.
    #[tokio::test]
    async fn a_relayed_attempt_without_a_receipt_is_unconfirmable_not_escalated() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, true).await;
        sweep(&f.ctx()).await.unwrap();
        let (delivered, via, evidence) = f.outcome().await.expect("finished");
        assert!(!delivered);
        assert_eq!(via, Protocol::Didcomm, "never moved to another transport");
        assert_eq!(evidence, UNCONFIRMABLE);
    }

    /// For a recipient known to send receipts, silence is silence: the expired
    /// relayed attempt is escalated (here to nothing, so the push fails) as
    /// VTI-TRN-042 requires.
    #[tokio::test]
    async fn a_relayed_attempt_to_a_known_receipt_sender_still_escalates() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, true).await;
        f.service.receipt_reach().record(ALICE, now_ms());
        sweep(&f.ctx()).await.unwrap();
        let (delivered, _, evidence) = f.outcome().await.expect("finished");
        assert!(!delivered);
        assert_eq!(evidence, "none", "escalated, and nothing left to try");
    }

    /// The same-mediator path is unchanged: a `Local` attempt is asked about by
    /// the status poll and settles on its mediator's `collected`; a `Relayed`
    /// one is never asked (VTI-TRN-064 item 3).
    #[tokio::test]
    async fn a_local_attempt_is_still_confirmed_by_the_status_poll() {
        let f = fixture(HashMap::from([(
            "hop-1".to_string(),
            OutboxStatus::Collected,
        )]))
        .await;
        f.sent_push(DeliveryScope::Local, false).await;
        affinidi_messaging_delivery::poll_outbox_drain(f.transport.as_ref(), f.outbox.as_ref())
            .await
            .unwrap();
        assert_eq!(f.state().await, OutboxState::Delivered);
        sweep(&f.ctx()).await.unwrap();
        assert_eq!(
            f.outcome().await.map(|(d, _, e)| (d, e)),
            Some((true, "collected".to_string()))
        );

        let g = fixture(HashMap::from([(
            "hop-1".to_string(),
            OutboxStatus::Collected,
        )]))
        .await;
        g.sent_push(DeliveryScope::Relayed, false).await;
        affinidi_messaging_delivery::poll_outbox_drain(g.transport.as_ref(), g.outbox.as_ref())
            .await
            .unwrap();
        assert!(g.transport.asked.lock().unwrap().is_empty());
        assert_eq!(g.state().await, OutboxState::Sent);
    }

    /// The stored id a wake request names is the handed-off attempt's hop id,
    /// and only while the push is in flight.
    #[tokio::test]
    async fn the_stored_message_id_is_the_handed_off_attempts_hop_id() {
        let f = fixture(HashMap::new()).await;
        assert_eq!(
            stored_message_id(&f.records, &f.outbox_ks, "p1")
                .await
                .unwrap(),
            None
        );
        f.sent_push(DeliveryScope::Local, false).await;
        assert_eq!(
            stored_message_id(&f.records, &f.outbox_ks, "p1")
                .await
                .unwrap()
                .as_deref(),
            Some("hop-1")
        );
    }

    /// VTI-TRN-060: a DIDComm attempt asks for its receipt under its own outbox
    /// key, and a TSP one under the same id in the binding envelope.
    #[test]
    fn an_attempt_asks_for_a_receipt_under_its_outbox_key() {
        let message = affinidi_tdk::didcomm::Message::build(
            "urn:uuid:m".to_string(),
            TRUST_TASK_ENVELOPE_TYPE.to_string(),
            json!({}),
        )
        .finalize();
        let message =
            affinidi_tdk::messaging::delivery::request_receipt(message, "p1:0:didcomm").unwrap();
        assert_eq!(
            affinidi_tdk::messaging::delivery::didcomm_delivery_id(&message).as_deref(),
            Some("p1:0:didcomm")
        );
        let body = affinidi_tdk::messaging::delivery::tsp_envelope(
            &json!({ "id": "x" }),
            Some("p1:0:tsp"),
        )
        .unwrap();
        assert_eq!(
            affinidi_tdk::messaging::delivery::tsp_delivery_id(&body).as_deref(),
            Some("p1:0:tsp")
        );
    }

    /// A node that signs every new attempt, and owes the push while `owed`.
    struct Node {
        owed: bool,
    }

    #[async_trait::async_trait]
    impl PushReissuer for Node {
        async fn sign_new_attempt(
            &self,
            _previous: &Value,
            next: &mut Value,
        ) -> Result<(), AppError> {
            next["proof"] = json!({ "proofValue": "fresh" });
            Ok(())
        }
        async fn still_owed(&self, _document: &Value) -> bool {
            self.owed
        }
    }

    /// HCP 9.9 as the suite carries it: at least five attempts within the
    /// first hour, with exponential backoff, and no wait past the cap.
    #[test]
    fn hcp_9_9_an_answered_push_makes_five_attempts_within_the_first_hour() {
        let mut at = Duration::ZERO;
        let mut within_hour = 1; // the first, at once
        for sent in 1..20 {
            at += answer_backoff(sent);
            if at <= Duration::from_secs(3600) {
                within_hour += 1;
            }
            assert!(answer_backoff(sent) <= ANSWER_MAX_BACKOFF);
        }
        assert!(within_hour >= 5, "{within_hour}");
        assert!(answer_backoff(2) == 2 * answer_backoff(1), "exponential");
    }

    /// hcp.md §8: delivery evidence — here the recipient's own receipt — does
    /// not settle a push that waits for an answer; its next attempt is
    /// scheduled after the backoff instead.
    #[tokio::test]
    async fn hcp_8_delivery_evidence_alone_does_not_settle_an_answered_push() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(1, None, now_ms() + 86_400_000).await;
        f.receipt_from(ALICE, "p1:0:didcomm");
        f.receipt_handled(ALICE).await;
        assert_eq!(f.state().await, OutboxState::Delivered);
        let ctx = PushContext {
            reissuer: Some(&Node { owed: true }),
            ..f.ctx()
        };
        sweep(&ctx).await.unwrap();
        assert!(f.outcome().await.is_none(), "still owed, so not finished");
        let next = f.record().await.until_answered.unwrap().next_at_ms.unwrap();
        let wait = next.saturating_sub(now_ms());
        assert!((55_000..=60_000).contains(&wait), "{wait}");

        // So is an attempt relayed with no evidence path at all.
        let g = fixture(HashMap::new()).await;
        g.sent_push(DeliveryScope::Relayed, true).await;
        g.until_answered(3, None, now_ms() + 86_400_000).await;
        sweep(&PushContext {
            reissuer: Some(&Node { owed: true }),
            ..g.ctx()
        })
        .await
        .unwrap();
        assert!(g.outcome().await.is_none());
        assert!(
            g.record()
                .await
                .until_answered
                .unwrap()
                .next_at_ms
                .is_some()
        );
    }

    /// #3284 sixth review, L21: after its keys are rotated, a node re-issues
    /// every push it signed whose attempt is not yet handed off — a sealed
    /// DIDComm attempt settled `Failed`, so the sweep escalates with the new
    /// document — and leaves alone one already handed off, and one another
    /// issuer signed.
    #[tokio::test]
    async fn pushes_not_yet_handed_off_are_reissued_after_a_key_rotation() {
        use affinidi_messaging_delivery::OutboxStore as _;
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        let mut record = f.record().await;
        record.document["issuer"] = json!("did:example:vta");
        record.document["proof"] = json!({ "proofValue": "old" });
        f.records.insert(record_key("p1"), &record).await.unwrap();

        // Handed off: out of this node's hands.
        let n = reissue_unsent(
            &f.records,
            &f.outbox_ks,
            &Node { owed: true },
            "did:example:vta",
        )
        .await
        .unwrap();
        assert_eq!(n, 0, "a handed-off attempt is not re-issued");
        assert_eq!(f.record().await.document["proof"]["proofValue"], "old");

        // Queued: re-issued, and its sealed attempt settled.
        let mut entry = f.outbox.get("p1:0:didcomm").await.unwrap().unwrap();
        entry.state = OutboxState::Queued;
        f.outbox.put(entry).await.unwrap();
        let n = reissue_unsent(
            &f.records,
            &f.outbox_ks,
            &Node { owed: true },
            "did:example:other",
        )
        .await
        .unwrap();
        assert_eq!(n, 0, "another issuer's push is not re-issued");
        let n = reissue_unsent(
            &f.records,
            &f.outbox_ks,
            &Node { owed: true },
            "did:example:vta",
        )
        .await
        .unwrap();
        assert_eq!(n, 1);
        let document = f.record().await.document;
        assert_eq!(document["proof"]["proofValue"], "fresh", "signed afresh");
        assert_ne!(
            document["id"], "urn:uuid:doc",
            "a new attempt, with its own id"
        );
        assert_eq!(
            f.state().await,
            OutboxState::Failed,
            "the sealed attempt is settled"
        );
    }

    /// What a node is told of each settled attempt at an answered push.
    struct Recorder(std::sync::Mutex<Vec<AttemptEvidence>>);

    #[async_trait::async_trait]
    impl PushReissuer for Recorder {
        async fn sign_new_attempt(
            &self,
            _previous: &Value,
            next: &mut Value,
        ) -> Result<(), AppError> {
            next["proof"] = json!({ "proofValue": "fresh" });
            Ok(())
        }
        async fn attempt_settled(&self, _document: &Value, evidence: AttemptEvidence) {
            self.0.lock().unwrap().push(evidence);
        }
    }

    /// `hcp/disclosures/summary` 0.2's `lastOutcome`: each settled attempt at
    /// an answered push is reported with its evidence — a relayed attempt
    /// the recipient receipted as `Receipt`, one relayed with no evidence
    /// path as `Unconfirmable` — before the next is scheduled.
    #[tokio::test]
    async fn an_answered_push_reports_each_settled_attempt() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(1, None, now_ms() + 86_400_000).await;
        // Collected inside its acceptance window, so no new attempt follows.
        let mut record = f.record().await;
        record.document["issuedAt"] = json!(vta_sdk::tt_time::now_rfc3339_secs());
        f.records.insert(record_key("p1"), &record).await.unwrap();
        f.receipt_from(ALICE, "p1:0:didcomm");
        f.receipt_handled(ALICE).await;
        let node = Recorder(Default::default());
        sweep(&PushContext {
            reissuer: Some(&node),
            ..f.ctx()
        })
        .await
        .unwrap();
        assert_eq!(*node.0.lock().unwrap(), vec![AttemptEvidence::Receipt]);

        let g = fixture(HashMap::new()).await;
        g.sent_push(DeliveryScope::Relayed, true).await;
        g.until_answered(3, None, now_ms() + 86_400_000).await;
        let node = Recorder(Default::default());
        sweep(&PushContext {
            reissuer: Some(&node),
            ..g.ctx()
        })
        .await
        .unwrap();
        assert_eq!(
            *node.0.lock().unwrap(),
            vec![AttemptEvidence::Unconfirmable]
        );
    }

    /// The suite's "Delivery rules carried from HCP": every attempt is a new
    /// document — a fresh `id` and `issuedAt` and proof — in the notice's
    /// thread, with the payload unchanged.
    #[tokio::test]
    async fn hcp_8_each_attempt_is_a_fresh_document_in_the_same_thread() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(2, Some(now_ms() - 1), now_ms() + 86_400_000)
            .await;
        sweep(&PushContext {
            reissuer: Some(&Node { owed: true }),
            ..f.ctx()
        })
        .await
        .unwrap();
        let record = f.record().await;
        let doc = &record.document;
        assert_ne!(doc["id"], "urn:uuid:attempt-1");
        assert_ne!(doc["issuedAt"], "2026-01-01T00:00:00Z");
        assert_eq!(doc["threadId"], "urn:uuid:notice");
        assert_eq!(doc["payload"]["noticeId"], "urn:uuid:notice");
        assert_eq!(doc["proof"]["proofValue"], "fresh");
        assert_eq!(record.until_answered.unwrap().sent, 3);
        assert_eq!(record.reissues, 0, "scheduled attempts spend no re-issue");
        assert!(record.outcome.is_none());
    }

    /// An answer ends the push: once the node no longer owes it, nothing more
    /// is sent and the push records `withdrawn`.
    #[tokio::test]
    async fn hcp_8_an_answer_ends_the_push() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(2, Some(now_ms() - 1), now_ms() + 86_400_000)
            .await;
        sweep(&PushContext {
            reissuer: Some(&Node { owed: false }),
            ..f.ctx()
        })
        .await
        .unwrap();
        assert_eq!(
            f.outcome().await.map(|(d, _, e)| (d, e)),
            Some((false, WITHDRAWN.to_string()))
        );
        assert_eq!(f.record().await.document["id"], "urn:uuid:attempt-1");
    }

    /// Keeps the level and the message of every line logged on this thread.
    #[derive(Clone, Default)]
    struct Lines(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    impl tracing::Subscriber for Lines {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut message = Message(String::new());
            event.record(&mut message);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), message.0));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    /// The operator is warned of a push that got no answer, and not of one
    /// that was answered. A node stops owing a push at its deadline as well,
    /// which is not an answer; and a push ends before its deadline when no
    /// further attempt fits.
    #[tokio::test]
    async fn only_an_unanswered_push_is_warned_about() {
        const DAY_MS: u64 = 86_400_000;
        const HOUR_MS: u64 = 3_600_000;
        let no_answer = Some("ended without an answer");
        let due = Some(now_ms() - 1);
        for (owed, next_at_ms, deadline_ms, evidence, warned) in [
            (false, due, now_ms() + DAY_MS, WITHDRAWN, None),
            (false, due, now_ms() - 1, UNANSWERED, no_answer),
            (true, due, now_ms() - 1, UNANSWERED, no_answer),
            // In flight and settled by a receipt; the next attempt would be
            // four hours later.
            (true, None, now_ms() + HOUR_MS, UNANSWERED, no_answer),
        ] {
            let f = fixture(HashMap::new()).await;
            f.sent_push(DeliveryScope::Relayed, false).await;
            f.until_answered(10, next_at_ms, deadline_ms).await;
            if next_at_ms.is_none() {
                let mut record = f.record().await;
                record.document["issuedAt"] = json!(vta_sdk::tt_time::now_rfc3339_secs());
                f.records.insert(record_key("p1"), &record).await.unwrap();
                f.receipt_from(ALICE, "p1:0:didcomm");
                f.receipt_handled(ALICE).await;
            }
            let lines = Lines::default();
            let logging = tracing::subscriber::set_default(lines.clone());
            sweep(&PushContext {
                reissuer: Some(&Node { owed }),
                ..f.ctx()
            })
            .await
            .unwrap();
            drop(logging);
            assert_eq!(f.outcome().await.unwrap().2, evidence);
            let lines = lines.0.lock().unwrap();
            let warnings: Vec<_> = lines
                .iter()
                .filter(|(level, _)| *level == tracing::Level::WARN)
                .map(|(_, message)| message.as_str())
                .collect();
            match warned {
                None => {
                    assert!(warnings.is_empty(), "{warnings:?}");
                    assert!(
                        lines.iter().any(|(_, m)| m.starts_with("push ended")),
                        "{lines:?}"
                    );
                }
                Some(text) => {
                    assert_eq!(warnings.len(), 1, "{warnings:?}");
                    assert!(warnings[0].contains(text), "{warnings:?}");
                }
            }
        }
    }

    /// A node that owes nothing more and keeps no secret in a finished push.
    struct Redacting;

    #[async_trait::async_trait]
    impl PushReissuer for Redacting {
        async fn sign_new_attempt(
            &self,
            _previous: &Value,
            _next: &mut Value,
        ) -> Result<(), AppError> {
            Ok(())
        }
        async fn still_owed(&self, _document: &Value) -> bool {
            false
        }
        async fn redact_settled(&self, document: &mut Value) {
            document["payload"] = json!({ "redacted": true });
        }
    }

    /// `hcp/grants/issued`'s "keeps no copy of any token it sent": a push is
    /// redacted by its node as it settles, before the finished record is
    /// kept for its retention.
    #[tokio::test]
    async fn a_settled_push_is_redacted_before_it_is_kept() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(2, Some(now_ms() - 1), now_ms() + 86_400_000)
            .await;
        sweep(&PushContext {
            reissuer: Some(&Redacting),
            ..f.ctx()
        })
        .await
        .unwrap();
        let record = f.record().await;
        assert!(record.outcome.is_some(), "settled");
        assert_eq!(record.document["payload"], json!({ "redacted": true }));
        assert_eq!(record.document["id"], "urn:uuid:attempt-1");
    }

    /// The suite's 24-hour bound: no attempt is made at or after the push's
    /// deadline; it ends `unanswered`.
    #[tokio::test]
    async fn hcp_8_nothing_is_sent_after_the_deadline() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(9, Some(now_ms() - 10), now_ms() - 1).await;
        sweep(&PushContext {
            reissuer: Some(&Node { owed: true }),
            ..f.ctx()
        })
        .await
        .unwrap();
        assert_eq!(
            f.outcome().await.map(|(d, _, e)| (d, e)),
            Some((false, UNANSWERED.to_string()))
        );
        assert_eq!(f.record().await.document["id"], "urn:uuid:attempt-1");
    }

    // ---- learned reach and bounded rounds (notice delivery) ----

    /// A push that repeats until answered plans by what its recipient last
    /// spoke, across restarts: TSP first when that was TSP, however stale for
    /// freshness; behind DIDComm when it has spoken TSP but DIDComm since; and
    /// DIDComm alone when it never spoke TSP. A plain push plans by freshness.
    #[test]
    fn an_answered_push_plans_by_the_transport_last_seen() {
        let seen = TspReachability::with_ttl(Duration::from_millis(1));
        let now = now_ms();
        seen.note_at("did:key:zAgent", SeenOn::Tsp, now - 3_600_000);
        seen.note_at("did:key:zPhone", SeenOn::Tsp, now - 7_200_000);
        seen.note_at("did:key:zPhone", SeenOn::Didcomm, now - 3_600_000);
        let silent = Reach::default();
        let plan = |did: &str, answered: bool| {
            let learned = if answered {
                Learned::for_answered(&seen, did)
            } else {
                Learned::fresh_only(&seen, did)
            };
            choose(&silent, &super::tests::ours_all(), learned)
        };
        assert_eq!(
            plan("did:key:zAgent", true),
            vec![Protocol::Tsp, Protocol::Didcomm]
        );
        assert_eq!(
            plan("did:key:zPhone", true),
            vec![Protocol::Didcomm, Protocol::Tsp]
        );
        assert_eq!(plan("did:key:zNobody", true), vec![Protocol::Didcomm]);
        // A plain push is unchanged: a stale sighting is no sighting.
        assert_eq!(plan("did:key:zAgent", false), vec![Protocol::Didcomm]);
        assert_eq!(plan("did:key:zPhone", false), vec![Protocol::Didcomm]);
    }

    fn answered_record(remaining: Vec<Protocol>, sent: u32, now: u64) -> PushRecord {
        PushRecord {
            id: "p".into(),
            recipient: ALICE.into(),
            document: json!({}),
            reissues: 0,
            remaining,
            current: Protocol::Tsp,
            attempt_key: String::new(),
            attempt: 0,
            peer_tsp_mediator: None,
            rest_base: None,
            deadline_ms: now + 86_400_000,
            queued_at_ms: now,
            resent_on_reconnect: None,
            outcome: None,
            until_answered: Some(UntilAnswered::round(sent, now)),
        }
    }

    /// The last transport of a push that repeats until answered no longer
    /// takes the whole 24-hour deadline: its attempts share the round, so the
    /// next round comes on the 1, 3, 7, 15-minute schedule (HCP 9.9).
    #[test]
    fn hcp_9_9_an_answered_push_never_spends_more_than_its_round() {
        let now = now_ms();
        let first = answered_record(vec![Protocol::Didcomm], 1, now);
        assert_eq!(attempt_window_ms(&first, now, None), 30_000);
        let last = answered_record(Vec::new(), 1, now);
        assert_eq!(attempt_window_ms(&last, now, None), 60_000);
        let fourth = answered_record(Vec::new(), 4, now);
        assert_eq!(
            attempt_window_ms(&fourth, now, None),
            answer_backoff(4).as_millis() as u64
        );
        // An escalation late in its round still gets a window it can be
        // judged in.
        let late = answered_record(Vec::new(), 1, now - 59_000);
        assert_eq!(attempt_window_ms(&late, now, None), 30_000);
        // A plain push keeps the whole deadline for its last transport.
        let mut plain = answered_record(Vec::new(), 1, now);
        plain.until_answered = None;
        assert_eq!(attempt_window_ms(&plain, now, None), 86_400_000);
        // Never past the deadline.
        let mut ending = answered_record(Vec::new(), 1, now);
        ending.deadline_ms = now + 5_000;
        assert_eq!(attempt_window_ms(&ending, now, None), 5_000);
    }

    /// A settled attempt schedules the next round at the end of its own,
    /// not a further backoff after it settled.
    #[tokio::test]
    async fn hcp_9_9_the_next_round_starts_when_this_one_ends() {
        let f = fixture(HashMap::new()).await;
        f.sent_push(DeliveryScope::Relayed, false).await;
        f.until_answered(3, None, now_ms() + 86_400_000).await;
        let mut record = f.record().await;
        let round_end = now_ms() + 10_000;
        record.until_answered = Some(UntilAnswered {
            sent: 3,
            next_at_ms: None,
            round_ends_ms: Some(round_end),
        });
        f.records.insert(record_key("p1"), &record).await.unwrap();
        f.receipt_from(ALICE, "p1:0:didcomm");
        f.receipt_handled(ALICE).await;
        sweep(&PushContext {
            reissuer: Some(&Node { owed: true }),
            ..f.ctx()
        })
        .await
        .unwrap();
        let next = f.record().await.until_answered.unwrap().next_at_ms;
        assert_eq!(next, Some(round_end), "not a 4-minute backoff after it");
    }

    /// An attempt over DIDComm moves to TSP once its recipient is seen on TSP
    /// after it was queued — and only then, only after [`REPLAN_AFTER`], and
    /// only from DIDComm.
    #[tokio::test]
    async fn a_tsp_sighting_after_the_attempt_was_queued_moves_it_to_tsp() {
        let f = fixture(HashMap::new()).await;
        let seen = TspReachability::new();
        let ctx = PushContext {
            tsp: true,
            learned_tsp: Some(&seen),
            ..f.ctx()
        };
        let now = now_ms();
        let mut record = answered_record(vec![Protocol::Tsp], 1, now);
        record.current = Protocol::Didcomm;
        record.queued_at_ms = now - 120_000;
        let sent = Some(OutboxState::Sent);

        assert!(!replan_on_sighting(&ctx, &record, sent, now), "no sighting");
        seen.note_at(ALICE, SeenOn::Tsp, now - 180_000);
        assert!(
            !replan_on_sighting(&ctx, &record, sent, now),
            "a sighting older than the attempt proves nothing new"
        );
        seen.note_at(ALICE, SeenOn::Tsp, now - 1_000);
        assert!(replan_on_sighting(&ctx, &record, sent, now));
        assert!(
            !replan_on_sighting(&ctx, &record, Some(OutboxState::Delivered), now),
            "a collected attempt is not moved"
        );
        let mut young = record.clone();
        young.queued_at_ms = now - 10_000;
        assert!(
            !replan_on_sighting(&ctx, &young, sent, now),
            "not before REPLAN_AFTER"
        );
        let mut on_tsp = record.clone();
        on_tsp.current = Protocol::Tsp;
        assert!(!replan_on_sighting(&ctx, &on_tsp, sent, now));
        let no_tsp = PushContext { tsp: false, ..ctx };
        assert!(!replan_on_sighting(&no_tsp, &record, sent, now));
    }

    /// A push to `ALICE` that repeats until answered, its one TSP attempt
    /// queued `queued_ago_ms` ago and handed off (`Sent`), unanswered, with no
    /// receipt.
    async fn tsp_attempt(f: &Fixture, current: Protocol, queued_ago_ms: u64) {
        f.service
            .add_transport(TSP_TRANSPORT_ID.into(), f.transport.clone());
        let now = now_ms();
        let key = format!("p1:0:{current}");
        let record = PushRecord {
            id: "p1".into(),
            recipient: ALICE.into(),
            document: json!({
                "id": "urn:uuid:attempt-1",
                "type": "https://trusttasks.org/spec/hcp/grants/revoked/0.1",
                "threadId": "urn:uuid:notice",
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "payload": { "noticeId": "urn:uuid:notice" },
                "proof": { "proofValue": "old" },
            }),
            reissues: 0,
            remaining: Vec::new(),
            current,
            attempt_key: key.clone(),
            attempt: 0,
            peer_tsp_mediator: None,
            rest_base: None,
            deadline_ms: now + 86_400_000,
            queued_at_ms: now - queued_ago_ms,
            resent_on_reconnect: None,
            outcome: None,
            until_answered: Some(UntilAnswered::round(1, now - queued_ago_ms)),
        };
        f.records.insert(record_key("p1"), &record).await.unwrap();
        let mut entry = OutboxEntry::new(&key, ALICE, b"p1".to_vec(), now, now + 600_000)
            .with_scope(DeliveryScope::Relayed);
        entry.state = OutboxState::Sent;
        f.outbox.put(entry).await.unwrap();
    }

    /// One sweep with TSP, `seen` and a node that signs new attempts.
    async fn sweep_seeing(f: &Fixture, seen: &TspReachability) {
        let node = Recorder(Default::default());
        sweep(&PushContext {
            tsp: true,
            learned_tsp: Some(seen),
            reissuer: Some(&node),
            ..f.ctx()
        })
        .await
        .unwrap();
    }

    /// The observed loss: a notice handed off over TSP to a recipient whose
    /// session then dropped. A TSP frame from the recipient after the send
    /// (here 10 s after it) sends the attempt again at once, on TSP, as a new
    /// document on the same thread, inside the window it was given — once.
    #[tokio::test]
    async fn a_tsp_attempt_is_sent_again_when_its_recipient_comes_back_on_tsp() {
        let f = fixture(HashMap::new()).await;
        tsp_attempt(&f, Protocol::Tsp, 20_000).await;
        let seen = TspReachability::new();
        seen.note_at(ALICE, SeenOn::Tsp, now_ms() - 10_000);
        sweep_seeing(&f, &seen).await;

        let record = f.record().await;
        assert_eq!(record.attempt, 1, "sent again");
        assert_eq!(record.resent_on_reconnect, Some(1));
        assert_eq!(record.current, Protocol::Tsp);
        assert_ne!(
            record.document["id"], "urn:uuid:attempt-1",
            "a new document"
        );
        assert_eq!(record.document["threadId"], "urn:uuid:notice");
        assert_eq!(record.document["proof"]["proofValue"], "fresh", "re-signed");
        assert_eq!(record.until_answered.unwrap().sent, 1, "the same round");
        let resent = f
            .outbox
            .get(&record.attempt_key)
            .await
            .unwrap()
            .expect("the resend is queued");
        let first = f.outbox.get("p1:0:tsp").await.unwrap().unwrap();
        // The same window end, to the millisecond it is recomputed in.
        assert!(
            resent.deliver_by_ms.abs_diff(first.deliver_by_ms) < 1_000,
            "inside its window"
        );
        assert!(record.outcome.is_none());

        // At most once per attempt: a later frame, after the resend was handed
        // off, sends nothing more.
        let mut entry = resent;
        entry.state = OutboxState::Sent;
        f.outbox.put(entry).await.unwrap();
        let mut aged = f.record().await;
        aged.queued_at_ms -= 20_000;
        f.records.insert(record_key("p1"), &aged).await.unwrap();
        seen.note_at(ALICE, SeenOn::Tsp, now_ms());
        sweep_seeing(&f, &seen).await;
        assert_eq!(f.record().await.attempt, 1, "not sent a third time");
        assert!(!seen.is_watched(ALICE), "the resend waits on nothing");
    }

    /// With no TSP frame since the send, or one only from the session the
    /// attempt went out on (sooner than [`RESEND_AFTER_RECONNECT`] after it),
    /// nothing is sent again; the recipient stays watched.
    #[tokio::test]
    async fn no_resend_without_a_tsp_frame_after_the_minimum_delay() {
        let f = fixture(HashMap::new()).await;
        tsp_attempt(&f, Protocol::Tsp, 20_000).await;
        let seen = TspReachability::new();
        seen.note_at(ALICE, SeenOn::Tsp, now_ms() - 60_000);
        sweep_seeing(&f, &seen).await;
        assert_eq!(f.record().await.attempt, 0, "a frame before the send");
        assert!(seen.is_watched(ALICE));

        let queued = f.record().await.queued_at_ms;
        seen.note_at(ALICE, SeenOn::Tsp, queued + 2_000);
        sweep_seeing(&f, &seen).await;
        assert_eq!(f.record().await.attempt, 0, "not before the minimum delay");

        let mut record = f.record().await;
        assert!(
            !resend_on_reconnect(
                &PushContext {
                    learned_tsp: Some(&seen),
                    ..f.ctx()
                },
                &record,
                Some(OutboxState::Delivered),
                now_ms()
            ),
            "a receipted attempt is never sent again"
        );
        record.until_answered = None;
        seen.note_at(ALICE, SeenOn::Tsp, now_ms());
        assert!(
            !resend_on_reconnect(
                &PushContext {
                    learned_tsp: Some(&seen),
                    ..f.ctx()
                },
                &record,
                Some(OutboxState::Sent),
                now_ms()
            ),
            "a plain push is left to its window"
        );
    }

    /// An attempt over DIDComm is not sent again on a TSP frame: it moves to
    /// TSP only by [`replan_on_sighting`], after [`REPLAN_AFTER`], as before.
    #[tokio::test]
    async fn a_didcomm_attempt_is_not_resent_on_a_tsp_frame() {
        let f = fixture(HashMap::new()).await;
        tsp_attempt(&f, Protocol::Didcomm, 20_000).await;
        let seen = TspReachability::new();
        seen.note_at(ALICE, SeenOn::Tsp, now_ms() - 1_000);
        sweep_seeing(&f, &seen).await;
        let record = f.record().await;
        assert_eq!(record.attempt, 0);
        assert_eq!(record.current, Protocol::Didcomm);
        assert_eq!(record.resent_on_reconnect, None);
        assert!(!seen.is_watched(ALICE));
    }

    /// A TSP frame from a watched recipient wakes the sweep loop; one from
    /// anyone else does not.
    #[tokio::test]
    async fn a_tsp_frame_from_a_watched_recipient_wakes_the_sweep() {
        let seen = TspReachability::new();
        seen.watch(ALICE);
        seen.record("did:key:zSomeoneElse");
        let woke = tokio::time::timeout(Duration::from_millis(50), seen.watched_seen()).await;
        assert!(woke.is_err(), "not for another DID");
        seen.record(ALICE);
        tokio::time::timeout(Duration::from_secs(1), seen.watched_seen())
            .await
            .expect("woken");
        seen.set_watched(std::collections::HashSet::new());
        assert!(!seen.is_watched(ALICE));
    }

    /// The sweep persists what was learned, so a restart keeps it.
    #[tokio::test]
    async fn the_sweep_persists_transport_sightings() {
        let f = fixture(HashMap::new()).await;
        let seen = TspReachability::new();
        seen.record("did:key:zAgent");
        sweep(&PushContext {
            learned_tsp: Some(&seen),
            ..f.ctx()
        })
        .await
        .unwrap();
        let restarted = TspReachability::new();
        assert_eq!(restarted.restore(&f.records).await.unwrap(), 1);
        assert_eq!(restarted.last_seen("did:key:zAgent"), Some(SeenOn::Tsp));
        // The push records beside them are untouched by the sightings.
        assert!(unsettled_threads(&f.records).await.unwrap().is_empty());
    }
}
