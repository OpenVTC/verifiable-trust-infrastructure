//! Operation-bound step-up — the passkey gesture a **signed document** needs
//! before it may confer administrative authority, bound to that one operation
//! rather than to a session.
//!
//! Design: `docs/05-design-notes/vtc-operation-bound-step-up.md` (#1641).
//! Requirements: VTI-APV-003 as amended by dtgwg-vti-spec#40 and VTI-APV-015 —
//! a re-authentication MAY be bound to exactly one operation by payload digest,
//! in which case it elevates nothing and is consumed by that operation.
//!
//! ## Why not the session
//!
//! [`super::elevation::verified`] reads a live session's `acr`, and a signed
//! document has no session: `admin_signer` builds its claims with an empty
//! `session_id`. Reading *some* session of the signer's instead would widen the
//! gate past what the bearer route checks, and would open the 15-minute window
//! a process holding the signer's key (a console key, say) could spend on acts
//! the operator never saw. So the gesture authorizes exactly one act, named by
//! digest, and nothing else.
//!
//! ## The flow
//!
//! 1. A signed document arrives for a gated verb. The handler has run every
//!    check that decides *whether* the act is allowed, then asks
//!    [`redeem_or_request`]. No mark exists for `(acting admin, digest)`, so a
//!    ceremony is parked as a **pending mark** and the handler refuses
//!    `permissionDenied` with it inline as `details.stepUpRequest` — an
//!    `auth/step-up/approve-request/0.5` payload with `boundTo` and no
//!    `sessionId` ([`refusal_details`]). The spine releases the refused
//!    document's `id`, so the identical document can be sent again.
//! 2. The admin answers with `auth/step-up/approve-response/0.7` — with
//!    `evidence.kind = webauthn` ([`approve`]), unsigned (the console's answer:
//!    the assertion is the evidence) or beside the admin's own proof, or with
//!    `evidence.kind = approverSigned` ([`approve_with_statement`]). The
//!    pending mark becomes a **redeemable mark**; the answer is `recorded`,
//!    and nothing is elevated.
//! 3. The same document is re-sent. [`redeem_or_request`] finds the mark,
//!    **removes it before the operation runs**, and the handler commits. A
//!    different payload has a different digest and finds nothing; the same
//!    payload a second time finds the mark gone.
//!
//! ## Who can create a mark
//!
//! Only the admin's own **additional factor**: a user-verified passkey
//! assertion, or a statement by a step-up approver bound to them. A console key
//! can sign the document and can redeem a mark, but possession of a signing key
//! is one factor, and it is never allowed to stand in for the second.
//!
//! ## A step-up approver's statement (approve-request 0.5, approve-response 0.7)
//!
//! A wallet administrator acts as a DID this community knows no passkey for.
//! Their factor is a **step-up approver** ([`super::approver`]): a `did:key`
//! bound to them as their step-up factor, whose signed statement over the
//! challenge and `boundTo` is the gesture. VTI-APV-015 as amended: a
//! signature counts only from a key bound as a factor under VTI-APV-016,
//! distinct from the caller's signing keys, held behind user verification. The
//! request lists what it accepts (`accepts`: `approverSigned` when the subject
//! holds a live approver, `webauthn` when a passkey of theirs counts) and names
//! the approvers it will take. The answer is still signed by the subject's
//! **own** DID — never a console key — so the proof and the factor are two
//! different keys (approve-response 0.7, *Why the subject's own DID*).
//!
//! ## Which factors count (approver design note §4, *Supersedes*)
//!
//! Once a subject holds a **dedicated** step-up factor — a step-up approver or a
//! step-up passkey — only those count; their ordinary session passkeys stop
//! answering the bound step-up ([`factors_of`]). A subject with neither keeps
//! their session passkeys, so enrolling no dedicated factor is never a lockout.
//!
//! Both marks live [`MARK_TTL_SECS`]: a mark authorizes one known act, so there
//! is no reason for it to outlast the moment it was made for.

// approve-request 0.5 is what approvers accept (vta-mobile-core matches it exactly);
// 0.6 differs only in its framework version, and moves with the approvers.
#![allow(deprecated)]

use crate::clock;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{info, warn};
use vtc_audit::{AuditEvent, OperationStepUpApprovedData, OperationStepUpData};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_passkey::store::KeyspaceCeremonies;
use vti_passkey::store::{get_passkey_user_by_cred, get_passkey_user_by_did, store_passkey_user};
use vti_passkey::webauthn::ceremony::{self, AuthenticationCeremony, Ceremony, TakeError, Taken};
use vti_passkey::webauthn::{Passkey, PasskeyAuthentication, PublicKeyCredential};
use vti_specs::auth::step_up::approve_request::v0_5 as approve_request;
use vti_specs::auth::step_up::approve_response::v0_7 as approve_response;
use vti_specs::auth::step_up::approve_response::v0_8 as approve_response_v0_8;
use vti_specs::auth::step_up::approver::attest::v0_2 as attest;
use vti_specs::auth::step_up::requests::show::v0_1 as requests_show;
use vti_trust_task_server::reject::details_within_bound;

use crate::auth::session::now_epoch;
use crate::server::AppState;

/// How long a pending mark waits for its gesture, and how long a recorded one
/// waits to be spent. Shorter than a session elevation's 900 s on purpose: a
/// mark authorizes one known act (design note §7).
pub const MARK_TTL_SECS: u64 = 300;

/// Evidence kind of a passkey assertion.
pub const EVIDENCE_WEBAUTHN: &str = "webauthn";
/// Evidence kind of a step-up approver's statement (approve-response 0.7).
pub const EVIDENCE_APPROVER_SIGNED: &str = "approverSigned";

/// Domain separation for [`operation_digest`], so this digest cannot collide
/// with any other SHA-256 over a canonical payload in the system — the VTA's
/// task-consent digest in particular, which is built the same way under
/// `vta/task-consent/v1\0`.
const DIGEST_DOMAIN: &[u8] = b"vtc/step-up/v1\0";

/// The task a hand-off names (`$defs.Handoff`'s `show`).
const REQUESTS_SHOW_TYPE: &str = <requests_show::Payload as trust_tasks_rs::Payload>::TYPE_URI;

const PENDING_PREFIX: &str = "pending:";
const MARK_PREFIX: &str = "mark:";
const HANDOFF_PREFIX: &str = "handoff:";

/// The operation's digest: SHA-256 over the domain tag, the length-prefixed
/// type URI and the length-prefixed RFC 8785 canonical payload, as a
/// base58btc multibase multihash.
///
/// The type URI is inside the digest, and length-prefixed so the boundary
/// cannot shift, because two tasks can share a payload shape: a gesture taken
/// for one must not authorize the other.
///
/// Internal. It keys the redeemable mark and never leaves the process — see
/// [`wire_digest`] for the value an approver sees.
pub fn operation_digest(type_uri: &str, payload: &Value) -> Result<String, AppError> {
    digest_with(type_uri, payload, None)
}

/// [`operation_digest`] salted with the step-up `challenge` — the `boundTo` the
/// approver is shown and the refusal carries.
///
/// Salted because an `acl/grant` payload is short and predictable, so an
/// unsalted digest in transit is a confirmation oracle for which grant was
/// being authorized (approve-request 0.3, step 4a).
pub fn wire_digest(type_uri: &str, payload: &Value, challenge: &str) -> Result<String, AppError> {
    digest_with(type_uri, payload, Some(challenge))
}

fn digest_with(
    type_uri: &str,
    payload: &Value,
    challenge: Option<&str>,
) -> Result<String, AppError> {
    vti_common::task_consent::domain_digest(DIGEST_DOMAIN, type_uri, payload, challenge)
}

/// The step-up a gated operation refuses with: the inline
/// `auth/step-up/approve-request/0.5` payload, and — where the subject's own
/// wallet could answer it — the hand-off by which it fetches the step-up
/// (`auth/step-up/requests/show/0.1`, VTI-LNK-126).
///
/// Dereferences to the payload, so a reader of the request reads it as before.
#[derive(Debug, Clone)]
pub struct ApproveRequest {
    pub request: approve_request::Payload,
    pub handoff: Option<StepUpHandoff>,
}

impl ApproveRequest {
    /// A request with no hand-off.
    pub fn inline_only(request: approve_request::Payload) -> Self {
        Self {
            request,
            handoff: None,
        }
    }
}

/// Serialised as the inline request alone: the hand-off is carried beside it
/// only by [`refusal_details`], never inside the request.
impl Serialize for ApproveRequest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.request.serialize(serializer)
    }
}

impl std::ops::Deref for ApproveRequest {
    type Target = approve_request::Payload;
    fn deref(&self) -> &Self::Target {
        &self.request
    }
}

/// A single-use handle to one pending step-up, given only inline to the party
/// whose operation was refused (VTI-LNK-126). Its `Debug` hides the handle:
/// whoever holds it can read the operation once.
#[derive(Clone)]
pub struct StepUpHandoff {
    pub handle: String,
    /// Epoch seconds: the pending step-up's own expiry.
    pub expires_at: u64,
}

impl std::fmt::Debug for StepUpHandoff {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpHandoff")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The storage row a hand-off handle keys in `step_up_marks`: the pending
/// step-up's challenge, the inline request as given, and the operation exactly
/// as received.
///
/// Kept only while the step-up is pending, and removed by the first read
/// ([`take_handoff`]). Never on the wire: the response is built from it.
#[derive(Serialize, Deserialize)]
struct HandoffRecord {
    challenge: String,
    subject: String,
    /// The inline approve-request payload, as JSON.
    request: Value,
    type_uri: String,
    payload: Value,
    expires_at: u64,
}

/// A hand-off read and spent ([`take_handoff`]).
#[derive(Debug, Clone)]
pub struct HandoffShown {
    pub subject: String,
    /// The inline approve-request payload, as JSON.
    pub request: Value,
    pub type_uri: String,
    pub payload: Value,
    pub expires_at: u64,
}

/// A parked ceremony for one refused operation, keyed by its challenge.
#[derive(Serialize, Deserialize)]
struct PendingMark {
    /// The admin the operation acts as — the signer, or the admin a console
    /// key's delegation names. Only their factors were offered.
    admin_did: String,
    /// [`operation_digest`] of the refused operation.
    digest: String,
    /// [`wire_digest`] — what the approver was shown, echoed as `boundTo`.
    bound_to: String,
    type_uri: String,
    /// the relying party's own ceremony state. Its challenge *is* the step-up
    /// challenge, so the assertion binds the nonce this record is keyed by.
    /// Absent when the request did not accept `webauthn` — the subject holds
    /// only step-up approvers, or this community has no relying party.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auth_state: Option<PasskeyAuthentication>,
    /// The step-up approvers the request offered (`approvers`), when it
    /// accepted `approverSigned`. A statement is accepted only from one of
    /// these, and only while it is still a live, distinct approver of the
    /// subject (approve-response 0.7, step 4.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approvers: Vec<String>,
    /// When the ceremony was minted — the start of the lifetime a statement's
    /// `issuedAt` must fall in. `0` on a mark written before this was kept,
    /// read as `expires_at - MARK_TTL_SECS`.
    #[serde(default)]
    created_at: u64,
    expires_at: u64,
    /// The key that asked, for a gesture requested before the actor's standing
    /// is known — a signing-key enrolment ([`request_for_enrolment`]). Absent
    /// for every other gate, whose document is signed by the actor itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    requester: Option<String>,
}

impl PendingMark {
    fn created_at(&self) -> u64 {
        if self.created_at == 0 {
            self.expires_at.saturating_sub(MARK_TTL_SECS)
        } else {
            self.created_at
        }
    }
}

// Hand-written so a stray `?pending` in a log line prints the binding and not
// the ceremony state.
impl std::fmt::Debug for PendingMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingMark")
            .field("admin_did", &self.admin_did)
            .field("bound_to", &self.bound_to)
            .field("type_uri", &self.type_uri)
            .field("approvers", &self.approvers)
            .field("expires_at", &self.expires_at)
            .field("requester", &self.requester)
            .finish_non_exhaustive()
    }
}

/// A recorded gesture, waiting for the one operation it authorizes.
#[derive(Debug, Serialize, Deserialize)]
struct RedeemableMark {
    expires_at: u64,
    /// Which factor answered, and what it was shown — carried so an act that
    /// must record its step-up evidence (a git break-glass,
    /// `git-ns/right/break-glass/0.3` step 9) can. Absent on a mark written
    /// before this was recorded; such a mark still authorizes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<String>,
    /// [`EVIDENCE_WEBAUTHN`] or [`EVIDENCE_APPROVER_SIGNED`]; absent on a mark
    /// written before this was recorded, which was always a passkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// The challenge the gesture answered and when its ceremony began — what a
    /// self-service approver enrolment binds its new approver's statement to
    /// (`auth/step-up/approver/enroll/0.1`, *Authorization*).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    challenge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created_at: Option<u64>,
}

/// What a spent mark shows about the gesture behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepUpEvidence {
    /// [`EVIDENCE_WEBAUTHN`] or [`EVIDENCE_APPROVER_SIGNED`].
    pub kind: String,
    /// Credential id (hex) of the passkey that asserted user verification —
    /// or, for `approverSigned`, the approver `did:key` whose statement
    /// answered.
    pub credential_id: String,
    /// The salted digest the approver was shown.
    pub bound_to: String,
}

impl From<StepUpEvidence> for vtc_audit::StepUpEvidence {
    fn from(e: StepUpEvidence) -> Self {
        Self {
            kind: e.kind,
            credential_id: e.credential_id,
            bound_to: e.bound_to,
        }
    }
}

/// A recorded gesture, read without spending it ([`peek_mark`]).
#[derive(Debug, Clone)]
pub struct MarkInfo {
    /// The challenge the gesture answered.
    pub challenge: String,
    /// The lifetime of the ceremony it answered, as epoch seconds.
    pub created_at: u64,
    pub expires_at: u64,
    pub evidence: StepUpEvidence,
}

/// [`Gate`], with the spent gesture's evidence.
#[derive(Debug)]
pub enum EvidencedGate {
    Satisfied(StepUpEvidence),
    Required(Box<ApproveRequest>),
}

/// Read and remove `key` in one step ([`KeyspaceHandle::take_raw`]), so of two
/// concurrent callers exactly one gets the row.
async fn take<T: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    key: String,
) -> Result<Option<T>, AppError> {
    ks.take_raw(key)
        .await?
        .map(|raw| serde_json::from_slice(&raw))
        .transpose()
        .map_err(|e| AppError::Internal(format!("step-up mark does not parse: {e}")))
}

impl Ceremony for PendingMark {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl AuthenticationCeremony for PendingMark {
    fn authentication(&self) -> Option<&PasskeyAuthentication> {
        self.auth_state.as_ref()
    }
}

/// Take the parked ceremony for `challenge`: one atomic read-and-delete
/// (single use, VTI-SES-001–004), then its expiry. The relying party
/// finishes only a mark taken so.
async fn take_pending(
    ks: &KeyspaceHandle,
    challenge: &str,
) -> Result<Taken<PendingMark>, ApproveError> {
    match ceremony::take::<PendingMark, _>(
        &KeyspaceCeremonies(ks),
        pending_key(challenge).as_bytes(),
    )
    .await
    {
        Ok(taken) => Ok(taken),
        Err(TakeError::Expired) => Err(ApproveError::ChallengeExpired),
        Err(TakeError::Store(e)) => Err(ApproveError::Internal(e)),
        Err(TakeError::Unreadable(e)) => Err(ApproveError::Internal(AppError::Internal(format!(
            "step-up mark does not parse: {e}"
        )))),
        Err(_) => Err(ApproveError::ChallengeUnknown),
    }
}

fn pending_key(challenge: &str) -> String {
    format!("{PENDING_PREFIX}{challenge}")
}

fn mark_key(admin_did: &str, digest: &str) -> String {
    format!("{MARK_PREFIX}{admin_did}:{digest}")
}

fn handoff_key(handle: &str) -> String {
    format!("{HANDOFF_PREFIX}{handle}")
}

/// What [`redeem_or_request`] found.
#[derive(Debug)]
pub enum Gate {
    /// A recorded gesture for exactly this operation existed and has now been
    /// **spent**. The caller commits the operation.
    Satisfied,
    /// No gesture yet. A ceremony is parked; the caller refuses with
    /// [`refusal_details`] over this request.
    Required(Box<ApproveRequest>),
}

/// Spend the recorded gesture for `(admin_did, this operation)`, or park a
/// ceremony and return the approve-request that asks for one.
///
/// Call it **after** every check that decides whether the operation is allowed
/// and **before** anything is written: a mark is removed here, so an operation
/// refused afterwards needs another gesture, and an operation that would be
/// refused anyway should never ask the human for one.
///
/// `reason` is what the approver's device shows and what the human consents to,
/// so it must name the act specifically.
pub async fn redeem_or_request(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
    reason: &str,
) -> Result<Gate, AppError> {
    Ok(
        match redeem_or_request_with_evidence(state, admin_did, type_uri, payload, reason).await? {
            EvidencedGate::Satisfied(_) => Gate::Satisfied,
            EvidencedGate::Required(r) => Gate::Required(r),
        },
    )
}

/// [`redeem_or_request`], returning the spent gesture's evidence — for an act
/// whose audit record must carry it.
pub async fn redeem_or_request_with_evidence(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
    reason: &str,
) -> Result<EvidencedGate, AppError> {
    let ks = &state.step_up_marks_ks;
    let digest = operation_digest(type_uri, payload)?;
    let key = mark_key(admin_did, &digest);

    // Removed before it is honoured, so two concurrent re-sends of the same
    // document cannot both find it. An expired mark is removed the same way and
    // then treated as absent.
    if let Some(mark) = take::<RedeemableMark>(ks, key).await?
        && now_epoch() < mark.expires_at
    {
        info!(admin = %admin_did, task = %type_uri, "operation-bound step-up spent");
        return Ok(EvidencedGate::Satisfied(StepUpEvidence {
            kind: mark.kind.unwrap_or_else(|| EVIDENCE_WEBAUTHN.into()),
            credential_id: mark.credential_id.unwrap_or_default(),
            bound_to: mark.bound_to.unwrap_or_default(),
        }));
    }

    let request = request_step_up(state, admin_did, type_uri, payload, reason).await?;
    Ok(EvidencedGate::Required(Box::new(request)))
}

/// The factors a bound step-up asked of one subject may be answered with.
pub(crate) struct Factors {
    /// Their live, distinct step-up approvers.
    pub approvers: Vec<String>,
    /// The passkeys a gesture may come from.
    pub passkeys: Vec<Passkey>,
}

impl Factors {
    /// Whether the subject holds no factor this gate would accept.
    pub fn is_empty(&self) -> bool {
        self.approvers.is_empty() && self.passkeys.is_empty()
    }
}

/// The factors that count for `admin_did`'s bound step-up — the factor-union
/// rule (approver design note §4, *Supersedes*).
///
/// Once `admin_did` holds a **dedicated** step-up factor — a step-up approver
/// ([`super::approver`]) or a step-up passkey (`crate::step_up_passkey`) — only
/// those count, and their ordinary session passkeys stop answering (security
/// decision 2026-09-30, widened to the union): a dedicated factor exists
/// precisely so a subject's second factor cannot be satisfied by whatever else
/// they happen to hold. A subject with no dedicated factor keeps today's route
/// — any of their registered session passkeys — so enrolling nothing is never
/// a lockout. A member who is no console user holds only dedicated factors,
/// and this is the one place they count at all.
pub(crate) async fn factors_of(state: &AppState, admin_did: &str) -> Result<Factors, AppError> {
    let approvers: Vec<String> = super::approver::live_approvers(state, admin_did)
        .await?
        .into_iter()
        .map(|r| r.approver_did)
        .collect();
    let step_up_passkeys = crate::step_up_passkey::credentials_of(state, admin_did).await?;
    let passkeys = if approvers.is_empty() && step_up_passkeys.is_empty() {
        get_passkey_user_by_did(&state.passkey_ks, admin_did)
            .await?
            .map(|u| u.credentials)
            .unwrap_or_default()
    } else {
        step_up_passkeys
    };
    Ok(Factors {
        approvers,
        passkeys,
    })
}

/// Whether `admin_did` holds a dedicated step-up factor (approver or step-up
/// passkey), in which case their session passkeys no longer count.
async fn holds_dedicated_factor(state: &AppState, admin_did: &str) -> Result<bool, AppError> {
    Ok(!super::approver::live_approvers(state, admin_did)
        .await?
        .is_empty()
        || !crate::step_up_passkey::credentials_of(state, admin_did)
            .await?
            .is_empty())
}

/// A fresh step-up challenge when no WebAuthn ceremony mints one: 256 bits
/// from the CSPRNG, base64url (VTI-SES-001).
fn fresh_challenge() -> String {
    use base64::Engine as _;
    use rand::Rng as _;
    let mut raw = [0u8; 32];
    rand::rng().fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// Park a ceremony for `(admin_did, this operation)` and return the
/// approve-request 0.5 that asks for it, without looking for a recorded
/// gesture first. [`redeem_or_request_with_evidence`] is the usual door; a
/// gate that reads the mark itself ([`peek_mark`]) asks here.
///
/// The challenge is bound to `(subject, operation, expiry)` server-side and is
/// single use (VTI-SES-001–004): [`approve`] and [`approve_with_statement`]
/// take the pending mark atomically.
pub(crate) async fn request_step_up(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
    reason: &str,
) -> Result<ApproveRequest, AppError> {
    // Only the actor's own factors. A signed document names one actor; any
    // other principal's factor answering for them would be exactly the
    // substitution the gate exists to stop. Either way the answer must also
    // carry the actor's own signature
    // (`trust_tasks::handle_step_up_approve_response`): the factor is beside
    // the proof, never instead of it.
    let factors = factors_of(state, admin_did).await?;
    let webauthn = state
        .webauthn
        .as_ref()
        .filter(|_| !factors.passkeys.is_empty());
    if factors.approvers.is_empty() && webauthn.is_none() {
        return Err(AppError::StepUpRequired(if factors.passkeys.is_empty() {
            format!(
                "this operation needs a step-up from {admin_did}, who holds no step-up factor at \
                 this community (no step-up approver and no passkey). Another community \
                 administrator can invite them to enrol an approver (Members → the member → \
                 Invite to enrol an approver), or the operator can mint that invite on the host \
                 with `vtc admin enrol-approver --did {admin_did}` while the daemon is stopped; \
                 then retry"
            )
        } else {
            "this operation needs a passkey gesture, and this community has no WebAuthn \
             relying party configured"
                .into()
        }));
    }

    let (challenge, auth_state, options) = match webauthn {
        Some(webauthn) => {
            let (rcr, auth_state) = webauthn
                .start_passkey_authentication(&factors.passkeys)
                .map_err(|e| {
                    AppError::Internal(format!("webauthn authentication start failed: {e}"))
                })?;
            let options = serde_json::to_value(&rcr.public_key)
                .map_err(|e| AppError::Internal(format!("webauthn options serialise: {e}")))?;
            let challenge = options["challenge"]
                .as_str()
                .ok_or_else(|| AppError::Internal("webauthn options carry no challenge".into()))?
                .to_string();
            (challenge, Some(auth_state), Some(options))
        }
        None => (fresh_challenge(), None, None),
    };
    let bound_to = wire_digest(type_uri, payload, &challenge)?;
    let now = now_epoch();
    let pending = PendingMark {
        admin_did: admin_did.to_string(),
        digest: operation_digest(type_uri, payload)?,
        bound_to: bound_to.clone(),
        type_uri: type_uri.to_string(),
        auth_state,
        approvers: factors.approvers.clone(),
        created_at: now,
        expires_at: now.saturating_add(MARK_TTL_SECS),
        requester: None,
    };
    state
        .step_up_marks_ks
        .insert(pending_key(&challenge), &pending)
        .await?;

    let request = approve_request_payload(
        admin_did,
        &challenge,
        &bound_to,
        reason,
        options.as_ref(),
        &factors.approvers,
    )?;
    // A hand-off only where the subject's own wallet can answer: a step-up
    // approver's statement. A passkey bound to this community's relying party
    // is answered where it is registered, which is never a wallet reading a
    // trigger link.
    let handoff = if factors.approvers.is_empty() {
        None
    } else {
        Some(
            mint_handoff(
                state,
                &challenge,
                admin_did,
                &request,
                type_uri,
                payload,
                pending.expires_at,
            )
            .await?,
        )
    };
    info!(
        admin = %admin_did,
        task = %type_uri,
        %bound_to,
        approvers = factors.approvers.len(),
        webauthn = options.is_some(),
        handoff = handoff.is_some(),
        "operation-bound step-up requested"
    );
    Ok(ApproveRequest { request, handoff })
}

/// A 16-byte handle (VTI-LNK-126), base64url without padding.
fn fresh_handle() -> String {
    use base64::Engine as _;
    use rand::Rng as _;
    let mut raw = [0u8; 16];
    rand::rng().fill_bytes(&mut raw);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)
}

/// Record the hand-off for one pending step-up: its challenge, the request as
/// given inline, and the operation exactly as received.
async fn mint_handoff(
    state: &AppState,
    challenge: &str,
    subject: &str,
    request: &approve_request::Payload,
    type_uri: &str,
    payload: &Value,
    expires_at: u64,
) -> Result<StepUpHandoff, AppError> {
    let handle = fresh_handle();
    let record = HandoffRecord {
        challenge: challenge.to_string(),
        subject: subject.to_string(),
        request: serde_json::to_value(request)
            .map_err(|e| AppError::Internal(format!("approve-request serialise: {e}")))?,
        type_uri: type_uri.to_string(),
        payload: payload.clone(),
        expires_at,
    };
    state
        .step_up_marks_ks
        .insert(handoff_key(&handle), &record)
        .await?;
    Ok(StepUpHandoff { handle, expires_at })
}

/// Read a hand-off and spend it, for the step-up's subject only: the first
/// read of a live handle by `reader`, when `reader` is the subject, gets the
/// step-up and its operation, and every later one `None`
/// (`auth/step-up/requests/show/0.2`, consumer items 1 – 3). `None` too for a
/// handle never minted, past its expiry, or whose step-up was already
/// answered — one answer for all, so a handle tells nothing about which.
///
/// A reading by anyone but the subject is `None` as well, and **leaves the
/// handle live** (VTI-LNK-126): someone who saw the link learns nothing, not
/// even that the handle exists, and cannot spend it before the person's own
/// wallet reads it. The record is looked at first and taken only once the
/// reader is known to be the subject, so the take stays the one atomic spend
/// two of the subject's own reads race for.
pub async fn take_handoff(
    state: &AppState,
    handle: &str,
    reader: &str,
) -> Result<Option<HandoffShown>, AppError> {
    let ks = &state.step_up_marks_ks;
    let key = handoff_key(handle);
    let Some(peeked) = ks.get::<HandoffRecord>(key.clone()).await? else {
        return Ok(None);
    };
    if peeked.subject != reader {
        return Ok(None);
    }
    let Some(record) = take::<HandoffRecord>(ks, key).await? else {
        return Ok(None);
    };
    // The row a handle keys is written once and never rewritten, so the one
    // taken is the one looked at; checked again rather than assumed.
    if record.subject != reader || now_epoch() >= record.expires_at {
        return Ok(None);
    }
    // Still pending: an approve-response takes the pending mark, so a step-up
    // already answered (or swept) has nothing left to show.
    if ks
        .get::<PendingMark>(pending_key(&record.challenge))
        .await?
        .is_none()
    {
        return Ok(None);
    }
    Ok(Some(HandoffShown {
        subject: record.subject,
        request: record.request,
        type_uri: record.type_uri,
        payload: record.payload,
        expires_at: record.expires_at,
    }))
}

/// Park a ceremony for a signing-key enrolment (`auth/signing-key/enroll/0.2`)
/// of a key acting for `identity_did`, requested by `requester` — the key
/// being enrolled — and return the inline approve-request.
///
/// The enrolment's standing is not yet known, so the answer must not depend
/// on it: the ceremony offers **every** registered console passkey, exactly as
/// an unauthenticated passkey login does, so a stranger's enrolment against
/// any DID gets the same kind of answer (enroll, *The refusal is not an
/// oracle*). It is delivered only inline, to the requester, and reaches none
/// of the identity's devices (enroll item 5). Only a passkey registered to
/// `identity_did` can then answer it ([`approve`]). It accepts `webauthn`
/// only: listing the identity's step-up approvers would be exactly the oracle
/// this request is built not to be.
pub async fn request_for_enrolment(
    state: &AppState,
    identity_did: &str,
    requester: &str,
    type_uri: &str,
    payload: &Value,
    reason: &str,
) -> Result<ApproveRequest, AppError> {
    let webauthn = state.webauthn.as_ref().ok_or_else(|| {
        AppError::StepUpRequired(
            "enrolling a signing key needs a passkey gesture, and this community has no \
             WebAuthn relying party configured"
                .into(),
        )
    })?;
    let passkeys = vti_passkey::store::get_all_passkeys(&state.passkey_ks).await?;
    if passkeys.is_empty() {
        return Err(AppError::StepUpRequired(
            "enrolling a signing key needs a passkey gesture, and no passkey is registered \
             with this community"
                .into(),
        ));
    }
    let (rcr, auth_state) = webauthn
        .start_passkey_authentication(&passkeys)
        .map_err(|e| AppError::Internal(format!("webauthn authentication start failed: {e}")))?;
    let options = serde_json::to_value(&rcr.public_key)
        .map_err(|e| AppError::Internal(format!("webauthn options serialise: {e}")))?;
    let challenge = options["challenge"]
        .as_str()
        .ok_or_else(|| AppError::Internal("webauthn options carry no challenge".into()))?
        .to_string();
    let bound_to = wire_digest(type_uri, payload, &challenge)?;
    let now = now_epoch();
    let pending = PendingMark {
        admin_did: identity_did.to_string(),
        digest: operation_digest(type_uri, payload)?,
        bound_to: bound_to.clone(),
        type_uri: type_uri.to_string(),
        auth_state: Some(auth_state),
        approvers: Vec::new(),
        created_at: now,
        expires_at: now.saturating_add(MARK_TTL_SECS),
        requester: Some(requester.to_string()),
    };
    state
        .step_up_marks_ks
        .insert(pending_key(&challenge), &pending)
        .await?;
    info!(identity = %identity_did, %requester, %bound_to, "signing-key enrolment step-up requested");
    // No hand-off: this request reaches only the requester (enroll item 5).
    approve_request_payload(
        identity_did,
        &challenge,
        &bound_to,
        reason,
        Some(&options),
        &[],
    )
    .map(ApproveRequest::inline_only)
}

/// Spend the recorded gesture for `(admin_did, this operation)`: `true` when a
/// live one existed and is now gone. Removed before it is honoured, so two
/// concurrent re-sends cannot both spend it.
pub async fn spend_mark(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
) -> Result<bool, AppError> {
    let key = mark_key(admin_did, &operation_digest(type_uri, payload)?);
    let ks = &state.step_up_marks_ks;
    Ok(take::<RedeemableMark>(ks, key)
        .await?
        .is_some_and(|mark| now_epoch() < mark.expires_at))
}

/// Whether a recorded gesture for `(admin_did, this operation)` is waiting,
/// **without spending it**.
///
/// For a gate that needs the gesture *and* something else — another admin's
/// consent, for unrestricted authority (`super::admin_consent`). It asks for the
/// gesture first, then the consent, and spends neither until both are present,
/// so a missing consent never costs the requester the gesture they already
/// made. [`redeem_or_request`] is still the spend: a mark this reports may have
/// lapsed or been spent by the time the caller redeems it.
pub async fn has_mark(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
) -> Result<bool, AppError> {
    Ok(peek_mark(state, admin_did, type_uri, payload)
        .await?
        .is_some())
}

/// The recorded gesture for `(admin_did, this operation)`, **without spending
/// it** — what it answered and with which factor. `None` when there is none,
/// or it has lapsed.
///
/// For a gate whose act also needs something bound to the gesture's own
/// challenge — a self-service approver enrolment, whose new approver signs
/// over that challenge (`auth/step-up/approver/enroll/0.1`) — and which must
/// leave the gesture in place when that something is refused. [`spend_mark`]
/// is still the spend.
pub async fn peek_mark(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
) -> Result<Option<MarkInfo>, AppError> {
    let digest = operation_digest(type_uri, payload)?;
    let Some(mark) = state
        .step_up_marks_ks
        .get::<RedeemableMark>(mark_key(admin_did, &digest))
        .await?
        .filter(|mark| now_epoch() < mark.expires_at)
    else {
        return Ok(None);
    };
    let created_at = mark
        .created_at
        .unwrap_or_else(|| mark.expires_at.saturating_sub(2 * MARK_TTL_SECS));
    Ok(Some(MarkInfo {
        challenge: mark.challenge.unwrap_or_default(),
        created_at,
        expires_at: mark.expires_at,
        evidence: StepUpEvidence {
            kind: mark.kind.unwrap_or_else(|| EVIDENCE_WEBAUTHN.into()),
            credential_id: mark.credential_id.unwrap_or_default(),
            bound_to: mark.bound_to.unwrap_or_default(),
        },
    }))
}

/// The inline `auth/step-up/approve-request/0.5` payload: `boundTo` present,
/// `sessionId` absent, `accepts` exactly the kinds this gate will take for this
/// subject — `approverSigned` with its `approvers` when they hold any,
/// `webauthn` with its options when a passkey of theirs counts — and no other
/// (approve-request 0.5, producer item 8).
///
/// Built as JSON and read back through the generated type's schema check, so a
/// request this service emits is one the specification admits.
fn approve_request_payload(
    admin_did: &str,
    challenge: &str,
    bound_to: &str,
    reason: &str,
    options: Option<&Value>,
    approvers: &[String],
) -> Result<approve_request::Payload, AppError> {
    let mut accepts = Vec::new();
    let mut value = json!({
        "subject": admin_did,
        "challenge": challenge,
        "boundTo": bound_to,
        "reason": reason,
        "targetAcr": "aal2",
        "ttlSeconds": MARK_TTL_SECS,
    });
    if !approvers.is_empty() {
        accepts.push(EVIDENCE_APPROVER_SIGNED);
        value["approvers"] = json!(approvers);
    }
    if let Some(options) = options {
        // The WebAuthn options narrowed to the members the published
        // `CredentialRequestOptions` carries. The relying party adds members of its
        // own (`hints`, an empty `extensions`) that the component does not
        // define.
        let allow_credentials: Vec<Value> = options["allowCredentials"]
            .as_array()
            .map(|creds| {
                creds
                    .iter()
                    .map(|c| json!({ "type": "public-key", "id": c["id"] }))
                    .collect()
            })
            .unwrap_or_default();
        let mut webauthn = json!({
            "challenge": challenge,
            "allowCredentials": allow_credentials,
            // The gate refuses a silent assertion, so ask for UV rather than
            // let a platform decide it was not needed.
            "userVerification": "required",
        });
        if let Some(rp_id) = options.get("rpId").filter(|v| v.is_string()) {
            webauthn["rpId"] = rp_id.clone();
        }
        if let Some(timeout) = options.get("timeout").filter(|v| v.is_u64()) {
            webauthn["timeout"] = timeout.clone();
        }
        accepts.push(EVIDENCE_WEBAUTHN);
        value["webauthn"] = webauthn;
    }
    value["accepts"] = json!(accepts);
    use trust_tasks_rs::validate::ValidatedPayload as _;
    approve_request::Payload::validate_value(&value)
        .map_err(|e| AppError::Internal(format!("approve-request does not conform: {e}")))?;
    serde_json::from_value(value)
        .map_err(|e| AppError::Internal(format!("approve-request does not parse: {e}")))
}

/// The refusal a gated operation answers with while no gesture is recorded:
/// `permissionDenied`, with the ceremony inline (approve-request 0.5, *Inline
/// delivery*).
///
/// Beside it, where one was minted, `stepUpHandoff`
/// (`auth/step-up/requests/show/0.1`, `$defs.Handoff`): the handle by which the
/// subject's wallet fetches this step-up when the party refused cannot answer
/// it itself (VTI-LNK-126).
///
/// And `expects`: the approve-response versions this community records a
/// step-up from, as `trust-task-next-step` entries, each with the inline
/// request as its `hint` — 0.7 (signed for `assertionMethod`, an approver at
/// key level 1) and 0.8 beside it (signed for `authentication`). The entries
/// are alternatives (approve-response 0.8 consumer item 6a; requests/show 0.2
/// consumer item 6; VTI-KEY-089): without 0.8 named, an approver whose key
/// signs only for `authentication` is shut out of the hold.
///
/// An error's `details` may be 4,096 bytes long (SPEC §8.2.2), and a receiver
/// ignores a longer one whole. Each `hint` repeats `stepUpRequest`, so where the
/// three do not fit together the hints are left out and the request stays.
pub fn refusal_details(request: &ApproveRequest) -> Value {
    let mut details = json!({
        "stepUpRequest": request.request,
        "expects": response_expects(&request.request),
    });
    if let Some(handoff) = &request.handoff {
        details["stepUpHandoff"] = handoff_details(handoff);
    }
    if !details_within_bound(&details) {
        for entry in details["expects"].as_array_mut().into_iter().flatten() {
            if let Some(entry) = entry.as_object_mut() {
                entry.remove("hint");
            }
        }
        warn!(
            fits = details_within_bound(&details),
            "a step-up refusal's `details` exceeds the framework bound; left out the `expects` \
             hints, which repeat `stepUpRequest`"
        );
    }
    details
}

/// The `expects` entries of [`refusal_details`]: approve-response 0.7, then
/// 0.8, each with the same `hint`.
fn response_expects(request: &approve_request::Payload) -> Value {
    let reason = "a step-up by its `subject`, bound to this operation, is required";
    json!([
        {
            "typeUri": <approve_response::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            "reason": reason,
            "hint": request,
        },
        {
            "typeUri": <approve_response_v0_8::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            "reason": reason,
            "hint": request,
        },
    ])
}

/// The `details.stepUpHandoff` object.
fn handoff_details(handoff: &StepUpHandoff) -> Value {
    json!({
        "handle": handoff.handle,
        "expiresAt": rfc3339(handoff.expires_at),
        "show": REQUESTS_SHOW_TYPE,
    })
}

/// Epoch seconds as a whole-second RFC 3339 instant in UTC.
pub fn rfc3339(epoch: u64) -> String {
    clock::secs(
        clock::from_unix_secs(i64::try_from(epoch).unwrap_or(i64::MAX)).unwrap_or(UNIX_EPOCH),
    )
}

/// Why an approve-response was refused. Each maps onto a code
/// `auth/step-up/approve-response` declares.
#[derive(Debug)]
pub enum ApproveError {
    ChallengeUnknown,
    ChallengeExpired,
    SubjectMismatch,
    /// The approver answered with a factor this step-up did not accept. A
    /// `didSigned` approval proves possession of a signing key — which is the
    /// one thing a console key already has — so it never counts; `webauthn`
    /// and `approverSigned` count only where the request listed them.
    NoGate,
    /// The assertion failed. The hint is the machine-readable
    /// `details.reason` the code declares (approve-response 0.7's enum, see
    /// [`assertion_reason`]); the cause is logged, not sent.
    AssertionInvalid(&'static str),
    /// The answer needs its approver's own signature and carries none: a
    /// refusal is an approver-signed statement (approve-response 0.7 producer
    /// item 6, consumer item 1a).
    ProofRequired,
    /// The `approverSigned` statement is not a valid attest/0.1 document for
    /// this step-up (approve-response 0.7 `statementInvalid`).
    StatementInvalid,
    /// Its signer is not a live, distinct approver of the subject that was
    /// offered (approve-response 0.7 `approverNotBound`).
    ApproverNotBound,
    Internal(AppError),
}

impl From<AppError> for ApproveError {
    fn from(e: AppError) -> Self {
        Self::Internal(e)
    }
}

/// What a processed approve-response amounts to.
#[derive(Debug)]
pub enum Approved {
    /// The gesture is recorded against the operation `bound_to` names.
    Recorded { bound_to: String },
    /// A signed refusal. Nothing is recorded, and the pending ceremony is gone.
    Declined { reason: String },
}

/// Process an `auth/step-up/approve-response/0.7` passkey answer or refusal
/// for a pending mark — signed by the subject, or (the console's answer)
/// unsigned, the assertion its only evidence.
///
/// The pending mark is removed first, whatever follows, so a challenge is
/// answerable once. The operation the gesture authorizes is read from **this
/// service's own record** of the refusal, never from the approve-response,
/// whose producer could otherwise nominate a different act (approve-request 0.3,
/// *A bound step-up elevates nothing*). An unsigned answer decides nothing
/// else either (approve-response 0.7 consumer item 4a): a refusal needs a
/// proof, and `grantedAcr` and `ext` are never read here.
pub async fn approve(
    state: &AppState,
    payload: &approve_response::Payload,
    signed_by_subject: bool,
) -> Result<Approved, ApproveError> {
    let ks = &state.step_up_marks_ks;
    let challenge = payload.challenge.to_string();
    // Taken atomically: an unsigned answer carries no proof, so its `id` is
    // the sender's to choose and the spine's replay cache cannot stop two
    // concurrent copies of one assertion. Only one of them may find the
    // ceremony, or a second mark could be recorded after the first is spent.
    let taken = take_pending(ks, &challenge).await?;
    let pending = taken.record();
    // A bound step-up is for the operation's actor, and it has no session: a
    // response naming either a different subject or a session answers a request
    // this service did not make.
    if payload.subject.as_str() != pending.admin_did || payload.session_id.is_some() {
        return Err(ApproveError::SubjectMismatch);
    }

    if payload.decision == approve_response::PayloadDecision::Denied {
        if !signed_by_subject {
            return Err(ApproveError::ProofRequired);
        }
        info!(admin = %pending.admin_did, task = %pending.type_uri, "operation-bound step-up declined");
        return Ok(Approved::Declined {
            reason: payload
                .denied_reason
                .as_ref()
                .map(|r| r.to_string())
                .unwrap_or_else(|| "declined by the approver".to_string()),
        });
    }

    let assertion = match payload.evidence.as_ref() {
        Some(approve_response::Evidence::Webauthn { assertion }) => assertion,
        // `didSigned` explicitly or by omission, `approverSigned` (which
        // [`approve_with_statement`] takes), and any kind this build does not
        // know. `Evidence` is generated from a tagged union that may grow,
        // so there is no arm here that could fall through to a gate the
        // approver did not present.
        _ => return Err(ApproveError::NoGate),
    };
    // `webauthn` was not among what this step-up accepted (the subject holds
    // only approvers, or the community no relying party): approve-response 0.7
    // consumer item 1, a kind not listed in `accepts` is `noGate`.
    if pending.auth_state.is_none() {
        return Err(ApproveError::NoGate);
    }
    let credential = public_key_credential(assertion)?;

    let webauthn = state.webauthn.as_ref().ok_or_else(|| {
        ApproveError::Internal(AppError::Internal("WebAuthn not configured".into()))
    })?;
    let done = webauthn.finish_authentication(taken, &credential);
    let pending = done.record;
    let result = done.result
        .map_err(|e| {
            warn!(admin = %pending.admin_did, error = %e, "operation-bound step-up assertion did not verify");
            ApproveError::AssertionInvalid(assertion_reason(&e))
        })?;

    // Possession alone is one factor. The design's whole premise is a human
    // gesture, and a silent assertion is not one — an unsigned answer without
    // the user-verified flag is refused by approve-response 0.7 consumer item
    // 4 in any case.
    if !result.user_verified() {
        return Err(ApproveError::AssertionInvalid("userNotVerified"));
    }

    // The ceremony only offered the admin's own credentials, and the relying party
    // refuses one it did not offer — but the offer is state this service wrote,
    // and "whose passkey answered" is the question the gate turns on, so it is
    // answered from the registration record rather than inferred.
    //
    // A session passkey, or a step-up passkey of the subject's. A step-up
    // passkey revoked since the ceremony began has lost its mapping, so it
    // resolves to nobody and is refused here (`credentialUnknown`).
    //
    // Either answers signed or unsigned: approve-response 0.7 makes a
    // user-verified assertion by the approver's own registered passkey
    // evidence on its own. A step-up passkey is the stronger of the two — a
    // dedicated factor — and once a subject holds one their session passkeys
    // stop counting ([`factors_of`]), so refusing it unsigned would leave a
    // console administrator who enrolled one no way to answer at all.
    let cred_id_hex = hex::encode(<_ as AsRef<[u8]>>::as_ref(result.cred_id()));
    let (mut user, step_up) =
        match get_passkey_user_by_cred(&state.passkey_ks, &cred_id_hex).await? {
            Some(u) => (u, false),
            None => (
                get_passkey_user_by_cred(&state.step_up_passkeys_ks, &cred_id_hex)
                    .await?
                    .ok_or(ApproveError::AssertionInvalid("credentialUnknown"))?,
                true,
            ),
        };
    // The party the passkey is registered to is the approver, and it must be
    // the subject this step-up was asked of (approve-response 0.7 consumer
    // item 4, `webauthn`: `subjectMismatch`).
    if user.did != pending.admin_did {
        warn!(
            admin = %pending.admin_did,
            asserted = %user.did,
            "operation-bound step-up refused: another subject's passkey answered"
        );
        return Err(ApproveError::SubjectMismatch);
    }
    // Belt and suspenders on the factor-union rule `factors_of` already
    // enforces by never offering a session passkey once a dedicated factor
    // exists (so the relying party itself would refuse an assertion over one): if the
    // subject now holds a step-up passkey or a step-up approver, a session
    // passkey may not have answered. Unreachable through this door alone, but
    // the record is this service's own and worth trusting rather than assuming.
    if !step_up && holds_dedicated_factor(state, &pending.admin_did).await? {
        warn!(
            admin = %pending.admin_did,
            "operation-bound step-up refused: a session passkey answered for a subject who \
             holds a dedicated step-up factor"
        );
        return Err(ApproveError::AssertionInvalid("credentialNotAccepted"));
    }
    // `[webauthn.attestation.require]`: a step-up passkey must meet
    // `step_up`, a console passkey `admin` — re-checked now, so a model
    // revoked since it registered stops approving. Decided before the counter
    // is written back, which moves `user`.
    let role = if step_up {
        crate::config::PasskeyRole::StepUp
    } else {
        crate::config::PasskeyRole::Admin
    };
    let meets = match user
        .credentials
        .iter()
        .find(|c| hex::encode(c.cred_id().as_slice()) == cred_id_hex)
    {
        Some(used) => {
            crate::webauthn::passkey_meets_requirement(
                state,
                role,
                used,
                &pending.admin_did,
                "boundStepUp",
            )
            .await
        }
        None => Err(String::new()),
    };
    // WebAuthn's replay defence is the signature counter, so persist it.
    if step_up {
        crate::step_up_passkey::record_use(&state.step_up_passkeys_ks, user, &result).await?;
    } else {
        for cred in &mut user.credentials {
            cred.update_credential(&result);
        }
        store_passkey_user(&state.passkey_ks, &user).await?;
    }
    if meets.is_err() {
        return Err(ApproveError::AssertionInvalid("credentialNotAccepted"));
    }

    let expires_at = now_epoch().saturating_add(MARK_TTL_SECS);
    ks.insert(
        mark_key(&pending.admin_did, &pending.digest),
        &RedeemableMark {
            expires_at,
            credential_id: Some(cred_id_hex.clone()),
            bound_to: Some(pending.bound_to.clone()),
            kind: Some(EVIDENCE_WEBAUTHN.into()),
            challenge: Some(challenge),
            created_at: Some(pending.created_at()),
        },
    )
    .await?;

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                &pending.admin_did,
                None,
                AuditEvent::OperationStepUpRecorded(OperationStepUpData {
                    task: pending.type_uri.clone(),
                    bound_to: pending.bound_to.clone(),
                    credential_id: cred_id_hex,
                    expires_at: clock::from_unix_secs(expires_at as i64).unwrap_or(UNIX_EPOCH),
                }),
            )
            .await?;
    }
    info!(admin = %pending.admin_did, task = %pending.type_uri, bound_to = %pending.bound_to, "operation-bound step-up recorded");
    Ok(Approved::Recorded {
        bound_to: pending.bound_to,
    })
}

/// Process an `auth/step-up/approve-response/0.7` approval carrying
/// `evidence.kind = approverSigned` — a step-up approver's statement.
///
/// The caller has already verified the document's own proof and held its
/// signer to `subject` **by the subject's own DID**, never a console key's
/// delegation (approve-response 0.7, consumer item 1a: before the pending
/// step-up is looked up, so nobody else can spend it). Then, in the order 0.7
/// gives:
///
/// - step 2: the pending step-up, by challenge, taken atomically (single
///   use, VTI-SES-004) and unexpired;
/// - step 4: the echoes — `subject` the pending mark's, no `sessionId`;
/// - step 4.1: the statement, as attest/0.1 requires, over the object as
///   received, against **this service's own** record of the challenge and
///   `boundTo` ([`super::approver::verify_statement`]) → `statementInvalid`;
/// - step 4.2: its signer a live, distinct approver of the subject that the
///   request offered → `approverNotBound`.
///
/// Then the mark is recorded as for a passkey, with the approver DID as its
/// evidence, the approver's `lastUsedAt` is stamped, and the audit row names
/// the evidence kind and the approver (item 7). VTI-APV-015: the statement
/// counts because its key was bound under VTI-APV-016, is distinct from the
/// subject's signing keys, and is held behind a gesture.
pub async fn approve_with_statement(
    state: &AppState,
    subject: &str,
    challenge: &str,
    session_id_present: bool,
    statement: &Value,
) -> Result<Approved, ApproveError> {
    let ks = &state.step_up_marks_ks;
    // No passkey is verified here, so the mark is given up as taken.
    let pending = take_pending(ks, challenge).await?.into_record();
    if subject != pending.admin_did || session_id_present {
        return Err(ApproveError::SubjectMismatch);
    }
    // `approverSigned` was not offered for this step-up (the subject held no
    // approver when it was asked, or it is a signing-key enrolment, which only
    // ever accepts a passkey).
    if pending.approvers.is_empty() || pending.requester.is_some() {
        return Err(ApproveError::NoGate);
    }
    let ts = |t: u64| clock::from_unix_secs(t as i64).unwrap_or(UNIX_EPOCH);
    let expected = super::approver::ExpectedStatement {
        purpose: attest::PayloadPurpose::StepUp,
        subject: &pending.admin_did,
        challenge,
        bound_to: &pending.bound_to,
        not_before: ts(pending.created_at()),
        not_after: ts(pending.expires_at),
        approver: super::approver::ExpectedApprover::BoundAmong(&pending.approvers),
    };
    let verified = super::approver::verify_statement(state, statement, &expected)
        .await
        .map_err(|e| match e {
            super::approver::StatementError::Invalid(_) => ApproveError::StatementInvalid,
            super::approver::StatementError::NotBound => ApproveError::ApproverNotBound,
            super::approver::StatementError::Internal(e) => ApproveError::Internal(e),
        })?;
    let approver_did = verified.approver_did().to_string();

    let expires_at = now_epoch().saturating_add(MARK_TTL_SECS);
    ks.insert(
        mark_key(&pending.admin_did, &pending.digest),
        &RedeemableMark {
            expires_at,
            credential_id: Some(approver_did.clone()),
            bound_to: Some(pending.bound_to.clone()),
            kind: Some(EVIDENCE_APPROVER_SIGNED.into()),
            challenge: Some(challenge.to_string()),
            created_at: Some(pending.created_at()),
        },
    )
    .await?;
    super::approver::record_use(&state.step_up_approvers_ks, &approver_did).await?;

    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                &pending.admin_did,
                None,
                AuditEvent::OperationStepUpApproved(OperationStepUpApprovedData {
                    task: pending.type_uri.clone(),
                    bound_to: pending.bound_to.clone(),
                    evidence_kind: EVIDENCE_APPROVER_SIGNED.into(),
                    approver_did: approver_did.clone(),
                    expires_at: ts(expires_at),
                }),
            )
            .await?;
    }
    info!(
        admin = %pending.admin_did,
        task = %pending.type_uri,
        bound_to = %pending.bound_to,
        approver = %approver_did,
        "operation-bound step-up recorded from a step-up approver's statement"
    );
    Ok(Approved::Recorded {
        bound_to: pending.bound_to,
    })
}

/// approve-response 0.7's `assertionInvalid` `details.reason` for a relying-party
/// verification failure. The enum is closed — it is the task's declared
/// `detailsSchema`, part of the wire contract — so a failure with no reason of
/// its own is reported as the signature not verifying. That includes
/// [`WebauthnError::AmbiguousCredential`] (two allowed credentials under the
/// presented id, which §7.1 step 26 keeps from arising): it has no value of
/// its own in the enum, and the precise error is logged where this is called.
///
/// [`WebauthnError::AmbiguousCredential`]: vti_passkey::webauthn::WebauthnError::AmbiguousCredential
fn assertion_reason(e: &vti_passkey::webauthn::WebauthnError) -> &'static str {
    use vti_passkey::webauthn::WebauthnError as E;
    match e {
        E::MismatchedChallenge => "challengeMismatch",
        E::InvalidRPOrigin | E::CredentialCrossOrigin => "originMismatch",
        E::InvalidRPIDHash => "rpIdMismatch",
        E::UserNotVerified => "userNotVerified",
        E::CredentialPossibleCompromise => "counterRegressed",
        E::CredentialNotFound => "credentialUnknown",
        _ => "signatureInvalid",
    }
}

/// The published `AssertionResponse` as the relying party's `PublicKeyCredential`.
///
/// The two describe the same `navigator.credentials.get` result; they differ
/// only in naming the client extension outputs, which a passkey assertion does
/// not depend on.
fn public_key_credential(
    assertion: &approve_response::AssertionResponse,
) -> Result<PublicKeyCredential, ApproveError> {
    let r = &assertion.response;
    let mut response = json!({
        "authenticatorData": r.authenticator_data,
        "clientDataJSON": r.client_data_json,
        "signature": r.signature,
    });
    if let Some(handle) = &r.user_handle {
        response["userHandle"] = json!(handle);
    }
    // `rawId` is the credential id's bytes, and `id` is the same bytes in
    // base64url. Taking `rawId` from the published member rather than
    // re-deriving it means a producer that sent two different values is caught
    // by the relying party rather than papered over here.
    let value = json!({
        "id": assertion.id,
        "rawId": assertion.raw_id,
        "response": response,
        "type": "public-key",
        "extensions": {},
    });
    serde_json::from_value(value).map_err(|e| {
        warn!(error = %e, "operation-bound step-up assertion does not parse");
        ApproveError::AssertionInvalid("signatureInvalid")
    })
}

/// Verify a WebAuthn assertion whose challenge is `challenge` — bytes this
/// service chose and handed out, not ones the relying party minted — against `did`'s
/// own registered passkeys (session passkeys, and step-up passkeys),
/// user verification required. The credential id (hex) on success; a short
/// machine-readable hint on failure.
///
/// For `task-consent/decision/0.2`'s `webauthn` evidence, whose challenge the
/// specification fixes as the UTF-8 bytes of the decision's `challenge`
/// (VTI-APV-015's gesture, offered by an approver as an additional factor on
/// top of their own proof). A state is started over exactly these credentials
/// with the challenge the approver was given; every check the relying party
/// makes — origin, RP id hash, signature, user verification, credential
/// offered — runs.
pub(crate) async fn verify_assertion_over_challenge(
    state: &AppState,
    did: &str,
    challenge: &[u8],
    assertion: &Value,
) -> Result<String, &'static str> {
    let webauthn = state.webauthn.as_ref().ok_or("noRelyingParty")?;
    let mut passkeys = crate::step_up_passkey::credentials_of(state, did)
        .await
        .map_err(|_| "internal")?;
    passkeys.extend(
        get_passkey_user_by_did(&state.passkey_ks, did)
            .await
            .map_err(|_| "internal")?
            .map(|u| u.credentials)
            .unwrap_or_default(),
    );
    if passkeys.is_empty() {
        return Err("noPasskey");
    }
    let r = &assertion["response"];
    let mut response = json!({
        "authenticatorData": r["authenticatorData"],
        "clientDataJSON": r["clientDataJSON"],
        "signature": r["signature"],
    });
    if r["userHandle"].is_string() {
        response["userHandle"] = r["userHandle"].clone();
    }
    let credential: PublicKeyCredential = serde_json::from_value(json!({
        "id": assertion["id"],
        "rawId": assertion["rawId"],
        "response": response,
        "type": "public-key",
        "extensions": {},
    }))
    .map_err(|_| "unparseable")?;
    // Not a ceremony this relying party parked: the challenge is the
    // decision's own (task-consent/decision/0.2), and its single use is the
    // decision slot's — `admin_actions::decide` verifies this under the
    // action lock and records the slot decided, so the same decision (and
    // the assertion inside it) is never accepted twice.
    let result = webauthn
        .verify_assertion_over_external_challenge(&passkeys, challenge, &credential)
        .map_err(|e| {
            warn!(%did, error = %e, "decision evidence assertion did not verify");
            "verificationFailed"
        })?;
    if !result.user_verified() {
        return Err("userNotVerified");
    }
    let cred_id_hex = hex::encode(<_ as AsRef<[u8]>>::as_ref(result.cred_id()));
    // The signature counter is WebAuthn's replay defence: persist it, on
    // whichever store the credential lives in.
    let used = |user: &vti_passkey::store::PasskeyUser| {
        user.credentials
            .iter()
            .find(|c| hex::encode(c.cred_id().as_slice()) == cred_id_hex)
            .cloned()
    };
    // `[webauthn.attestation.require]`: `admin` for a console passkey,
    // `step_up` for a step-up passkey, re-checked now.
    let (role, passkey) = if let Ok(Some(mut user)) =
        get_passkey_user_by_cred(&state.passkey_ks, &cred_id_hex).await
        && user.did == did
    {
        let passkey = used(&user);
        for cred in &mut user.credentials {
            cred.update_credential(&result);
        }
        store_passkey_user(&state.passkey_ks, &user)
            .await
            .map_err(|_| "internal")?;
        (crate::config::PasskeyRole::Admin, passkey)
    } else if let Ok(Some(user)) =
        get_passkey_user_by_cred(&state.step_up_passkeys_ks, &cred_id_hex).await
        && user.did == did
    {
        let passkey = used(&user);
        crate::step_up_passkey::record_use(&state.step_up_passkeys_ks, user, &result)
            .await
            .map_err(|_| "internal")?;
        (crate::config::PasskeyRole::StepUp, passkey)
    } else {
        return Err("credentialUnregistered");
    };
    let passkey = passkey.ok_or("credentialUnregistered")?;
    crate::webauthn::passkey_meets_requirement(state, role, &passkey, did, "decisionEvidence")
        .await
        .map_err(|_| "credentialNotAccepted")?;
    Ok(cred_id_hex)
}

/// Remove every mark, pending or redeemable, whose life has ended. A storage
/// bound only: both reads above already treat an expired mark as absent.
pub async fn sweep_expired(ks: &KeyspaceHandle, now: SystemTime) -> Result<usize, AppError> {
    let now = clock::unix_secs(now).max(0) as u64;
    let mut removed = 0;
    for (prefix, expiry) in [
        (
            PENDING_PREFIX,
            expiry_of::<PendingMark> as fn(&[u8]) -> Option<u64>,
        ),
        (MARK_PREFIX, expiry_of::<RedeemableMark>),
        (HANDOFF_PREFIX, expiry_of::<HandoffRecord>),
    ] {
        for (key, value) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
            // An unreadable row can never be honoured, so it goes too.
            if expiry(&value).is_none_or(|at| now >= at) {
                ks.remove(key).await?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

trait Expiring {
    fn expires_at(&self) -> u64;
}
impl Expiring for PendingMark {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
impl Expiring for RedeemableMark {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
impl Expiring for HandoffRecord {
    fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

fn expiry_of<T: Expiring + serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<u64> {
    serde_json::from_slice::<T>(bytes)
        .ok()
        .map(|m| m.expires_at())
}

/// Record a spent-able gesture for `(admin_did, this operation)` as if the
/// admin had answered the ceremony — for tests of the acts it gates, which
/// have no authenticator. Never compiled into a production build.
#[cfg(any(test, feature = "test-support"))]
pub async fn record_mark_for_test(
    state: &AppState,
    admin_did: &str,
    type_uri: &str,
    payload: &Value,
) -> Result<(), AppError> {
    let digest = operation_digest(type_uri, payload)?;
    let now = now_epoch();
    state
        .step_up_marks_ks
        .insert(
            mark_key(admin_did, &digest),
            &RedeemableMark {
                expires_at: now.saturating_add(MARK_TTL_SECS),
                credential_id: Some("c0ffee".into()),
                bound_to: Some("zTestBound".into()),
                kind: Some(EVIDENCE_WEBAUTHN.into()),
                challenge: Some("dGVzdC1jaGFsbGVuZ2UtMDEyMzQ1Njc4OQ".into()),
                created_at: Some(now),
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.2";
    const CHANGE_ROLE: &str = "https://trusttasks.org/spec/vtc/members/role/set/0.1";

    fn payload(subject: &str) -> Value {
        json!({ "entry": { "subject": subject, "role": "admin", "scopes": [] } })
    }

    #[test]
    fn the_digest_is_stable_across_member_order() {
        let a = json!({ "entry": { "role": "admin", "subject": "did:key:z1", "scopes": [] } });
        let b = payload("did:key:z1");
        assert_eq!(
            operation_digest(GRANT, &a).unwrap(),
            operation_digest(GRANT, &b).unwrap()
        );
    }

    #[test]
    fn the_digest_binds_the_payload_and_the_task() {
        let p = payload("did:key:z1");
        let d = operation_digest(GRANT, &p).unwrap();
        assert_ne!(d, operation_digest(GRANT, &payload("did:key:z2")).unwrap());
        assert_ne!(
            d,
            operation_digest(CHANGE_ROLE, &p).unwrap(),
            "a gesture for one task must not authorize another with the same payload"
        );
    }

    #[test]
    fn the_wire_digest_is_salted_and_never_the_internal_one() {
        let p = payload("did:key:z1");
        let internal = operation_digest(GRANT, &p).unwrap();
        let a = wire_digest(GRANT, &p, "challenge-a").unwrap();
        let b = wire_digest(GRANT, &p, "challenge-b").unwrap();
        assert_ne!(a, internal);
        assert_ne!(
            a, b,
            "the salt is the challenge, so two requests do not link"
        );
    }

    #[test]
    fn the_digest_is_a_base58btc_sha256_multihash() {
        let d = operation_digest(GRANT, &payload("did:key:z1")).unwrap();
        let (base, bytes) = multibase::decode(&d).unwrap();
        assert_eq!(base, multibase::Base::Base58Btc);
        assert_eq!(&bytes[..2], &[0x12, 0x20], "sha2-256 multihash prefix");
        assert_eq!(bytes.len(), 34);
    }

    /// A step-up request for a subject of `did_len` characters, with one
    /// passkey, one approver and a hand-off.
    fn request_for(did_len: usize) -> ApproveRequest {
        let subject = format!("did:peer:2.{}", "a".repeat(did_len - 11));
        let request = approve_request_payload(
            &subject,
            "Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2U",
            "sha-256:abc",
            "Invite a member",
            Some(&options()),
            &["did:key:z6MkApprover".to_string()],
        )
        .unwrap();
        ApproveRequest {
            request,
            handoff: Some(StepUpHandoff {
                handle: "A".repeat(22),
                expires_at: 1_800_000_000,
            }),
        }
    }

    /// SPEC §8.2.2: `details` may be 4,096 bytes long, and a longer one is
    /// ignored whole. The hints repeat the request, so they go first.
    #[test]
    fn a_refusal_leaves_out_the_hints_before_its_details_are_too_long() {
        let short = refusal_details(&request_for(60));
        assert!(details_within_bound(&short));
        for entry in short["expects"].as_array().unwrap() {
            assert_eq!(entry["hint"], short["stepUpRequest"]);
        }

        let long = refusal_details(&request_for(2_000));
        assert!(details_within_bound(&long), "{long}");
        let expects = long["expects"].as_array().unwrap();
        assert_eq!(expects.len(), 2);
        assert!(expects.iter().all(|e| e.get("hint").is_none()));
        assert_eq!(
            long["stepUpRequest"]["subject"].as_str().unwrap().len(),
            2_000
        );
        assert_eq!(long["stepUpHandoff"]["handle"], "A".repeat(22));
    }

    fn options() -> Value {
        json!({
            "challenge": "Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2U",
            "rpId": "vtc.example.com",
            "timeout": 60000,
            "allowCredentials": [{ "type": "public-key", "id": "Y3JlZA", "transports": ["usb"] }],
            "userVerification": "preferred",
            "hints": [],
        })
    }

    /// Where the bound falls for the DIDs in use, with a request for a passkey: a
    /// classical `did:peer` keeps the hints, one with post-quantum keys does not
    /// fit even without them.
    #[test]
    fn the_subjects_did_decides_what_fits() {
        let details = |subject: &str| {
            let request = approve_request_payload(
                subject,
                &"c".repeat(43),
                &"b".repeat(51),
                &"r".repeat(180),
                Some(&options()),
                &[],
            )
            .unwrap();
            refusal_details(&ApproveRequest {
                request,
                handoff: Some(StepUpHandoff {
                    handle: "A".repeat(22),
                    expires_at: 1_800_000_000,
                }),
            })
        };
        let mediator = format!("did:webvh:{}:mediator.example.com", "Q".repeat(46));
        let classical = vta_sdk::did_peer::mint_tsp_peer(&mediator).unwrap().did;
        let fits = details(&classical);
        assert!(details_within_bound(&fits), "{classical}");
        assert!(fits["expects"][0].get("hint").is_some(), "{classical}");

        for length in [1_000, 3_000] {
            let fits = details(&format!("did:peer:2.{}", "a".repeat(length - 11)));
            assert!(details_within_bound(&fits), "{length}");
            assert!(fits["expects"][0].get("hint").is_none(), "{length}");
        }

        let post_quantum = vta_sdk::did_peer::mint_pq_client_peer(None).unwrap().did;
        assert!(!details_within_bound(&details(&post_quantum)));
    }

    #[test]
    fn the_inline_request_conforms_and_carries_no_session() {
        let req = approve_request_payload(
            "did:key:zAdmin",
            "Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2U",
            "zBound",
            "Grant the administrator role to did:key:zOther",
            Some(&options()),
            &[],
        )
        .expect("a conforming approve-request");
        let v = serde_json::to_value(&req).unwrap();
        assert!(v.get("sessionId").is_none(), "{v}");
        assert_eq!(v["boundTo"], "zBound");
        assert_eq!(v["webauthn"]["challenge"], v["challenge"]);
        assert_eq!(v["webauthn"]["userVerification"], "required");
        assert_eq!(v["accepts"], json!(["webauthn"]));
        assert!(v.get("approvers").is_none(), "{v}");
    }

    /// approve-request 0.5, producer item 8: `approvers` exactly when
    /// `approverSigned` is accepted, WebAuthn options exactly when `webauthn`
    /// is.
    #[test]
    fn vti_apv_015_the_inline_request_offers_exactly_the_factors_held() {
        let approver = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH".to_string();
        let only = approve_request_payload(
            "did:webvh:QmScid:wallet.example:alice",
            "Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2U",
            "zBound",
            "Grant the administrator role",
            None,
            std::slice::from_ref(&approver),
        )
        .expect("conforms");
        let v = serde_json::to_value(&only).unwrap();
        assert_eq!(v["accepts"], json!(["approverSigned"]));
        assert_eq!(v["approvers"], json!([approver]));
        assert!(v.get("webauthn").is_none(), "{v}");

        let both = approve_request_payload(
            "did:key:zAdmin",
            "Y2hhbGxlbmdlLWNoYWxsZW5nZS1jaGFsbGVuZ2U",
            "zBound",
            "Grant the administrator role",
            Some(&options()),
            std::slice::from_ref(&approver),
        )
        .expect("conforms");
        let v = serde_json::to_value(&both).unwrap();
        assert_eq!(v["accepts"], json!(["approverSigned", "webauthn"]));
        assert!(v.get("webauthn").is_some());
    }

    /// A recorded gesture is spent once, however many copies of the act race
    /// for it — the take is atomic, not a read followed by a remove.
    #[tokio::test]
    async fn concurrent_spends_of_one_mark_succeed_once() {
        let tv = crate::test_support::build_test_vtc().await;
        let p = payload("did:key:zRaced");
        record_mark_for_test(&tv.state, "did:key:zAdmin", GRANT, &p)
            .await
            .unwrap();
        let spends = (0..16).map(|_| spend_mark(&tv.state, "did:key:zAdmin", GRANT, &p));
        let won = futures_util::future::join_all(spends)
            .await
            .into_iter()
            .filter(|r| matches!(r, Ok(true)))
            .count();
        assert_eq!(won, 1);
    }
}
