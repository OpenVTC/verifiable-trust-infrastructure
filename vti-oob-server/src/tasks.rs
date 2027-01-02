//! The handlers: `auth/oob/request/0.2`, `redeem/0.2` and `0.7`, and `cancel/0.1`, and
//! the approver's tasks in two exchanges ([`crate::types`]) — the attested
//! one, `claim/0.2`, `prove/0.3` and `respond/0.3` (carrying a `grant/0.3`),
//! and the operational one, `claim/0.4`, `prove/0.6` and `respond/0.4`
//! (carrying a `grant/0.4`) — on the signed-document spine. Other versions
//! are not served.
//!
//! This module is the check order of base design §7.3–7.6
//! (`design-docs/vtc-qr-login-design.md`), with the trigger link contract's
//! changes (C5):
//!
//! - the claim carries `parentThreadId` equal to `payload.requestId`
//!   (VTI-LNK-054);
//! - `identify` is verified against the approver's `authentication`
//!   relationship, `grant` against `assertionMethod`;
//! - the step 1 and step 2 responses are signed with the service's
//!   `assertionMethod` key in the attested exchange, and with a key it lists
//!   under `authentication`, for `authentication`, in the operational one
//!   ([`OobHost::sign_step`], [`StepProof`]).
//!
//! # Key assurance level 2 or 3
//!
//! A service whose identity separates its keys by role holds no
//! `assertionMethod` key in the process that answers sign-in, and must serve
//! no version whose specification requires step 1 or step 2 to verify under
//! it (VTI-KEY-087). `claim/0.2`, `prove/0.3` and `respond/0.3` therefore
//! ask [`OobHost::serves_attested_steps`] before anything else, and refuse as
//! `unsupportedVersion` when it is `false`, changing nothing. The exchange is
//! fixed at the claim: a `prove` of the other one declines the request.
//! `claim/0.4`, `prove/0.6` and `respond/0.4` are served at every level. A
//! request claimed with `claim/0.2` at level 1 cannot finish once the service
//! answers that it is at level 2 or 3 — its next attested step is refused, a
//! `prove/0.6` or `respond/0.4` as its next step declines it, anything else
//! is refused, and it expires — so it fails closed and the wallet starts
//! sign-in again (`refuse_unserved`). The `respond` and `cancel` replies,
//! whose specifications name no proof, are signed as the request's last step
//! was — or for `authentication` once the attested exchange is not served,
//! since every Trust Task response is operational material (VTI-KEY-081).
//!
//! # No ACL pre-filter, and why that is safe
//!
//! Every signer here is a fresh Ed25519 `did:key` no ACL names: the browser's
//! `K_b` (`request`, `redeem`, `cancel`) and the wallet's per-scan `K_a`
//! (`claim`, `prove`, `respond`, `cancel`). [`precheck`] refuses any other
//! key before the spine verifies a proof (T21). Authority comes only from
//! the documents an approver's DID signs inside `prove` and `respond`, and
//! only the holder of `K_b` can turn the result into anything.
//!
//! # Audiences
//!
//! The audience is fixed at `request`, stored on the record, and repeated by
//! the service in the signed step 1 and step 2 responses, so the grant's
//! `contextDigest` covers it: an approval given for one audience cannot be
//! redeemed as another (T19). Each audience has its own gate
//! ([`OobHost::gate`]), and `redeem` hands the host the audience the approver
//! approved, never another.
//!
//! # Transports
//!
//! `request` needs the browser's `Origin` (T19), address and `User-Agent`,
//! and `redeem` holds a long poll and may set cookies, so both are served only
//! on the HTTPS door, which supplies an [`HttpContext`]. The wallet's tasks
//! travel on any transport the spine serves; `sameNetwork` is `"unknown"` off
//! HTTPS.

// The attested exchange's versions are superseded; they stay served beside the
// operational exchange so a wallet that predates it still signs in at level 1.
#![allow(deprecated)]

use serde::Serialize;
use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, StandardCode, TrustTask, TrustTaskCode};
use vti_common::auth::session::now_epoch;
use vti_trust_task_server::TrustTaskOutcome;
use vti_trust_task_server::reject::{
    extended_code, parse_payload, reject_with, reject_with_code, success_response,
};

use std::sync::atomic::{AtomicBool, Ordering};

use crate::audience::Audience;
use crate::host::{Approved, Completion, Eligibility, Gate, OobHost, SignInEvent};
use crate::http::HttpContext;
use crate::poll::{NOTIFIER, PollGuard, PollRefused};
use crate::record::{
    self, CLAIM_WINDOW_SECS, DECISION_WINDOW_SECS, MAX_PENDING_PER_ADDRESS, OobRequest, OobState,
    RequesterDetails, TransitionError,
};
use crate::types::{
    CANCEL_TYPE, CLAIM_TYPE, CLAIM_V0_4_TYPE, CancelPayload, CancelResponse, ClaimPayload,
    ClaimPayloadV0_4, GRANT_TYPE, GRANT_V0_4_TYPE, GRANT_V0_5_TYPE, GrantDecision,
    GrantDecisionV0_4, GrantDecisionV0_5, GrantPayload, GrantPayloadV0_4, GrantPayloadV0_5,
    GrantPurposeV0_4, GrantPurposeV0_5, IDENTIFY_TYPE, IDENTIFY_V0_2_TYPE, IdentifyPayload,
    IdentifyPayloadV0_2, PROVE_TYPE, PROVE_V0_6_TYPE, PendingHintV0_7, ProvePayload,
    ProvePayloadV0_6, REDEEM_TYPE, REDEEM_V0_7_TYPE, REQUEST_TYPE, RESPOND_TYPE, RESPOND_V0_4_TYPE,
    RESPOND_V0_5_TYPE, RedeemPayload, RedeemPayloadV0_7, RedeemReasonV0_7, RedeemResponse,
    RedeemResponseV0_7, RequestPayload, RequestResponse, RespondPayload, RespondPayloadV0_4,
    RespondPayloadV0_5, RespondResponse, RespondResponseV0_4, RespondResponseV0_5, Step1,
    Step1V0_4, Step2, Step2V0_6, StepProof,
};
use crate::util;

/// Exactly what [`dispatch`] routes. `identify` and `grant` are not here: they
/// are only ever carried inside `prove` and `respond`, and one sent by itself
/// is refused as an unsupported type.
pub const URIS: &[&str] = &[
    REQUEST_TYPE,
    CLAIM_TYPE,
    CLAIM_V0_4_TYPE,
    PROVE_TYPE,
    PROVE_V0_6_TYPE,
    RESPOND_TYPE,
    RESPOND_V0_4_TYPE,
    RESPOND_V0_5_TYPE,
    REDEEM_TYPE,
    REDEEM_V0_7_TYPE,
    CANCEL_TYPE,
];

/// Which of the two approver exchanges a `claim`, `prove` or `respond`
/// belongs to ([`crate::types`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Exchange {
    /// `claim/0.2`, `prove/0.3` (carrying `identify/0.1`), `respond/0.3`
    /// (carrying `grant/0.3`): steps signed for `assertionMethod`.
    Attested,
    /// `claim/0.4`, `prove/0.6` (carrying `identify/0.2`), `respond/0.4`
    /// (carrying `grant/0.4`) or `respond/0.5` (carrying `grant/0.5`, signed
    /// for `authentication` — VTI-KEY-089): steps signed for `authentication`.
    Operational,
}

impl Exchange {
    fn of(type_uri: &str) -> Self {
        match type_uri {
            CLAIM_V0_4_TYPE | PROVE_V0_6_TYPE | RESPOND_V0_4_TYPE | RESPOND_V0_5_TYPE => {
                Exchange::Operational
            }
            _ => Exchange::Attested,
        }
    }

    /// How this exchange's step 1 and step 2 are signed.
    fn step_proof(self) -> StepProof {
        match self {
            Exchange::Attested => StepProof::Attestation,
            Exchange::Operational => StepProof::Authentication,
        }
    }

    /// The `identify` this exchange's `prove` carries.
    fn identify_type(self) -> &'static str {
        match self {
            Exchange::Attested => IDENTIFY_TYPE,
            Exchange::Operational => IDENTIFY_V0_2_TYPE,
        }
    }

    /// The `grant` this exchange's step 2 is offered towards, recorded on the
    /// request ([`OobRequest::grant_type`]). The operational exchange's step 2
    /// is answered by `grant/0.4` or `grant/0.5` ([`GrantVersion::answers`]).
    fn grant_type(self) -> &'static str {
        match self {
            Exchange::Attested => GRANT_TYPE,
            Exchange::Operational => GRANT_V0_4_TYPE,
        }
    }
}

/// The version of the `grant` a `respond` carries, fixed by the `respond`'s
/// own version: `respond/0.3` carries `grant/0.3`, `respond/0.4` `grant/0.4`,
/// `respond/0.5` `grant/0.5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GrantVersion {
    V0_3,
    V0_4,
    V0_5,
}

impl GrantVersion {
    fn of_respond(respond_type: &str) -> Self {
        match respond_type {
            RESPOND_V0_4_TYPE => GrantVersion::V0_4,
            RESPOND_V0_5_TYPE => GrantVersion::V0_5,
            _ => GrantVersion::V0_3,
        }
    }

    fn type_uri(self) -> &'static str {
        match self {
            GrantVersion::V0_3 => GRANT_TYPE,
            GrantVersion::V0_4 => GRANT_V0_4_TYPE,
            GrantVersion::V0_5 => GRANT_V0_5_TYPE,
        }
    }

    /// Whether this grant answers a request whose step 2 was offered towards
    /// `expected` ([`OobRequest::expected_grant_type`]). Prove, grant and
    /// respond are versioned together (CONVENTIONS 0.2 §5 rules 3a, 3b):
    /// `grant/0.3` follows `prove/0.3`, and `prove/0.6`'s step 2 — recorded as
    /// offered towards `grant/0.4` — is answered by `grant/0.4` or by
    /// `grant/0.5`, whose payload is 0.4's and which only changes the
    /// relationship the approver signs it under (`respond/0.5`, Changes from
    /// 0.4). Serving both lets an approver at key level 1 still answer with
    /// 0.4, and one at level 2 or 3 answer at all (VTI-KEY-234).
    fn answers(self, expected: &str) -> bool {
        match self {
            GrantVersion::V0_5 => expected == GRANT_V0_4_TYPE,
            other => other.type_uri() == expected,
        }
    }
}

/// The `amr` a redeemed sign-in reports: a DID, out of band, with user
/// verification.
pub const AMR: &[&str] = &["did", "oob", "uv"];

/// A declared error code: `auth/oob/<task>:<local>` for the codes one task
/// declares, `auth/oob:<local>` for the family's shared ones (the published
/// `auth/oob` specifications, dtgwg-trust-tasks-tf `feat/auth-oob`).
// TODO: replace with generated trust-tasks types (their `error_codes`).
fn code(task: &str, local: &str) -> TrustTaskCode {
    const TASK_CODES: &[(&str, &str)] = &[
        ("claim", "alreadyClaimed"),
        ("prove", "numberMismatch"),
        ("redeem", "declined"),
        ("redeem", "pending"),
        ("request", "modeUnsupported"),
        ("request", "purposeUnsupported"),
        ("respond", "contextMismatch"),
    ];
    if TASK_CODES.contains(&(task, local)) {
        extended_code(&format!("auth/oob/{task}:{local}"))
    } else {
        extended_code(&format!("auth/oob:{local}"))
    }
}

fn task_of(type_uri: &str) -> &'static str {
    match type_uri {
        REQUEST_TYPE => "request",
        CLAIM_TYPE | CLAIM_V0_4_TYPE => "claim",
        PROVE_TYPE | PROVE_V0_6_TYPE => "prove",
        RESPOND_TYPE | RESPOND_V0_4_TYPE | RESPOND_V0_5_TYPE => "respond",
        REDEEM_TYPE | REDEEM_V0_7_TYPE => "redeem",
        _ => "cancel",
    }
}

/// Run before the spine verifies the proof of an `auth/oob` document: the
/// signer must be an Ed25519 `did:key` (T21, decided from the identifier
/// alone; `auth/oob:keyUnsupported`). `None` lets the document through, and
/// is the answer for any type not in [`URIS`]. The proof and recipient
/// requirements are the specifications' own, enforced by the spine from the
/// spec policy like any other published task.
pub fn precheck(doc: &TrustTask<Value>, type_uri: &str) -> Option<TrustTaskOutcome> {
    if !URIS.contains(&type_uri) {
        return None;
    }
    let task = task_of(type_uri);
    if !doc.issuer.as_deref().is_some_and(util::is_ed25519_did_key) {
        return Some(reject_with_code(
            doc,
            code(task, "keyUnsupported"),
            "the issuer must be an Ed25519 did:key generated for this exchange",
            None,
        ));
    }
    None
}

/// Handle one `auth/oob` document the spine has verified. `signer` is the
/// proven issuer ([`precheck`] required one). `None` for a type not in
/// [`URIS`].
pub async fn dispatch<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    type_uri: &str,
    signer: String,
) -> Option<TrustTaskOutcome> {
    Some(match type_uri {
        REQUEST_TYPE => handle_request(host, doc, signer).await,
        CLAIM_TYPE | CLAIM_V0_4_TYPE => {
            handle_claim(host, doc, signer, Exchange::of(type_uri)).await
        }
        PROVE_TYPE | PROVE_V0_6_TYPE => {
            handle_prove(host, doc, signer, Exchange::of(type_uri)).await
        }
        RESPOND_TYPE | RESPOND_V0_4_TYPE | RESPOND_V0_5_TYPE => {
            handle_respond(
                host,
                doc,
                signer,
                Exchange::of(type_uri),
                GrantVersion::of_respond(type_uri),
            )
            .await
        }
        REDEEM_TYPE => handle_redeem(host, doc, signer, RedeemVersion::V0_2).await,
        REDEEM_V0_7_TYPE => handle_redeem(host, doc, signer, RedeemVersion::V0_7).await,
        CANCEL_TYPE => handle_cancel(host, doc, signer).await,
        _ => return None,
    })
}

// ── Shared ──────────────────────────────────────────────────────────────────

async fn audit<H: OobHost>(
    host: &H,
    actor: &str,
    stage: &str,
    rec: &OobRequest<H::Audience>,
    member: Option<&str>,
    reason: Option<&str>,
    grant: Option<Value>,
) {
    host.audit(SignInEvent {
        actor,
        stage,
        record: rec,
        member,
        reason,
        grant,
    })
    .await;
}

/// The `requestId` a wallet document is about: `parentThreadId` when the
/// document carries one, else the carried document's own `payload.requestId`
/// — only a lookup key here; every check below compares against the record.
fn request_id_hint(doc: &TrustTask<Value>, carried: &Value) -> Option<String> {
    doc.parent_thread_id.clone().or_else(|| {
        carried
            .get("payload")
            .and_then(|p| p.get("requestId"))
            .and_then(Value::as_str)
            .map(str::to_string)
    })
}

/// Build a generated `auth/oob` type from the JSON this module assembles. The
/// generated types are `#[non_exhaustive]` and validate their members' patterns,
/// so going through JSON is how a value is constructed and checked against the
/// specification at once. A failure is this service's own bug, never the
/// caller's, so it is an internal error.
fn wire<T: serde::de::DeserializeOwned>(
    doc: &TrustTask<Value>,
    what: &str,
    value: Value,
) -> Result<T, TrustTaskOutcome> {
    serde_json::from_value(value).map_err(|e| {
        reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("{what} does not match its specification: {e}"),
            },
        )
    })
}

/// Sign a success payload as `proof` says ([`OobHost::sign_step`]), and
/// return the signed document with the outcome carrying it. The response is
/// addressed to the request's issuer (`recipient`) and answers its `id`
/// (`threadId`), which the operational exchange's wallet checks.
async fn signed<H: OobHost, R: Serialize>(
    host: &H,
    doc: &TrustTask<Value>,
    payload: R,
    proof: StepProof,
) -> Result<(Value, TrustTaskOutcome), TrustTaskOutcome> {
    let internal = |reason: String| reject_with(doc, RejectReason::InternalError { reason });
    let unsigned = success_response(doc, payload);
    let mut value: Value =
        serde_json::from_slice(&unsigned.body).map_err(|e| internal(e.to_string()))?;
    host.sign_step(&mut value, proof).await.map_err(internal)?;
    let body = serde_json::to_vec(&value).map_err(|e| internal(e.to_string()))?;
    Ok((
        value,
        TrustTaskOutcome {
            status: axum::http::StatusCode::OK,
            body,
        },
    ))
}

/// Refuse the attested exchange's `claim/0.2`, `prove/0.3` or `respond/0.3`
/// when this service does not serve it (VTI-KEY-087,
/// [`OobHost::serves_attested_steps`]), before anything is read or changed.
/// `None` lets the task through.
///
/// This is asked on every attested task, not once per request, so a request
/// claimed with `claim/0.2` while the service was at level 1 cannot finish
/// once [`OobHost::serves_attested_steps`] answers `false` (a host may cache
/// its level, so not necessarily at the moment it changes): its `prove/0.3`
/// or `respond/0.3` is refused here and the request left as it was. Only the
/// next step of the other exchange declines it — a `prove/0.6` while it is
/// claimed, a `respond/0.4` while it is identified (`notAuthorized`); a
/// `claim/0.4` is `alreadyClaimed`, and a `respond/0.4` on a claimed request
/// or a `prove/0.6` on an identified one is refused (`notAuthorized`), each
/// leaving it to expire. It fails closed, never accepted; the wallet starts
/// sign-in again, with the operational exchange.
async fn refuse_unserved<H: OobHost>(
    host: &H,
    doc: &TrustTask<Value>,
    exchange: Exchange,
) -> Option<TrustTaskOutcome> {
    if exchange != Exchange::Attested {
        return None;
    }
    match host.serves_attested_steps().await {
        Ok(true) => None,
        Ok(false) => Some(unsupported_version(doc)),
        Err(reason) => Some(reject_with(doc, RejectReason::InternalError { reason })),
    }
}

/// The refusal of an attested-exchange task this service does not answer at
/// all (key assurance level 2 or 3): `unsupportedVersion`, naming the
/// versions it does.
fn unsupported_version(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        TrustTaskCode::Standard(StandardCode::UnsupportedVersion),
        format!(
            "this service signs its sign-in responses for authentication and answers only \
             {CLAIM_V0_4_TYPE}, {PROVE_V0_6_TYPE}, {RESPOND_V0_4_TYPE} and {RESPOND_V0_5_TYPE}; \
             the version sent \
             belongs to the exchange whose responses are signed for assertionMethod (VTI-KEY-087)"
        ),
        None,
    )
}

/// The refusal of a `respond/0.3` on a request whose step 2 came from
/// `prove/0.6`, by a service that does serve `respond/0.3` (level 1):
/// `unsupportedVersion`, naming the one version this request is answered by.
/// Prove, grant and respond are versioned together (CONVENTIONS 0.2 §5 rules
/// 3a, 3b).
fn unsupported_for_request(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        TrustTaskCode::Standard(StandardCode::UnsupportedVersion),
        format!(
            "this sign-in request was identified with {PROVE_V0_6_TYPE}, so it is answered only \
             by {RESPOND_V0_4_TYPE} carrying {GRANT_V0_4_TYPE} or {RESPOND_V0_5_TYPE} carrying \
             {GRANT_V0_5_TYPE}; {RESPOND_TYPE} carries \
             {GRANT_TYPE}, which follows {PROVE_TYPE}"
        ),
        None,
    )
}

/// How a `respond` or `cancel` reply to `rec` is signed: as its last step
/// was, unless that was [`StepProof::Attestation`] (or nothing yet) and the
/// service no longer serves it — then for `authentication`, since every
/// Trust Task response is operational material (VTI-KEY-081). A level-1
/// service answering the attested exchange signs as it always has.
async fn reply_proof<H: OobHost>(
    host: &H,
    rec: &OobRequest<H::Audience>,
) -> Result<StepProof, String> {
    match rec.step_proof {
        Some(StepProof::Authentication) => Ok(StepProof::Authentication),
        _ => Ok(if host.serves_attested_steps().await? {
            StepProof::Attestation
        } else {
            StepProof::Authentication
        }),
    }
}

fn not_found(doc: &TrustTask<Value>, task: &str) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        code(task, "requestNotFound"),
        "no such sign-in request",
        None,
    )
}

fn expired(doc: &TrustTask<Value>, task: &str) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        code(task, "requestExpired"),
        "this sign-in request has expired; refresh the code on the website and scan again",
        None,
    )
}

/// The one refusal for an identity the service does not accept, a bad
/// signature, a stale or replayed carried document, or a mismatched lock
/// (T15): which of them failed is not the caller's to learn. Also the
/// wallet's answer to an approver refused after approving
/// ([`Eligibility::RefusedTelling`] at [`Gate::Decided`]): the wallet is told
/// no reason, in `details` or in the message (CONVENTIONS §5 rule 7, §6;
/// `redeem/0.7`); only the starter is, at `redeem`.
fn not_authorized(doc: &TrustTask<Value>, task: &str) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        code(task, "notAuthorized"),
        "this sign-in was not authorised",
        None,
    )
}

/// End a request as declined after a failed step from the lock holder — one
/// attempt per request (base design §7.2). Only from `from`; a request some
/// other caller already moved on is left alone.
async fn decline<H: OobHost>(
    host: &H,
    rec: &OobRequest<H::Audience>,
    from: OobState,
    member: Option<&str>,
    reason: &str,
) {
    decline_telling(host, rec, from, member, reason, None).await;
}

/// [`decline`], recording a reason `redeem` passes on to the starter
/// (0.7's `reason`, 0.2's `details.reason`). Only for a decline decided **after the approver
/// approved** — an approving grant at `respond` (`from` is
/// [`OobState::Identified`]). A decline at `prove` (`from` is
/// [`OobState::Claimed`]) never records one, whatever the caller passes: at
/// `prove` the person has only chosen an identity and typed the number, and
/// has not yet seen step 2's requester and `sameNetwork` signals, so a
/// starter who relayed the code to them would learn something about their DID
/// they never agreed to tell (VTI-OPS-035, dtgwg-vti-spec#208).
///
/// A request whose window lapsed while the step ran is settled as expired,
/// not declined, keeping `starter_reason` on the record (`redeem` answers
/// only `requestExpired`, which declares no `details`). Every refusal is
/// audited (`proofFailed`) and logged, whatever became of the row: its
/// reason is marked when the request had already expired or ended.
async fn decline_telling<H: OobHost>(
    host: &H,
    rec: &OobRequest<H::Audience>,
    from: OobState,
    member: Option<&str>,
    reason: &str,
    starter_reason: Option<&str>,
) {
    // Told only after an approval (VTI-OPS-035): enforced here, for every
    // host, not left to each host's gate.
    debug_assert!(
        starter_reason.is_none() || from == OobState::Identified,
        "a starter reason is told only for a decline after approval"
    );
    let starter_reason = starter_reason.filter(|_| from == OobState::Identified);
    let now = now_epoch();
    let lock = rec.approver_key.clone();
    let res = record::transition::<H::Audience, _, _>(host.records(), &rec.request_id, |r| {
        if r.approver_key != lock {
            return Err(());
        }
        // The effective state, not the stored one: a request whose window
        // lapsed while this step ran is expired, never turned into a declined
        // one. It is settled as expired here (unless a reader or the sweep
        // already did), keeping the reason the starter is told on the record.
        if r.effective_state(now) == OobState::Expired
            && (r.state == from || r.state == OobState::Expired)
        {
            let settled = r.state == from;
            if settled {
                r.end(OobState::Expired, now);
            }
            if r.decline_reason.is_none() {
                r.decline_reason = starter_reason.map(str::to_string);
            }
            return Ok(Some(settled));
        }
        if r.effective_state(now) != from {
            return Err(());
        }
        r.decline_reason = starter_reason.map(str::to_string);
        r.end(OobState::Declined, now);
        Ok(None)
    })
    .await;
    let actor = lock.as_deref().unwrap_or("unknown");
    // Every refusal is audited, whatever became of the row: one timed to land
    // just past the deadline included, or a forged `prove` naming someone's
    // DID would go unrecorded.
    match res {
        Ok((None, ended)) => {
            // The operator's half of the story: the wire answer stays the
            // deliberately vague `notAuthorized` (T15), and until this line
            // the reason reached only the audit log, so a refused sign-in
            // could not be diagnosed from the service log at all. The request
            // id and the stage are enough to find the audit row; no DID is
            // logged here, as no other line in this module logs one.
            tracing::info!(
                request_id = %rec.request_id,
                stage = from.as_str(),
                audience = ?rec.audience,
                reason,
                "wallet sign-in declined"
            );
            audit(
                host,
                actor,
                "proofFailed",
                &ended,
                member,
                Some(reason),
                None,
            )
            .await;
        }
        Ok((Some(settled), ended)) => {
            tracing::info!(
                request_id = %rec.request_id,
                stage = from.as_str(),
                audience = ?rec.audience,
                reason,
                "wallet sign-in refused after its request expired"
            );
            let reason = match starter_reason {
                Some(told) => format!(
                    "{reason} (the request had already expired; the starter is told {told})"
                ),
                None => format!("{reason} (the request had already expired)"),
            };
            audit(
                host,
                actor,
                "proofFailed",
                &ended,
                member,
                Some(&reason),
                None,
            )
            .await;
            if settled {
                audit(host, actor, "expired", &ended, None, None, None).await;
            }
        }
        // Another caller ended the request first (the starter cancelled it
        // while this step resolved, or a concurrent step's refusal ended it).
        // This refusal is still this caller's to record: otherwise a forged
        // prove naming someone's DID could be hidden by cancelling the request
        // while it resolves. Each step declines once (a handled refusal marks
        // itself so the catch-all in `handle_prove` does not decline again),
        // so this writes one row per refusal.
        Err(TransitionError::Refused(())) => {
            tracing::info!(
                request_id = %rec.request_id,
                stage = from.as_str(),
                audience = ?rec.audience,
                reason,
                "wallet sign-in refused after its request ended"
            );
            let reason = format!("{reason} (the request had already ended)");
            audit(host, actor, "proofFailed", rec, member, Some(&reason), None).await;
        }
        Err(e) => {
            if let TransitionError::Store(e) = &e {
                tracing::warn!(
                    request_id = %rec.request_id,
                    stage = from.as_str(),
                    error = %e,
                    "wallet sign-in could not be declined"
                );
            }
            audit(host, actor, "proofFailed", rec, member, Some(reason), None).await;
        }
    }
}

/// A carried, approver-signed document, checked as the spine checks an outer
/// one: its type, its recipient, its age, its `id` not seen before, and a
/// proof by its own issuer made for `purpose`. Returns the parsed document.
///
/// The caller has already put the issuer string through [`Gate::Known`] —
/// before this resolves anything (T15).
async fn verify_carried<H: OobHost>(
    host: &H,
    received: &Value,
    expected_type: &str,
    issuer: &str,
    carried: Carried,
) -> Result<TrustTask<Value>, &'static str> {
    // The relationship the proof must name: `authentication` for `identify`;
    // for a grant, the one its version names — `assertionMethod` to 0.4,
    // `authentication` from 0.5 (VTI-KEY-089) — and none for a version whose
    // purpose is not known (refused, never guessed).
    let purpose = match carried {
        Carried::Identify => vti_common::auth::ProofPurpose::Authentication,
        Carried::Grant => expected_type
            .parse::<trust_tasks_rs::TypeUri>()
            .ok()
            .and_then(|t| vti_common::auth::required_proof_purpose(&t).ok())
            .ok_or("carried grant of a version whose proof purpose is not known")?,
    };
    let inner: TrustTask<Value> =
        serde_json::from_value(received.clone()).map_err(|_| "not a Trust Task document")?;
    if inner.type_uri.to_string() != expected_type {
        return Err("wrong carried document type");
    }
    if inner.issuer.as_deref() != Some(issuer) {
        return Err("carried document issuer mismatch");
    }
    let now = affinidi_time::now();
    let Some(service_did) = host.service_did().await else {
        return Err("community DID not configured");
    };
    if inner.recipient.as_deref() != Some(service_did.as_str()) {
        return Err("carried document not addressed to this community");
    }
    let policy = host.freshness_policy();
    inner
        .validate_freshness(now, &policy)
        .map_err(|_| "carried document is stale")?;
    // `validate_freshness` bounds the window and leaves a stated `expiresAt`
    // itself to `validate_basic` (SPEC §7.2 item 4): an `expiresAt` only ever
    // shortens what the policy accepts.
    inner
        .validate_basic(now, &service_did)
        .map_err(|_| "carried document is expired or malformed")?;
    // Every member of a proof set declares the purpose (framework SPEC §4.7.4).
    let proof = inner.proof.as_ref().ok_or("carried document is unsigned")?;
    if proof.iter().any(|p| p.proof_purpose != purpose.as_str()) {
        return Err("carried document signed for the wrong purpose");
    }
    let signer = match carried {
        Carried::Grant => host
            .verify_grant(received, expected_type)
            .await
            .map_err(|_| "carried document proof does not verify")?,
        // Bounded only as a resource (`OobHost::carried_proof_timeout`), well
        // past the floor: a cold approver DID that takes longer than the floor
        // to resolve still signs in. The cost, accepted, is that a resolution
        // slower than the floor shows through it (T15; see
        // `OobHost::prove_refusal_floor`).
        Carried::Identify => tokio::time::timeout(
            host.carried_proof_timeout(),
            host.verify_authentication(received),
        )
        .await
        .map_err(|_| "approver DID did not resolve in time")?
        .map_err(|_| "carried document proof does not verify")?,
    };
    if signer != issuer {
        return Err("carried document signed by another DID");
    }
    // VTI-KEY-235: a key the service records as acting for an approver never
    // signs an approver's decision, in any version of the grant and whatever
    // relationship its proof names.
    if carried == Carried::Grant {
        match host.acts_for_approver(&signer).await {
            Ok(false) => {}
            Ok(true) => return Err("grant signed by a key that acts for an approver"),
            Err(_) => return Err("could not read whether the signer acts for an approver"),
        }
    }
    // Replay of the carried document's own `id` (T7), in the same record the
    // spine keeps for outer documents.
    match host
        .accepted_ids()
        .claim(
            &inner,
            vti_trust_task_server::retain_until(&policy, &inner, now),
            now,
        )
        .await
    {
        Ok(vti_trust_task_server::Acceptance::Fresh(claim)) => {
            claim.completed(None).await;
            Ok(inner)
        }
        _ => Err("carried document replayed"),
    }
}

/// Which carried document [`verify_carried`] is checking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Carried {
    /// The `identify` inside `prove`: signed for `authentication`.
    Identify,
    /// The `grant` inside `respond`: the approver's decision, verified by
    /// [`OobHost::verify_grant`] under the relationship its version names.
    Grant,
}

// ── request ─────────────────────────────────────────────────────────────────

async fn handle_request<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    start_key: String,
) -> TrustTaskOutcome {
    let messages = host.messages();
    let Some(http) = HttpContext::current() else {
        return reject_with_code(
            &doc,
            TrustTaskCode::Standard(StandardCode::PermissionDenied),
            messages.request_https_only,
            None,
        );
    };
    // A purpose or mode this service does not serve has its own code (auth/oob/
    // request 0.2), so it is read before the generated payload, whose enums
    // would refuse it as malformed.
    let raw = |k: &str| {
        doc.payload
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    if let Some(purpose) = raw("purpose").filter(|p| p != "login") {
        return reject_with_code(
            &doc,
            code("request", "purposeUnsupported"),
            format!("purpose `{purpose}` is not served; v1 serves `login`"),
            None,
        );
    }
    if let Some(mode) = raw("mode").filter(|m| m != "scan") {
        return reject_with_code(
            &doc,
            code("request", "modeUnsupported"),
            format!("mode `{mode}` is not served; v1 serves `scan`"),
            None,
        );
    }
    let payload: RequestPayload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // Which audience the page asks for (`ext["org.openvtc.session"]`); none
    // is the host's default.
    let audience = match H::Audience::from_ext(doc.payload.get("ext")) {
        Ok(a) => a,
        Err(message) => {
            return reject_with_code(
                &doc,
                TrustTaskCode::Standard(StandardCode::MalformedRequest),
                message,
                None,
            );
        }
    };
    let public_url = host.public_url().await;
    if host.service_did().await.is_none() {
        return reject_with_code(
            &doc,
            TrustTaskCode::Standard(StandardCode::Unavailable),
            messages.not_set_up,
            None,
        );
    }
    // T19: only the service's own page may open a request, so another website
    // cannot start one through the user's browser. The origin is what the
    // wallet checks against the `SignInPortal` service.
    let origin = match (
        util::portal_origin(public_url.as_deref(), &http),
        http.origin.as_deref(),
    ) {
        (Some(portal), Some(sent)) if portal == sent => portal,
        _ => {
            return reject_with_code(
                &doc,
                TrustTaskCode::Standard(StandardCode::PermissionDenied),
                messages.request_wrong_origin,
                None,
            );
        }
    };
    let ks = host.records();
    let address = http.client_ip.to_string();
    match record::open_requests_from::<H::Audience>(ks, &address).await {
        Ok(n) if n >= MAX_PENDING_PER_ADDRESS => {
            return reject_with_code(
                &doc,
                code("request", "rateLimited"),
                "too many sign-in codes are open from this network; use one or wait for it to expire",
                None,
            );
        }
        Ok(_) => {}
        Err(e) => return host.reject_app_error(&doc, &e),
    }

    let now = now_epoch();
    let (browser, os) = util::browser_and_os(http.user_agent.as_deref());
    let rec = OobRequest {
        request_id: util::new_request_id(),
        state: OobState::Pending,
        start_key: start_key.clone(),
        start_network: Some(address),
        approver_key: None,
        purpose: payload.purpose.to_string(),
        mode: payload.mode.to_string(),
        origin,
        match_number: None,
        match_number_delivered: false,
        requester: RequesterDetails {
            // From a local database only (base design §12.6); `"unknown"` the
            // wallet shows as a warning, not as neutral.
            location: host
                .locate(http.client_ip)
                .unwrap_or_else(|| "unknown".into()),
            browser,
            os,
            created_at: util::rfc3339(now),
        },
        identified_did: None,
        step2_digest: None,
        step1: None,
        created_at: now,
        claim_deadline: now + CLAIM_WINDOW_SECS,
        decision_deadline: None,
        grant: None,
        ended_at: None,
        audience,
        decline_reason: None,
        signing_scope: None,
        step_proof: None,
        grant_type: None,
    };
    if let Err(e) = record::create(ks, &rec).await {
        return host.reject_app_error(&doc, &e);
    }
    audit(host, &start_key, "requested", &rec, None, None, None).await;
    let response: RequestResponse = match wire(&doc, "the request response", {
        let mut r = serde_json::json!({ "requestId": rec.request_id, "claimClosesAt": util::rfc3339(rec.claim_deadline) });
        // Echoed for a non-default audience, so the page knows this service
        // read the extension: one that predates it carries `ext` through
        // unread and would open a default sign-in instead.
        if let Some(ext) = audience.to_ext() {
            r["ext"] = ext;
        }
        r
    }) {
        Ok(r) => r,
        Err(e) => return e,
    };
    success_response(&doc, response)
}

// ── claim ───────────────────────────────────────────────────────────────────

async fn handle_claim<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    approver: String,
    exchange: Exchange,
) -> TrustTaskOutcome {
    if let Some(refused) = refuse_unserved(host, &doc, exchange).await {
        return refused;
    }
    let request_id = match exchange {
        Exchange::Attested => parse_payload::<ClaimPayload>(&doc).map(|p| p.request_id.to_string()),
        Exchange::Operational => {
            parse_payload::<ClaimPayloadV0_4>(&doc).map(|p| p.request_id.to_string())
        }
    };
    let request_id = match request_id {
        Ok(id) => id,
        Err(e) => return e,
    };
    // VTI-LNK-054: the first request carries the handle as `parentThreadId`.
    if doc.parent_thread_id.as_deref() != Some(request_id.as_str()) {
        return reject_with_code(
            &doc,
            TrustTaskCode::Standard(StandardCode::MalformedRequest),
            "parentThreadId must equal payload.requestId (VTI-LNK-054)",
            None,
        );
    }
    let ks = host.records();
    let rec: OobRequest<H::Audience> = match record::load(ks, &request_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(&doc, "claim"),
        Err(e) => return host.reject_app_error(&doc, &e),
    };
    let now = now_epoch();
    match rec.effective_state(now) {
        OobState::Pending => {}
        OobState::Expired => {
            if let Ok(true) = record::settle_expiry::<H::Audience>(ks, &rec.request_id).await {
                audit(host, &approver, "expired", &rec, None, None, None).await;
            }
            return expired(&doc, "claim");
        }
        // No details: the bystander learns nothing about who holds it (T3).
        _ => {
            return reject_with_code(
                &doc,
                code("claim", "alreadyClaimed"),
                "this code was already used by another device",
                None,
            );
        }
    }

    let service_did = host.service_did().await.unwrap_or_default();
    let decision_deadline = now + DECISION_WINDOW_SECS;
    // The schema requires a name: the host's, else the DID itself.
    let service_name: String = host
        .service_name()
        .await
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| service_did.chars().take(128).collect());
    let step1_json = serde_json::json!({
        "requestId": rec.request_id,
        "service": { "did": service_did, "name": service_name },
        "origin": rec.origin,
        "purpose": rec.purpose,
        "decisionClosesAt": util::rfc3339(decision_deadline),
    });
    // The audience, signed: the wallet can show it, and step 2 repeats it so
    // the grant's `contextDigest` binds it. None for the default audience,
    // whose step 1 carries no extension.
    let mut step1_json = step1_json;
    if let Some(ext) = rec.audience.to_ext() {
        step1_json["ext"] = ext;
    }
    // The two versions' step 1 have the same members; each is checked
    // against its own specification.
    let step_proof = exchange.step_proof();
    // Signed before the lock is taken, so a request is never claimed with no
    // response to show for it.
    let signed_step1 = match exchange {
        Exchange::Attested => match wire::<Step1>(&doc, "step 1", step1_json.clone()) {
            Ok(s) => signed(host, &doc, &s, step_proof).await,
            Err(e) => return e,
        },
        Exchange::Operational => match wire::<Step1V0_4>(&doc, "step 1", step1_json.clone()) {
            Ok(s) => signed(host, &doc, &s, step_proof).await,
            Err(e) => return e,
        },
    };
    let (_, outcome) = match signed_step1 {
        Ok(signed) => signed,
        Err(e) => return e,
    };
    let number = util::new_match_number();
    let res = record::transition::<H::Audience, _, _>(ks, &rec.request_id, |r| {
        if r.effective_state(now_epoch()) != OobState::Pending {
            return Err(());
        }
        r.state = OobState::Claimed;
        r.approver_key = Some(approver.clone());
        r.match_number = Some(number.clone());
        r.decision_deadline = Some(decision_deadline);
        r.step1 = Some(step1_json.clone());
        r.step_proof = Some(step_proof);
        Ok(())
    })
    .await;
    match res {
        Ok((_, claimed)) => {
            audit(host, &approver, "claimed", &claimed, None, None, None).await;
            outcome
        }
        Err(TransitionError::Store(e)) => host.reject_app_error(&doc, &e),
        Err(TransitionError::NotFound) => not_found(&doc, "claim"),
        Err(TransitionError::Refused(())) => reject_with_code(
            &doc,
            code("claim", "alreadyClaimed"),
            "this code was already used by another device",
            None,
        ),
    }
}

// ── prove ───────────────────────────────────────────────────────────────────

async fn handle_prove<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    approver: String,
    exchange: Exchange,
) -> TrustTaskOutcome {
    if let Some(refused) = refuse_unserved(host, &doc, exchange).await {
        return refused;
    }
    let identify = match exchange {
        Exchange::Attested => parse_payload::<ProvePayload>(&doc).map(|p| p.identify),
        Exchange::Operational => parse_payload::<ProvePayloadV0_6>(&doc).map(|p| p.identify),
    };
    let identify = match identify {
        Ok(p) => Value::Object(p),
        Err(e) => return e,
    };
    let Some(request_id) = request_id_hint(&doc, &identify) else {
        return not_found(&doc, "prove");
    };
    let ks = host.records();
    let rec: OobRequest<H::Audience> = match record::load(ks, &request_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(&doc, "prove"),
        Err(e) => return host.reject_app_error(&doc, &e),
    };

    // 1. The outer document is the lock holder's, and the request is claimed
    //    and inside its decision window. A stranger's failure changes nothing.
    if rec.approver_key.as_deref() != Some(approver.as_str()) {
        return reject_with_code(
            &doc,
            code("prove", "notClaimant"),
            "this device does not hold this sign-in request",
            None,
        );
    }
    match rec.effective_state(now_epoch()) {
        OobState::Claimed => {}
        OobState::Expired => {
            if let Ok(true) = record::settle_expiry::<H::Audience>(ks, &rec.request_id).await {
                audit(host, &approver, "expired", &rec, None, None, None).await;
            }
            return expired(&doc, "prove");
        }
        // One proof attempt per request.
        _ => return not_authorized(&doc, "prove"),
    }

    // From here every refusal is held to the floor (T15, VTI-OPS-035): the
    // checks below read the carried identify, and a DID the service does not
    // know is refused at the cost of one local lookup, while one it knows is
    // resolved first. The refusal is the same `notAuthorized` either way, and
    // the floor makes it take the same time. A success is not held.
    let started = tokio::time::Instant::now();
    let declined = AtomicBool::new(false);
    let outcome = prove_claimed(
        host,
        &doc,
        rec.clone(),
        approver,
        exchange,
        identify,
        &declined,
    )
    .await;
    if !outcome.status.is_success() {
        // Every refusal from here declines the request, so a held answer is
        // one per request: a lock holder cannot resend the prove and be held
        // again. The handled refusals have declined it already; this covers
        // the rest (a gate or store error, an internal one, a request that
        // lapsed mid-step), and leaves a request another caller has moved on
        // alone. Only once: a second decline would audit the refusal twice.
        if !declined.load(Ordering::Relaxed) {
            decline(host, &rec, OobState::Claimed, None, "prove refused").await;
        }
        // Give back any shared slot the transport handed this handler (its
        // inbound pool's permit) before waiting: the wait holds the reply,
        // never a slot every other frame needs (`vti_common::inbound_slot`).
        // Over HTTPS only the caller's own connection waits.
        if !vti_common::inbound_slot::release() && HttpContext::current().is_none() {
            // As many refusals are held already as may be without their slot,
            // so this one keeps it. Or the transport handed this handler none
            // (`inbound_slot::hold`), or links another copy of `vti-common`,
            // whose slot this one cannot see. The refusal is held all the same.
            tracing::debug!("auth/oob/prove: the inbound slot is kept for the refusal floor");
        }
        // Held to max(floor, elapsed): a refusal already slower than the
        // floor is answered at once.
        tokio::time::sleep_until(started + host.prove_refusal_floor()).await;
    }
    outcome
}

/// `prove` from step 1a on, for the lock holder of a claimed request. Every
/// failure declines the request.
async fn prove_claimed<H: OobHost>(
    host: &H,
    doc: &TrustTask<Value>,
    rec: OobRequest<H::Audience>,
    approver: String,
    exchange: Exchange,
    identify: Value,
    declined: &AtomicBool,
) -> TrustTaskOutcome {
    let ks = host.records();
    // From here every failure declines the request (base design §7.4), and
    // says so in `declined`, so the caller's catch-all does not again.
    let fail = |member: Option<String>, reason: String| {
        let rec = rec.clone();
        async move {
            declined.store(true, Ordering::Relaxed);
            decline(host, &rec, OobState::Claimed, member.as_deref(), &reason).await;
        }
    };

    // 1a. The exchange is fixed at the claim: a prove of the other exchange
    //     (claim/0.2 then prove/0.6, or claim/0.4 then prove/0.3) is refused,
    //     so one request never mixes step proofs. A row claimed before the
    //     field existed was claimed with claim/0.2.
    let claimed_with = rec.step_proof.unwrap_or(StepProof::Attestation);
    if claimed_with != exchange.step_proof() {
        fail(
            None,
            format!(
                "prove of the {} exchange on a request claimed in the {} exchange",
                exchange.step_proof().proof_purpose(),
                claimed_with.proof_purpose()
            ),
        )
        .await;
        return not_authorized(doc, "prove");
    }

    // 2. The carried identify names this request and this lock.
    let identify_issuer = identify
        .get("issuer")
        .and_then(Value::as_str)
        .map(str::to_string);
    let identify_payload = identify
        .get("payload")
        .cloned()
        .and_then(|p| IdentifyView::read(exchange, p));
    let (Some(member), Some(identify_payload)) = (identify_issuer, identify_payload) else {
        fail(None, "identify is malformed".into()).await;
        return not_authorized(doc, "prove");
    };
    if identify_payload.request_id != rec.request_id || identify_payload.approver_key != approver {
        fail(
            Some(member),
            "identify names another request or lock".into(),
        )
        .await;
        return not_authorized(doc, "prove");
    }

    // 3. The issuer string is someone this service knows for the audience —
    //    read from its local records, before any DID is resolved (T15). A DID
    //    the service does not know at all is refused here, unresolved.
    match host.gate(Gate::Known, rec.audience, &member).await {
        Ok(Eligibility::Eligible) => {}
        Ok(Eligibility::Refused { reason } | Eligibility::RefusedTelling { reason, .. }) => {
            fail(Some(member), reason).await;
            return not_authorized(doc, "prove");
        }
        Err(e) => return host.reject_app_error(doc, &e),
    }

    // 4. The proof verifies against the approver's `authentication` key
    //    (contract C5); recipient, freshness and replay as for any document.
    if let Err(reason) = verify_carried(
        host,
        &identify,
        exchange.identify_type(),
        &member,
        Carried::Identify,
    )
    .await
    {
        tracing::info!(reason, "auth/oob/prove: identify refused");
        fail(Some(member), reason.into()).await;
        return not_authorized(doc, "prove");
    }

    // 5. The number the approver typed.
    if Some(identify_payload.entered_number.as_str()) != rec.match_number.as_deref() {
        fail(Some(member), "wrong number".into()).await;
        return reject_with_code(
            doc,
            code("prove", "numberMismatch"),
            "that is not the number on the screen; refresh the code on the website and scan again",
            None,
        );
    }

    // 5a. The audience's own gate, now the DID has proved it is theirs. A
    //     refusal here is told to no one: the person has not yet seen step 2's
    //     requester and `sameNetwork` signals, nor approved, so a starter who
    //     relayed the code would learn something about their DID they never
    //     agreed to tell (VTI-OPS-035, CONVENTIONS §5 rule 7,
    //     dtgwg-vti-spec#208). [`Eligibility::RefusedTelling`] is read as
    //     [`Eligibility::Refused`]: the wallet gets the vague `notAuthorized`,
    //     the starter a plain `declined`. A host that wants to say why decides
    //     it after approval ([`Gate::Decided`], [`Completion::Declined`]).
    match host.gate(Gate::Proved, rec.audience, &member).await {
        Ok(Eligibility::Eligible) => {}
        Ok(Eligibility::Refused { reason } | Eligibility::RefusedTelling { reason, .. }) => {
            fail(Some(member), reason).await;
            return not_authorized(doc, "prove");
        }
        Err(e) => return host.reject_app_error(doc, &e),
    }

    // 6. Step 2: step 1 repeated, plus the starter.
    let Some(step1) = rec.step1.clone() else {
        return reject_with(
            doc,
            RejectReason::InternalError {
                reason: "claimed request has no step 1".into(),
            },
        );
    };
    let approver_ip = HttpContext::current().map(|h| h.client_ip);
    // Step 1 as stored, `ext` included: the audience is inside what the
    // grant's `contextDigest` covers.
    let Value::Object(mut step2_json) = step1 else {
        return reject_with(
            doc,
            RejectReason::InternalError {
                reason: "stored step 1 is not an object".into(),
            },
        );
    };
    step2_json.insert("sessionKey".into(), Value::String(rec.start_key.clone()));
    step2_json.insert(
        "requester".into(),
        serde_json::json!({
            "location": rec.requester.location,
            "browser": rec.requester.browser,
            "os": rec.requester.os,
            "createdAt": rec.requester.created_at,
            "sameNetwork": util::same_network(rec.start_network.as_deref(), approver_ip),
        }),
    );
    step2_json.insert("identifiedAs".into(), Value::String(member.clone()));
    // The audience's signing scope, if it offers one.
    let offered: Option<Vec<String>> = host.signing_scope(rec.audience);
    if let Some(scope) = &offered {
        step2_json.insert("signingScope".into(), serde_json::json!(scope));
    }
    let step_proof = exchange.step_proof();
    let signed_step2 = match exchange {
        Exchange::Attested => match wire::<Step2>(doc, "step 2", Value::Object(step2_json)) {
            Ok(s) => signed(host, doc, &s, step_proof).await,
            Err(e) => return e,
        },
        Exchange::Operational => {
            match wire::<Step2V0_6>(doc, "step 2", Value::Object(step2_json)) {
                Ok(s) => signed(host, doc, &s, step_proof).await,
                Err(e) => return e,
            }
        }
    };
    let (signed_step2, outcome) = match signed_step2 {
        Ok(s) => s,
        Err(e) => return e,
    };
    let digest = match util::context_digest(&signed_step2) {
        Ok(d) => d,
        Err(e) => return host.reject_app_error(doc, &e),
    };
    let res = record::transition::<H::Audience, _, _>(ks, &rec.request_id, |r| {
        if r.effective_state(now_epoch()) != OobState::Claimed
            || r.approver_key.as_deref() != Some(approver.as_str())
        {
            return Err(());
        }
        r.state = OobState::Identified;
        r.identified_did = Some(member.clone());
        r.step2_digest = Some(digest.clone());
        r.signing_scope = offered.clone();
        r.step_proof = Some(step_proof);
        r.grant_type = Some(exchange.grant_type().to_string());
        Ok(())
    })
    .await;
    match res {
        Ok((_, identified)) => {
            audit(
                host,
                &member,
                "proved",
                &identified,
                Some(&member),
                None,
                None,
            )
            .await;
            outcome
        }
        Err(TransitionError::Store(e)) => host.reject_app_error(doc, &e),
        Err(_) => expired(doc, "prove"),
    }
}

// ── respond ─────────────────────────────────────────────────────────────────

async fn handle_respond<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    approver: String,
    exchange: Exchange,
    version: GrantVersion,
) -> TrustTaskOutcome {
    // respond/0.3 belongs to the attested exchange: refused, like claim/0.2
    // and prove/0.3, where that exchange is not served — including on a
    // request identified with prove/0.3 before the service moved to level 2
    // (fails closed; the wallet starts again).
    if let Some(refused) = refuse_unserved(host, &doc, exchange).await {
        return refused;
    }
    let grant_doc = match version {
        GrantVersion::V0_3 => parse_payload::<RespondPayload>(&doc).map(|p| p.grant),
        GrantVersion::V0_4 => parse_payload::<RespondPayloadV0_4>(&doc).map(|p| p.grant),
        GrantVersion::V0_5 => parse_payload::<RespondPayloadV0_5>(&doc).map(|p| p.grant),
    };
    let grant_doc = match grant_doc {
        Ok(p) => Value::Object(p),
        Err(e) => return e,
    };
    let grant_type = version.type_uri();
    let Some(request_id) = request_id_hint(&doc, &grant_doc) else {
        return not_found(&doc, "respond");
    };
    let ks = host.records();
    let rec: OobRequest<H::Audience> = match record::load(ks, &request_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(&doc, "respond"),
        Err(e) => return host.reject_app_error(&doc, &e),
    };

    // 1. The lock holder, an identified request, inside the decision window.
    if rec.approver_key.as_deref() != Some(approver.as_str()) {
        return reject_with_code(
            &doc,
            code("respond", "notClaimant"),
            "this device does not hold this sign-in request",
            None,
        );
    }
    match rec.effective_state(now_epoch()) {
        OobState::Identified => {}
        OobState::Expired => {
            if let Ok(true) = record::settle_expiry::<H::Audience>(ks, &rec.request_id).await {
                audit(host, &approver, "expired", &rec, None, None, None).await;
            }
            return expired(&doc, "respond");
        }
        OobState::Claimed => return not_authorized(&doc, "respond"),
        _ => {
            return reject_with_code(
                &doc,
                code("respond", "alreadyDecided"),
                "this sign-in request has already been decided",
                None,
            );
        }
    }
    let Some(member) = rec.identified_did.clone() else {
        return not_authorized(&doc, "respond");
    };
    let fail = |reason: String| {
        let rec = rec.clone();
        let member = member.clone();
        async move {
            decline(host, &rec, OobState::Identified, Some(&member), &reason).await;
        }
    };

    // 2. The grant is the identified DID's, signed as its version requires
    //    (`assertionMethod` to 0.4, `authentication` from 0.5; an `operational`
    //    method from an approver at key level 2 or 3 — VTI-KEY-234), by no key
    //    that acts for an approver (VTI-KEY-235), addressed to this service,
    //    fresh, and new (VTI-KEY-107, notwithstanding its last sentence).
    if grant_doc.get("issuer").and_then(Value::as_str) != Some(member.as_str()) {
        fail("grant from another identity".into()).await;
        return not_authorized(&doc, "respond");
    }
    // Prove, grant and respond are versioned together (CONVENTIONS 0.2 §5
    // rules 3a, 3b): the grant this respond carries must answer the version
    // step 2 was offered towards — grant/0.3 after prove/0.3, grant/0.4 or
    // grant/0.5 after prove/0.6 ([`GrantVersion::answers`]).
    // A respond/0.3 on a request whose step 2 came from prove/0.6 is a version
    // of the other exchange: refused as such, the request left as it was.
    // (Reached only where respond/0.3 is served; elsewhere it was refused
    // above.)
    if exchange == Exchange::Attested && rec.expected_grant_type() == GRANT_V0_4_TYPE {
        return unsupported_for_request(&doc);
    }
    if !version.answers(rec.expected_grant_type()) {
        fail(format!(
            "respond carries {grant_type}, but step 2 was offered towards {}",
            rec.expected_grant_type()
        ))
        .await;
        return not_authorized(&doc, "respond");
    }
    if let Err(reason) = verify_carried(host, &grant_doc, grant_type, &member, Carried::Grant).await
    {
        tracing::info!(reason, "auth/oob/respond: grant refused");
        fail(reason.into()).await;
        return not_authorized(&doc, "respond");
    }
    let Some(grant) = GrantView::read(version, &grant_doc) else {
        fail("grant payload is malformed".into()).await;
        return not_authorized(&doc, "respond");
    };

    // 3–4. The lock, the browser key, the origin and the context it was shown.
    // Item 3: the grant's `signingScope` is step 2's, both absent or the same
    // families in the same order.
    // Item 3 of respond/0.4: the grant's `purpose` is the request's.
    let context_ok = grant.purpose.as_deref().is_none_or(|p| p == rec.purpose)
        && grant.request_id == rec.request_id
        && grant.approver_key == approver
        && grant.session_key == rec.start_key
        && grant.origin == rec.origin
        && rec
            .step2_digest
            .as_deref()
            .is_some_and(|d| util::same_digest(d, &grant.context_digest))
        && grant.signing_scope == rec.signing_scope;
    if !context_ok {
        fail("grant context mismatch".into()).await;
        return reject_with_code(
            &doc,
            code("respond", "contextMismatch"),
            "the grant does not match this sign-in request",
            None,
        );
    }
    let decision = if grant.approve {
        OobState::Approved
    } else {
        OobState::Declined
    };
    if decision == OobState::Approved {
        let not_after = grant.not_after;
        if not_after <= now_epoch() {
            fail("grant sessionEndsAt has passed".into()).await;
            return not_authorized(&doc, "respond");
        }
        // 5. Still eligible for the audience, now.
        match host.gate(Gate::Decided, rec.audience, &member).await {
            Ok(Eligibility::Eligible) => {}
            Ok(Eligibility::Refused { reason }) => {
                fail(reason).await;
                return not_authorized(&doc, "respond");
            }
            // The approver approved, having seen step 2's signals, so the
            // starter may be told why (`redeem`'s `reason`); the
            // wallet's `notAuthorized` stays generic: no `details`, and the
            // family's own message, never one that says why.
            Ok(Eligibility::RefusedTelling { reason, told }) => {
                decline_telling(
                    host,
                    &rec,
                    OobState::Identified,
                    Some(&member),
                    &reason,
                    Some(&told),
                )
                .await;
                return not_authorized(&doc, "respond");
            }
            Err(e) => return host.reject_app_error(&doc, &e),
        }
    }

    // 6. Decide, once.
    let signed_grant = grant_doc.clone();
    let now = now_epoch();
    let res = record::transition::<H::Audience, _, _>(ks, &rec.request_id, |r| {
        if r.effective_state(now) != OobState::Identified
            || r.approver_key.as_deref() != Some(approver.as_str())
        {
            return Err(());
        }
        r.grant = Some(signed_grant.clone());
        if decision == OobState::Declined {
            r.end(OobState::Declined, now);
        } else {
            r.state = OobState::Approved;
        }
        Ok(())
    })
    .await;
    match res {
        Ok((_, decided)) => {
            let stage = if decision == OobState::Approved {
                "approved"
            } else {
                "declined"
            };
            audit(
                host,
                &member,
                stage,
                &decided,
                Some(&member),
                None,
                Some(signed_grant),
            )
            .await;
            // Signed like the request's steps (or for `authentication` once
            // the attested exchange is not served): the wallet refuses an
            // unsigned reply.
            let proof = match reply_proof(host, &decided).await {
                Ok(p) => p,
                Err(reason) => {
                    return reject_with(&doc, RejectReason::InternalError { reason });
                }
            };
            let body = serde_json::json!({ "status": stage });
            let answered = match version {
                GrantVersion::V0_3 => {
                    match wire::<RespondResponse>(&doc, "the respond response", body) {
                        Ok(r) => signed(host, &doc, &r, proof).await,
                        Err(e) => return e,
                    }
                }
                GrantVersion::V0_4 => {
                    match wire::<RespondResponseV0_4>(&doc, "the respond response", body) {
                        Ok(r) => signed(host, &doc, &r, proof).await,
                        Err(e) => return e,
                    }
                }
                GrantVersion::V0_5 => {
                    match wire::<RespondResponseV0_5>(&doc, "the respond response", body) {
                        Ok(r) => signed(host, &doc, &r, proof).await,
                        Err(e) => return e,
                    }
                }
            };
            match answered {
                Ok((_, outcome)) => outcome,
                Err(e) => e,
            }
        }
        Err(TransitionError::Store(e)) => host.reject_app_error(&doc, &e),
        Err(_) => reject_with_code(
            &doc,
            code("respond", "alreadyDecided"),
            "this sign-in request has already been decided",
            None,
        ),
    }
}

/// What an `identify` says, read from its generated payload: `identify/0.1`
/// in the attested exchange, `identify/0.2` in the operational one.
struct IdentifyView {
    request_id: String,
    approver_key: String,
    entered_number: String,
}

impl IdentifyView {
    /// `None` for a payload the schema does not admit.
    fn read(exchange: Exchange, payload: Value) -> Option<Self> {
        Some(match exchange {
            Exchange::Attested => {
                let p: IdentifyPayload = serde_json::from_value(payload).ok()?;
                Self {
                    request_id: p.request_id.to_string(),
                    approver_key: p.approver_key.to_string(),
                    entered_number: p.entered_number.to_string(),
                }
            }
            Exchange::Operational => {
                let p: IdentifyPayloadV0_2 = serde_json::from_value(payload).ok()?;
                Self {
                    request_id: p.request_id.to_string(),
                    approver_key: p.approver_key.to_string(),
                    entered_number: p.entered_number.to_string(),
                }
            }
        })
    }
}

/// What a grant says, read from its generated payload: `auth/oob/grant/0.3`
/// in the attested exchange, `grant/0.4` or `grant/0.5` in the operational
/// one.
struct GrantView {
    /// `grant/0.4`'s and `0.5`'s `purpose`; `None` for a `grant/0.3`, which
    /// has none.
    purpose: Option<String>,
    request_id: String,
    approver_key: String,
    session_key: String,
    origin: String,
    context_digest: String,
    approve: bool,
    /// `sessionEndsAt`, as epoch seconds.
    not_after: u64,
    /// The families `K_b` may sign for as the approver.
    signing_scope: Option<Vec<String>>,
}

/// Whole seconds since the epoch of an instant, whatever its offset; 0 before
/// the epoch, as before.
fn epoch_secs(t: &affinidi_time::Rfc3339Timestamp) -> u64 {
    t.system_time()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl GrantView {
    /// `None` for a payload the schema does not admit, or an unknown decision.
    fn read(version: GrantVersion, grant_doc: &Value) -> Option<Self> {
        let payload = grant_doc.get("payload")?.clone();
        match version {
            GrantVersion::V0_3 => {
                let g: GrantPayload = serde_json::from_value(payload).ok()?;
                let approve = match g.decision {
                    GrantDecision::Approve => true,
                    GrantDecision::Decline => false,
                    #[allow(unreachable_patterns)]
                    _ => return None,
                };
                Some(Self {
                    purpose: None,
                    request_id: g.request_id.to_string(),
                    approver_key: g.approver_key.to_string(),
                    session_key: g.session_key.to_string(),
                    origin: g.origin.to_string(),
                    context_digest: g.context_digest.to_string(),
                    approve,
                    not_after: epoch_secs(&g.session_ends_at),
                    signing_scope: g
                        .signing_scope
                        .map(|s| s.iter().map(|f| f.to_string()).collect()),
                })
            }
            GrantVersion::V0_4 => {
                let g: GrantPayloadV0_4 = serde_json::from_value(payload).ok()?;
                let approve = match g.decision {
                    GrantDecisionV0_4::Approve => true,
                    GrantDecisionV0_4::Decline => false,
                    #[allow(unreachable_patterns)]
                    _ => return None,
                };
                // A `login` grant carries `sessionEndsAt` and no `aclScope`
                // (grant/0.4: "the schema says so"); read it as the schema
                // does, whatever the generated type let through.
                if g.purpose == GrantPurposeV0_4::Login
                    && (g.session_ends_at.is_none() || g.acl_scope.is_some())
                {
                    return None;
                }
                Some(Self {
                    purpose: Some(g.purpose.to_string()),
                    request_id: g.request_id.to_string(),
                    approver_key: g.approver_key.to_string(),
                    session_key: g.session_key.to_string(),
                    origin: g.origin.to_string(),
                    context_digest: g.context_digest.to_string(),
                    approve,
                    not_after: g.session_ends_at.as_ref().map_or(0, epoch_secs),
                    signing_scope: g
                        .signing_scope
                        .map(|s| s.iter().map(|f| f.to_string()).collect()),
                })
            }
            // The payload is 0.4's (respond/0.5, Changes from 0.4): only the
            // relationship its proof is checked against differs.
            GrantVersion::V0_5 => {
                let g: GrantPayloadV0_5 = serde_json::from_value(payload).ok()?;
                let approve = match g.decision {
                    GrantDecisionV0_5::Approve => true,
                    GrantDecisionV0_5::Decline => false,
                    #[allow(unreachable_patterns)]
                    _ => return None,
                };
                if g.purpose == GrantPurposeV0_5::Login
                    && (g.session_ends_at.is_none() || g.acl_scope.is_some())
                {
                    return None;
                }
                Some(Self {
                    purpose: Some(g.purpose.to_string()),
                    request_id: g.request_id.to_string(),
                    approver_key: g.approver_key.to_string(),
                    session_key: g.session_key.to_string(),
                    origin: g.origin.to_string(),
                    context_digest: g.context_digest.to_string(),
                    approve,
                    not_after: g.session_ends_at.as_ref().map_or(0, epoch_secs),
                    signing_scope: g
                        .signing_scope
                        .map(|s| s.iter().map(|f| f.to_string()).collect()),
                })
            }
        }
    }
}

// ── cancel ──────────────────────────────────────────────────────────────────

async fn handle_cancel<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    signer: String,
) -> TrustTaskOutcome {
    let payload: CancelPayload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let ks = host.records();
    let now = now_epoch();
    let res = record::transition::<H::Audience, _, _>(ks, &payload.request_id, |r| {
        if r.start_key != signer && r.approver_key.as_deref() != Some(signer.as_str()) {
            return Err("notAuthorized");
        }
        if r.state.is_final() {
            return Err("alreadyDecided");
        }
        if r.effective_state(now) == OobState::Expired {
            r.end(OobState::Expired, now);
            return Ok(OobState::Expired);
        }
        r.end(OobState::Cancelled, now);
        Ok(OobState::Cancelled)
    })
    .await;
    match res {
        Ok((OobState::Cancelled, rec)) => {
            audit(
                host,
                &signer,
                "cancelled",
                &rec,
                rec.identified_did.as_deref(),
                None,
                None,
            )
            .await;
            // Signed like the request's steps (or for `authentication` once
            // the attested exchange is not served): the wallet refuses an
            // unsigned reply.
            let proof = match reply_proof(host, &rec).await {
                Ok(p) => p,
                Err(reason) => {
                    return reject_with(&doc, RejectReason::InternalError { reason });
                }
            };
            let r: CancelResponse = match wire(
                &doc,
                "the cancel response",
                serde_json::json!({ "status": "cancelled" }),
            ) {
                Ok(r) => r,
                Err(e) => return e,
            };
            match signed(host, &doc, &r, proof).await {
                Ok((_, outcome)) => outcome,
                Err(e) => e,
            }
        }
        Ok((_, rec)) => {
            audit(host, &signer, "expired", &rec, None, None, None).await;
            expired(&doc, "cancel")
        }
        Err(TransitionError::NotFound) => not_found(&doc, "cancel"),
        Err(TransitionError::Store(e)) => host.reject_app_error(&doc, &e),
        Err(TransitionError::Refused("notAuthorized")) => not_authorized(&doc, "cancel"),
        Err(TransitionError::Refused(local)) => reject_with_code(
            &doc,
            code("cancel", local),
            "this sign-in request has already ended",
            None,
        ),
    }
}

// ── redeem ──────────────────────────────────────────────────────────────────

/// The `redeem` version a poll was sent as. It fixes the shape of every
/// answer to that poll, never what is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedeemVersion {
    /// `redeem/0.2`: "not yet" is the error `pending`, a declined or
    /// cancelled request the error `declined` (with `details.reason` when the
    /// starter is told why, a recorded divergence), a consumed request
    /// `alreadyDecided`, and a subject refused at the re-check
    /// `notAuthorized`. Kept unchanged for browsers that predate 0.7.
    V0_2,
    /// `redeem/0.7` (trust-tasks-tf #1656): "not yet" is a
    /// `trust-task-next-step/0.1` (service item 2), a declined or cancelled
    /// request the response `{ state }` (item 3), with `reason` only for a
    /// decline decided after the person approved (item 3b), a consumed
    /// request `requestExpired` (item 3), and a failed re-check at redeem
    /// `{ state: declined }` (item 4).
    V0_7,
}

/// "Not yet": where the request stands and, once claimed, the number (T16:
/// only the holder of `K_b` ever receives it).
fn pending<A: Audience>(
    doc: &TrustTask<Value>,
    rec: &OobRequest<A>,
    now: u64,
    version: RedeemVersion,
) -> TrustTaskOutcome {
    let state = rec.effective_state(now);
    let mut details = json!({ "state": state.as_str() });
    if let Some(n) = &rec.match_number {
        details["matchNumber"] = Value::String(n.clone());
    }
    match version {
        RedeemVersion::V0_2 => reject_with_code(
            doc,
            code("redeem", "pending"),
            "waiting for the wallet; poll again",
            Some(details),
        ),
        RedeemVersion::V0_7 => {
            // The hint is the specification's `PendingHint`, checked by
            // parsing it as the generated type before it goes out.
            let hint = match wire::<PendingHintV0_7>(doc, "the redeem pending hint", details)
                .and_then(|h| {
                    serde_json::to_value(h).map_err(|e| {
                        reject_with(
                            doc,
                            RejectReason::InternalError {
                                reason: format!("the redeem pending hint: {e}"),
                            },
                        )
                    })
                }) {
                Ok(h) => h,
                Err(e) => return e,
            };
            let reason = if rec.match_number.is_some() {
                "Approve on your phone."
            } else {
                "Waiting for the wallet to scan the code."
            };
            next_step_resubmit(doc, REDEEM_V0_7_TYPE, reason, hint)
        }
    }
}

/// A `trust-task-next-step/0.1` answering `doc` (SPEC §8.6): continuation
/// `resubmit`, one `expects` entry naming `type_uri` with `hint`. Addressed to
/// the request's issuer on its thread, answered `202 Accepted` — neither a
/// result nor a failure — and signed by the spine like every answer.
fn next_step_resubmit(
    doc: &TrustTask<Value>,
    type_uri: &str,
    reason: &str,
    hint: Value,
) -> TrustTaskOutcome {
    use trust_tasks_rs::specs::trust_task_next_step::v0_1 as next_step;
    let internal = |reason: String| reject_with(doc, RejectReason::InternalError { reason });
    let payload: next_step::Payload = match serde_json::from_value(json!({
        "continuation": "resubmit",
        "expects": [{ "typeUri": type_uri, "reason": reason, "hint": hint }],
        "inResponseTo": { "id": doc.id, "typeUri": doc.type_uri.to_string() },
    })) {
        Ok(p) => p,
        Err(e) => {
            return internal(format!(
                "the next step does not match its specification: {e}"
            ));
        }
    };
    let mut next = doc.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
    next.type_uri = match <next_step::Payload as trust_tasks_rs::Payload>::TYPE_URI.parse() {
        Ok(t) => t,
        Err(e) => return internal(format!("next-step type: {e}")),
    };
    match serde_json::to_vec(&next) {
        Ok(body) => TrustTaskOutcome {
            status: axum::http::StatusCode::ACCEPTED,
            body,
        },
        Err(e) => internal(format!("next-step serialisation: {e}")),
    }
}

/// `redeem`'s answer to a declined request, with the reason the starter is
/// told when there is one ([`Eligibility::RefusedTelling`] at
/// [`Gate::Decided`], [`Completion::Declined`]) — only ever for a decline
/// decided after the approver approved ([`decline_telling`]).
///
/// - `redeem/0.2`: the error `declined`, with `details.reason`. 0.2 declares
///   no `reason` in `declined`'s `details`: sending it is a recorded
///   divergence (dtgwg-vti-spec Appendix F, `VTI-OPS-030`), kept until 0.2
///   is retired.
/// - `redeem/0.7`: the response `{ state: declined }`, with `reason` only
///   when it is one 0.7 declares (a closed list: `notAdministrator`). Any
///   other told reason is left out rather than invented into the list.
fn declined<H: OobHost>(
    host: &H,
    doc: &TrustTask<Value>,
    reason: Option<&str>,
    version: RedeemVersion,
) -> TrustTaskOutcome {
    match version {
        RedeemVersion::V0_2 => {
            let mut details = json!({ "state": "declined" });
            let message = match reason {
                Some(r) => {
                    details["reason"] = Value::String(r.to_string());
                    host.told_message(r)
                        .unwrap_or_else(|| "the sign-in was declined".into())
                }
                None => "the sign-in was declined".into(),
            };
            reject_with_code(doc, code("redeem", "declined"), message, Some(details))
        }
        RedeemVersion::V0_7 => {
            let mut body = json!({ "state": "declined" });
            if let Some(r) = reason.and_then(|r| r.parse::<RedeemReasonV0_7>().ok()) {
                body["reason"] = Value::String(r.to_string());
            }
            match wire::<RedeemResponseV0_7>(doc, "the redeem response", body) {
                Ok(r) => success_response(doc, r),
                Err(e) => e,
            }
        }
    }
}

/// `redeem`'s answer to a cancelled request: 0.2's error `declined` with
/// `details.state: cancelled` (contract C9), 0.7's response
/// `{ state: cancelled }`, never with a reason (item 3b).
fn cancelled(doc: &TrustTask<Value>, version: RedeemVersion) -> TrustTaskOutcome {
    match version {
        RedeemVersion::V0_2 => reject_with_code(
            doc,
            code("redeem", "declined"),
            "the sign-in was cancelled",
            Some(json!({ "state": "cancelled" })),
        ),
        RedeemVersion::V0_7 => {
            match wire::<RedeemResponseV0_7>(
                doc,
                "the redeem response",
                json!({ "state": "cancelled" }),
            ) {
                Ok(r) => success_response(doc, r),
                Err(e) => e,
            }
        }
    }
}

/// `redeem`'s answer to a request already consumed: 0.2's `alreadyDecided`,
/// as it always was; 0.7's `requestExpired` (service item 3, starter item
/// 3a — so a re-poll after a decline at redeem's re-check gets this).
fn consumed(doc: &TrustTask<Value>, version: RedeemVersion) -> TrustTaskOutcome {
    match version {
        RedeemVersion::V0_2 => reject_with_code(
            doc,
            code("redeem", "alreadyDecided"),
            "this sign-in has already been used",
            None,
        ),
        RedeemVersion::V0_7 => expired(doc, "redeem"),
    }
}

/// An approved request refused at redeem with nothing the starter may be
/// told: the subject no longer qualifies (T18, [`Completion::NotAuthorized`])
/// or the consumed record cannot be issued from. 0.2's vague
/// `notAuthorized`; 0.7's `{ state: declined }` with no reason (service item
/// 4).
fn refused_at_redeem<H: OobHost>(
    host: &H,
    doc: &TrustTask<Value>,
    version: RedeemVersion,
) -> TrustTaskOutcome {
    match version {
        RedeemVersion::V0_2 => not_authorized(doc, "redeem"),
        RedeemVersion::V0_7 => declined(host, doc, None, version),
    }
}

async fn handle_redeem<H: OobHost>(
    host: &H,
    doc: TrustTask<Value>,
    starter: String,
    version: RedeemVersion,
) -> TrustTaskOutcome {
    let Some(http) = HttpContext::current() else {
        return reject_with_code(
            &doc,
            TrustTaskCode::Standard(StandardCode::PermissionDenied),
            host.messages().redeem_https_only,
            None,
        );
    };
    // The two versions' requests are the same shape; each is still parsed as
    // its own generated type.
    let request_id = match version {
        RedeemVersion::V0_2 => match parse_payload::<RedeemPayload>(&doc) {
            Ok(p) => p.request_id.to_string(),
            Err(e) => return e,
        },
        RedeemVersion::V0_7 => match parse_payload::<RedeemPayloadV0_7>(&doc) {
            Ok(p) => p.request_id.to_string(),
            Err(e) => return e,
        },
    };
    let ks = host.records();
    let rec: OobRequest<H::Audience> = match record::load(ks, &request_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(&doc, "redeem"),
        Err(e) => return host.reject_app_error(&doc, &e),
    };
    if rec.start_key != starter {
        return reject_with_code(
            &doc,
            code("redeem", "notStarter"),
            "only the browser that started this sign-in can redeem it",
            None,
        );
    }

    let _poll = match PollGuard::open(&rec.request_id, http.client_ip) {
        Ok(g) => Some(g),
        // A second poll on one request answers at once rather than holding.
        Err(PollRefused::AlreadyOpen) => None,
        Err(PollRefused::AddressCap) => {
            return reject_with_code(
                &doc,
                code("redeem", "rateLimited"),
                "too many sign-in polls are open from this network",
                None,
            );
        }
    };
    let deadline = tokio::time::Instant::now() + record::redeem_hold();
    let entry_state = rec.effective_state(now_epoch());
    // Set once the hold has run out under 0.7: the next pass answers whatever
    // the request now is, and "not yet" only for a request still undecided.
    let mut timed_out = false;

    loop {
        let notify = NOTIFIER.handle(&rec.request_id);
        let notified = notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let current: OobRequest<H::Audience> = match record::load(ks, &rec.request_id).await {
            Ok(Some(r)) => r,
            Ok(None) => return not_found(&doc, "redeem"),
            Err(e) => return host.reject_app_error(&doc, &e),
        };
        let now = now_epoch();
        match current.effective_state(now) {
            OobState::Approved => {
                return redeem_approved(host, &doc, &http, &current, version).await;
            }
            OobState::Consumed => return consumed(&doc, version),
            OobState::Declined => {
                return declined(host, &doc, current.decline_reason.as_deref(), version);
            }
            OobState::Cancelled => return cancelled(&doc, version),
            OobState::Expired => {
                if let Ok(true) =
                    record::settle_expiry::<H::Audience>(ks, &current.request_id).await
                {
                    audit(host, &starter, "expired", &current, None, None, None).await;
                }
                // A told refusal that landed past the deadline keeps its
                // reason on the record and in the audit only: no version of
                // redeem declares `details` for `requestExpired`, and a code
                // carries `details` only where its specification says so
                // (framework §8.5).
                return expired(&doc, "redeem");
            }
            s @ (OobState::Pending | OobState::Claimed | OobState::Identified) => {
                let number_owed = s == OobState::Claimed && !current.match_number_delivered;
                if timed_out || s != entry_state || number_owed || _poll.is_none() {
                    if current.match_number.is_some() && !current.match_number_delivered {
                        let _ =
                            record::transition::<H::Audience, _, _>(ks, &current.request_id, |r| {
                                r.match_number_delivered = true;
                                Ok::<_, ()>(())
                            })
                            .await;
                    }
                    return pending(&doc, &current, now, version);
                }
            }
        }
        if tokio::time::timeout_at(deadline, notified).await.is_err() {
            match version {
                // 0.2's wire is kept as it always was: `pending` whatever the
                // request became during the hold (its `details.state` may
                // then name a state 0.2's enum lacks), and the next poll
                // answers the decision.
                RedeemVersion::V0_2 => {
                    let current: OobRequest<H::Audience> =
                        match record::load(ks, &rec.request_id).await {
                            Ok(Some(r)) => r,
                            _ => return not_found(&doc, "redeem"),
                        };
                    return pending(&doc, &current, now_epoch(), version);
                }
                // 0.7's `PendingHint` admits only an undecided state, and a
                // decision is a response (service items 2, 3): run the same
                // dispatch once more on the request as it now stands — a
                // window that closed during the hold is `requestExpired`, an
                // approval that landed is redeemed, never answered "not yet".
                RedeemVersion::V0_7 => timed_out = true,
            }
        }
    }
}

/// `approved → consumed` once, then what the host issues for the audience
/// the approver approved: subject the DID that signed the grant, key `K_b`,
/// `amr = ["did", "oob", "uv"]`, ending no later than the grant's
/// `sessionEndsAt` ([`OobHost::complete`]).
///
/// Never another audience's result (T19). Every refusal here leaves the
/// request consumed, so under 0.7 a re-poll is answered `requestExpired`
/// (starter item 3a).
async fn redeem_approved<H: OobHost>(
    host: &H,
    doc: &TrustTask<Value>,
    http: &HttpContext,
    rec: &OobRequest<H::Audience>,
    version: RedeemVersion,
) -> TrustTaskOutcome {
    let ks = host.records();
    let now = now_epoch();
    let res = record::transition::<H::Audience, _, _>(ks, &rec.request_id, |r| {
        if r.effective_state(now) != OobState::Approved {
            return Err(());
        }
        r.end(OobState::Consumed, now);
        Ok(())
    })
    .await;
    let consumed_rec = match res {
        Ok((_, r)) => r,
        Err(TransitionError::Store(e)) => return host.reject_app_error(doc, &e),
        Err(_) => return consumed(doc, version),
    };
    let Some(subject) = consumed_rec.identified_did.clone() else {
        return refused_at_redeem(host, doc, version);
    };
    // What is issued is what the approver approved: the audience on the
    // record must be the one signed into step 1, which step 2 repeats and the
    // grant's `contextDigest` covers. They are written once and never apart,
    // so a difference means the record was altered; issue nothing.
    if consumed_rec.signed_audience() != Some(consumed_rec.audience) {
        tracing::error!(
            request_id = %consumed_rec.request_id,
            security_alert = true,
            "auth/oob/redeem: the stored audience differs from the one the member approved"
        );
        audit(
            host,
            &subject,
            "proofFailed",
            &consumed_rec,
            Some(&subject),
            Some("audience differs from the approved one"),
            None,
        )
        .await;
        return refused_at_redeem(host, doc, version);
    }
    let not_after = consumed_rec
        .grant
        .as_ref()
        .and_then(|g| g.get("payload"))
        .and_then(|p| p.get("sessionEndsAt"))
        .and_then(util::epoch_of)
        .unwrap_or(now);
    // The grant's `sessionEndsAt` has passed: nothing can be issued under
    // it. 0.2 keeps its `notAuthorized`; under 0.7 the request is now
    // consumed and this is a lapse of time, not a refusal of the subject, so
    // it is answered as service item 3 answers a consumed or expired request.
    if not_after <= now {
        return match version {
            RedeemVersion::V0_2 => refused_at_redeem(host, doc, version),
            RedeemVersion::V0_7 => expired(doc, "redeem"),
        };
    }
    let completion = host
        .complete(Approved {
            doc,
            http,
            record: &consumed_rec,
            subject: &subject,
            not_after,
        })
        .await;
    match completion {
        Ok(Completion::Issued {
            display_name,
            ends_at,
        }) => {
            audit(
                host,
                &subject,
                "redeemed",
                &consumed_rec,
                Some(&subject),
                None,
                None,
            )
            .await;
            let mut body = serde_json::json!({
                "subject": subject,
                "displayName": display_name,
                "sessionEndsAt": util::rfc3339(ends_at),
                "amr": AMR,
            });
            // Says which audience this is, so the page can refuse to carry on
            // if it ever got anything else. None for the default.
            if let Some(ext) = consumed_rec.audience.to_ext() {
                body["ext"] = ext;
            }
            let answer = match version {
                RedeemVersion::V0_2 => wire::<RedeemResponse>(doc, "the redeem response", body)
                    .map(|r| success_response(doc, r)),
                RedeemVersion::V0_7 => wire::<RedeemResponseV0_7>(doc, "the redeem response", body)
                    .map(|r| success_response(doc, r)),
            };
            answer.unwrap_or_else(|e| e)
        }
        Ok(Completion::NotAuthorized) => refused_at_redeem(host, doc, version),
        Ok(Completion::Declined { told }) => declined(host, doc, Some(&told), version),
        Err(e) => host.reject_app_error(doc, &e),
    }
}
