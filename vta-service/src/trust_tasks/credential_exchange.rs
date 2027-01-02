// Handlers share the `Result<_, Response>` shape via `parse_payload`; the
// Response is owned and emitted on the same stack frame (see `vault.rs`).
#![allow(clippy::result_large_err)]

//! Credential-exchange slice — the holder's side of the exchange, and the
//! holder operator's deferred-presentation approval surface.
//!
//! # The exchange
//!
//! Issuance runs `offer → request → issue`, presentation `query → present`.
//! Each step is its own Trust Task, and none of the five defines a response
//! document: the answer is the **next task in the thread**, which this VTA
//! pushes to the counterparty over whichever transport both speak
//! ([`push_step`], over `crate::messaging::push`). The three steps a
//! counterparty sends here are dispatched on the spine like any other task:
//!
//! - [`handle_offer`] — answer an issuer's offer with a `request` carrying a
//!   key-binding proof by the configured `credential_holder_did`.
//! - [`handle_issue`] — deposit a delivered credential into the vault.
//! - [`handle_query`] — answer a verifier's DCQL query with a `present`, or defer
//!   it for the operator when the verifier is not trusted, or where only a
//!   credential that nobody here accepted would answer. The answer never says
//!   whether anything is held: `consentRequired`, whatever the reason.
//!
//! They used to be bare DIDComm messages typed as their task URI, served beside
//! the envelope. `bindings/didcomm/0.2` §2 requires a consumer to refuse that
//! carriage, no other transport could carry it, and none of the spine's proof,
//! freshness, recipient or replay checks applied; the `query` arm had already
//! been deleted for exactly that (#1739), leaving a holder that could not
//! answer a verifier at all.
//!
//! **A counterparty is not an operator.** An issuer or verifier holds no ACL
//! entry here, so the envelope's ACL check would turn it away before any of
//! this ran. [`is_counterparty_task`] is the carve-out, beside the ceremony
//! one: these three dispatch on a zero-authority claim when the ACL does not
//! know the sender, and every handler acts with **this VTA's own authority**,
//! gated exactly as before — an offer only when `credential_holder_did` is
//! configured, a presentation only to a trusted verifier or after the
//! operator approves.
//!
//! # The approval surface
//!
//! When a verifier the holder hasn't pre-trusted sends a
//! `credential-exchange/query` that matches a held credential, the VTA
//! **defers** it: it persists a `pending-present:` record ([`handle_query`]) and
//! answers `consentRequired` — as it answers every untrusted query, matched or
//! not. These three tasks are the
//! holder operator's out-of-band surface over that backlog:
//!
//! - `pending-list/1.0` — list the actionable deferrals.
//! - `pending-approve/1.0` — approve one and **re-present**: returns the
//!   `vp_token`, and pushes it to the verifier on the query's thread.
//! - `pending-deny/1.0` — deny one (no presentation is made).
//!
//! All three are **super-admin only**: the credentials presented are the VTA's
//! own, so authorization mirrors the autonomous flow's "own authority"
//! ([`handle_query`]). The approve op's re-present resolves the holder key
//! through the same `auth`-gated path as a trusted-verifier present, so the
//! caller's super-admin claims authorize key access and give correct audit
//! attribution.

use super::helpers::TrustTaskOutcome;
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vta_sdk::protocols::credential_exchange::{
    self as cx, IssueBody, OfferBody, PendingApproveBody, PendingDenyBody, PendingDenyResponse,
    PendingListResponse, PendingPresentationSummary, PresentBody, QueryBody,
    RequestedCredentialSummary,
};

use crate::audit::audit;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::credential_exchange::{
    ApprovedPresentation, ConsentPolicy, NO_PRESENTABLE_MATCH, PresentOutcome, RequestedCredential,
    approve_deferred_presentation, build_credential_request_for_offer, defer_presentation,
    deny_pending_presentation, names_a_type, pending, present_query, receive_issued_credential,
};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, acknowledge, app_error_to_reject, error_response, parse_payload,
    success_response,
};
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use super::idempotency::IDEMPOTENCY_KEY_MEMBER;

/// What every untrusted verifier is told, whatever its query matched. One fixed
/// text, and no `details`: the task requires that "held but not consented" and
/// "nothing held" be indistinguishable to the verifier.
const CONSENT_REQUIRED_MESSAGE: &str = "the holder decides this query out of band; a presentation may \
     follow on this thread, or nothing will. Re-sending the query does not advance it";

/// The upper bound of the random delay before a `consentRequired` answer.
///
/// The answer waits for no write: a deferral is stored by a task of its own
/// ([`defer`]). The task leaves timing to the implementer and suggests varying
/// this response time. Up to 50 ms is below what a verifier on a mediated
/// transport would notice; it is kept small because the wait holds one of the
/// collector's in-flight slots. Keep it: the answer must not say whether
/// something matched.
const CONSENT_REQUIRED_JITTER_MS: u64 = 50;

/// How many deferrals may be on their way into the store at a time. One past it
/// is dropped, and the verifier may ask again.
const MAX_DEFERRING: usize = 64;
static DEFERRING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_DEFERRING);

/// How much of the waiting deferrals one `pending/list` answer carries, in bytes
/// of its JSON.
///
/// The answer has to pass a mediator, whose default limit for a message is 1 MiB
/// (`limits.message_size`), as is this VTA's for a request. Signing, encryption
/// and the envelope of the route each write the text in base64, a third more
/// each time: 256 KiB then take about 620 KiB. A deferral is at most 12 KiB
/// ([`pending::MAX_RECORD_BYTES`]), so an answer has at least twenty, and what is
/// decided makes room for the next.
const PENDING_LIST_BUDGET_BYTES: usize = 256 * 1024;

/// The `ext` namespace in which a `pending/list` answer says how many deferrals
/// wait beside the ones it has: `{ "more": <count> }`. Absent where it has all.
const PENDING_LIST_EXT: &str = "org.openvtc.pending-presentations";

/// How long a pushed exchange step may take to be delivered. A counterparty
/// that misses one can ask again: an issuer re-offers, a verifier re-queries.
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
const EXCHANGE_DELIVER_BY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// The steps a **counterparty** — an issuer, a verifier — sends this holder.
/// They carry no request for this VTA's operator authority: each handler acts
/// with the VTA's own, under its own gate, so the envelope lets a sender the
/// ACL does not know dispatch them on a zero-authority claim
/// (`messaging::auth::auth_for_trust_task_envelope`).
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) fn is_counterparty_task(type_uri: &str) -> bool {
    type_uri == cx::OFFER || type_uri == cx::ISSUE || type_uri == cx::QUERY
}

/// The thread a step belongs to: its `threadId`, or — for a step that opens a
/// thread — its own `id`.
fn thread_of(doc: &TrustTask<Value>) -> String {
    doc.thread_id.clone().unwrap_or_else(|| doc.id.clone())
}

/// The claims this VTA acts under when it answers a counterparty: its **own**
/// authority over its own contexts, never the counterparty's. Holder-key
/// resolution is still ACL-gated to the subject's context.
async fn own_authority(state: &AppState) -> AuthClaims {
    let own = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_else(|| "vta:self".into());
    crate::operations::internal_authority::claims_everywhere(&own)
}

/// Sign `payload` as a `type_uri` step from this VTA to `recipient`, on
/// `thread`, and push it over whichever transport both speak. Returns the
/// pushed document's `id`.
///
/// Signed with the operational key under `authentication` (VTI-KEY-106): this
/// VTA composed it, and the counterparty binds that proof to the sender.
#[cfg_attr(
    not(any(feature = "didcomm", feature = "tsp")),
    allow(unused_variables)
)]
async fn push_step(
    state: &AppState,
    recipient: &str,
    type_uri: &str,
    payload: Value,
    thread: &str,
) -> Result<String, AppError> {
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    {
        let vta_did = state
            .config
            .read()
            .await
            .vta_did
            .clone()
            .ok_or_else(|| AppError::Internal("VTA DID not configured".into()))?;
        let mut doc =
            vti_common::capability_client::build_document(&vta_did, recipient, type_uri, payload);
        doc.thread_id = Some(thread.to_string());
        let id = doc.id.clone();
        // One key for every attempt at this step (VTI-OPS-064). The push
        // engine issues a new attempt — a fresh `id` — when the step outlives
        // its acceptance window, and a step whose repeat leaves a second
        // artefact (`issue` deposits a credential, `request` asks for one) must
        // then run once at the counterparty however many attempts reach it.
        doc.extra.insert(
            IDEMPOTENCY_KEY_MEMBER.to_string(),
            Value::String(id.clone()),
        );
        let mut doc_value = serde_json::to_value(&doc)
            .map_err(|e| AppError::Internal(format!("serialise {type_uri} document: {e}")))?;
        // The day this step is pushed for, stated as its expiry (VTI-TRN-048):
        // a copy the counterparty collects hours later is still acceptable.
        vti_common::trust_task_push::state_delivery_expiry(
            &mut doc_value,
            EXCHANGE_DELIVER_BY,
            affinidi_time::now(),
        )?;
        if !super::sign_outbound_request(state, &mut doc_value).await {
            return Err(AppError::Internal(format!(
                "{type_uri} could not be signed, so it was not sent"
            )));
        }
        crate::messaging::push::push_trust_task(state, recipient, doc_value, EXCHANGE_DELIVER_BY)
            .await?;
        Ok(id)
    }
    #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
    Err(AppError::Internal(format!(
        "{type_uri} cannot be sent: this build has no messaging transport"
    )))
}

/// `credential-exchange/offer/0.1` — an issuer offered a credential; answer
/// with a `request` on the offer's thread.
///
/// **Opt-in**: the VTA accepts an offer only when `credential_holder_did` is
/// configured — the registered VTA-managed holder identity the new credential
/// binds to. With it unset (the default) an unsolicited offer is declined; the
/// VTA does not request credentials from arbitrary issuers. When set, it signs
/// an `openid4vci-proof+jwt` bound to that holder key and the offer's issuer and
/// pre-authorized code, and pushes `request` back to the issuer, whose `issue`
/// reaches [`handle_issue`].
pub(super) async fn handle_offer(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let body: OfferBody = match parse_payload(&doc) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let issuer = auth.did.clone();

    let Some(subject_did) = state.config.read().await.credential_holder_did.clone() else {
        tracing::info!(
            from = %issuer,
            "credential offer received but no credential_holder_did configured — declining"
        );
        return app_error_to_reject(
            &doc,
            AppError::Forbidden(
                "this VTA does not accept unsolicited credential offers \
                 (no credential_holder_did configured)"
                    .into(),
            ),
        );
    };

    let request = match build_credential_request_for_offer(
        &state.keys_ks,
        &state.contexts_ks,
        &state.key_engine,
        &state.audit_sink,
        &own_authority(state).await,
        &body.credential_offer,
        &subject_did,
        crate::clock::now(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let payload = match serde_json::to_value(&request) {
        Ok(v) => v,
        Err(e) => {
            return app_error_to_reject(
                &doc,
                AppError::Internal(format!("request serialise: {e}")),
            );
        }
    };
    if let Err(e) = push_step(state, &issuer, cx::REQUEST, payload, &thread_of(&doc)).await {
        return app_error_to_reject(&doc, e);
    }
    tracing::info!(from = %issuer, subject = %subject_did, "answered credential offer with a request");
    acknowledge(&doc)
}

/// `credential-exchange/issue/0.1` — a credential delivered to this holder, as
/// the answer to its `request` or unprompted (a community admitting it).
///
/// The document's proven signer is the issuer that delivered it, and is
/// recorded as the stored credential's provenance. There is no ACL gate — the
/// issuer is a counterparty, not an operator — and the credential's own issuer
/// signature, not the delivery, is what the vault trusts it by.
pub(super) async fn handle_issue(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let body: IssueBody = match parse_payload(&doc) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let stored = match receive_issued_credential(
        &state.vault_ks,
        &body,
        state.did_resolver.as_ref(),
        Some(auth.did.clone()),
        crate::clock::now(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    match crate::operations::accepted_credentials::keep_arrived(&state.vault_ks, &stored, &auth.did)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return super::helpers::reject_with(
                &doc,
                trust_tasks_rs::RejectReason::Unavailable { retry_after: None },
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }
    tracing::info!(
        credential_id = %stored.id,
        format = ?stored.format,
        from = %auth.did,
        "received issued credential into vault"
    );
    acknowledge(&doc)
}

/// `credential-exchange/query/0.1` — a verifier asks this holder for a
/// presentation.
///
/// The VTA presents its **own** held credentials with its own authority; the
/// **consent policy** (trusted verifiers from config) is the gate.
/// `present_query` does match → ACL-gated holder-key resolution →
/// consent-policy → present. A trusted verifier gets a `present` pushed back on
/// the query's thread, if a credential that the holder accepted answers it. Its
/// query that names no type of credential is answered `noMatch`, which depends
/// on the query alone. Any other query is answered `credential-exchange/query:consentRequired`,
/// identically whether or not anything matched (the task's Conformance: "noMatch
/// and \"held but not consented\" MUST be indistinguishable to the verifier").
/// Only a query that matched is persisted, as a pending presentation with an id
/// of its own, for the operator to approve (`pending-approve`, which then
/// pushes the `present` on the query's thread) or deny.
pub(super) async fn handle_query(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let body: QueryBody = match parse_payload(&doc) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let verifier_did = auth.did.clone();
    let thread = thread_of(&doc);
    let policy = ConsentPolicy::trusting(
        state
            .config
            .read()
            .await
            .trusted_presentation_verifiers
            .clone(),
    );

    // A query that names no type of credential is one this VTA never answers,
    // whatever it holds, so saying so tells nothing about that.
    if policy.trusted_verifiers.contains(&verifier_did)
        && body.dcql_query.validate().is_ok()
        && !names_a_type(&body.dcql_query)
    {
        return refuse_query(
            &doc,
            vti_specs::credential_exchange::query::v0_1::error_codes::NO_MATCH,
            NO_PRESENTABLE_MATCH,
        );
    }

    let outcome = match present_query(
        &state.vault_ks,
        &state.keys_ks,
        &state.contexts_ks,
        &state.key_engine,
        &state.audit_sink,
        &own_authority(state).await,
        &body,
        &verifier_did,
        &policy,
        state.status_list_resolver.as_deref(),
        crate::clock::now(),
    )
    .await
    {
        Ok(o) => o,
        // Nothing this verifier may be shown. Never the operation's own text:
        // the answer is that of a query that waits for the holder.
        Err(AppError::NotFound(_)) => return consent_required(&doc).await,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    match outcome {
        PresentOutcome::Presented(present) => {
            let payload = match serde_json::to_value(&present) {
                Ok(v) => v,
                Err(e) => {
                    return app_error_to_reject(
                        &doc,
                        AppError::Internal(format!("present serialise: {e}")),
                    );
                }
            };
            if let Err(e) = push_step(state, &verifier_did, cx::PRESENT, payload, &thread).await {
                return app_error_to_reject(&doc, e);
            }
            tracing::info!(verifier = %verifier_did, "presented a vp_token");
            acknowledge(&doc)
        }
        PresentOutcome::ConsentRequired {
            requested, purpose, ..
        } => {
            if requested.is_empty() {
                tracing::debug!(
                    verifier = %verifier_did,
                    "credential query matched nothing presentable; nothing deferred"
                );
            } else {
                defer(state, thread, verifier_did, requested, body, purpose);
            }
            consent_required(&doc).await
        }
    }
}

/// Store a deferral in a task of its own. The answer does not wait for it.
///
/// A failed write is logged, not answered: an error would tell the verifier that
/// something matched, and `consentRequired` already allows for "nothing will
/// follow".
fn defer(
    state: &AppState,
    thread: String,
    verifier_did: String,
    requested: Vec<RequestedCredential>,
    query: QueryBody,
    purpose: String,
) {
    let Ok(permit) = DEFERRING.try_acquire() else {
        tracing::warn!(
            verifier = %verifier_did,
            %thread,
            "credential query matched, but too many deferrals are being stored; it was dropped"
        );
        return;
    };
    let vault_ks = state.vault_ks.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let requested_count = requested.len();
        match defer_presentation(
            &vault_ks,
            &thread,
            &verifier_did,
            requested,
            &query,
            crate::clock::now(),
        )
        .await
        {
            Ok(record) => tracing::info!(
                verifier = %verifier_did,
                approval_id = %record.id,
                %thread,
                requested = requested_count,
                %purpose,
                "credential query deferred — holder consent required (pending approval persisted)"
            ),
            // Another query of this verifier waits on the thread, or too many
            // wait: the verifier is told nothing of it.
            Err(e @ AppError::Conflict(_)) => tracing::warn!(
                verifier = %verifier_did,
                %thread,
                error = %e,
                "credential query matched, but it was not deferred"
            ),
            Err(e) => tracing::error!(
                verifier = %verifier_did,
                %thread,
                error = %e,
                "credential query matched, but its deferral could not be persisted"
            ),
        }
    });
}

/// The one answer to every query that is not presented to at once: `consentRequired`, fixed
/// message, no `details`, after a short random delay
/// ([`CONSENT_REQUIRED_JITTER_MS`]).
async fn consent_required(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    let jitter = rand::random_range(0..=CONSENT_REQUIRED_JITTER_MS);
    tokio::time::sleep(std::time::Duration::from_millis(jitter)).await;
    refuse_query(
        doc,
        vti_specs::credential_exchange::query::v0_1::error_codes::CONSENT_REQUIRED,
        CONSENT_REQUIRED_MESSAGE,
    )
}

/// Answer a query with one of the codes its task declares, carrying the
/// declared `retryable` (`consentRequired` is `true`, `noMatch` `false`) and a
/// fixed message — never `details`.
fn refuse_query(
    doc: &TrustTask<Value>,
    code: trust_tasks_rs::DeclaredErrorCode,
    message: &str,
) -> TrustTaskOutcome {
    let payload = trust_tasks_rs::ErrorPayload::from(code).with_message(message);
    error_response(doc.reject_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload))
}

/// Project an internal pending record into the approver-facing wire summary.
/// Drops the full DCQL `query` (an internal re-present detail).
fn summarize(record: pending::PendingPresentation) -> PendingPresentationSummary {
    let purpose = shown_purpose(&record);
    PendingPresentationSummary {
        id: record.id,
        verifier_did: record.verifier_did,
        requested: record
            .requested
            .into_iter()
            .map(summarize_requested)
            .collect(),
        purpose,
        created_at: record.created_at,
        expires_at: record.expires_at,
    }
}

/// The verifier's purpose as an approver reads it. Where a credential would be
/// shown that the holder has not accepted, that is said first, with its issuer:
/// the task has no member for it. At most as long as the task lets a purpose be.
fn shown_purpose(record: &pending::PendingPresentation) -> String {
    const LONGEST: usize = 500;
    let mut issuers: Vec<_> = record
        .requested
        .iter()
        .filter_map(|r| r.arrived_from.as_deref())
        .collect();
    issuers.sort_unstable();
    issuers.dedup();
    let Some(first) = issuers.first() else {
        return record.purpose.clone();
    };
    let more = match issuers.len() - 1 {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    format!(
        "[Check first: this would show a credential that was sent to you unasked, issued by \
         {first}{more}.] {}",
        record.purpose
    )
    .chars()
    .take(LONGEST)
    .collect()
}

fn summarize_requested(r: RequestedCredential) -> RequestedCredentialSummary {
    RequestedCredentialSummary {
        credential_query_id: r.credential_query_id,
        credential_id: r.credential_id,
        claims: r.claims,
    }
}

/// As many of `waiting` as one answer carries, oldest first, and how many more
/// there are. The verifiers take turns. One that does not fit is passed over: a
/// record of an earlier release may be of any size.
fn first_answer(
    mut waiting: Vec<PendingPresentationSummary>,
) -> Result<(Vec<PendingPresentationSummary>, usize), AppError> {
    waiting.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    let mut turns = std::collections::HashMap::<String, usize>::new();
    let mut by_turn: Vec<(usize, PendingPresentationSummary)> = waiting
        .into_iter()
        .map(|one| {
            let turn = turns.entry(one.verifier_did.clone()).or_default();
            *turn += 1;
            (*turn, one)
        })
        .collect();
    // Stable: within a turn the oldest stays first.
    by_turn.sort_by_key(|(turn, _)| *turn);

    let (mut bytes, mut more) = (0, 0);
    let mut listed = Vec::new();
    for (_, one) in by_turn {
        // And the comma.
        let size = 1 + serde_json::to_vec(&one)
            .map_err(|e| AppError::Internal(format!("pending summary encode: {e}")))?
            .len();
        if bytes + size > PENDING_LIST_BUDGET_BYTES {
            more += 1;
            continue;
        }
        bytes += size;
        listed.push(one);
    }
    listed.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    Ok((listed, more))
}

/// `credential-exchange/pending-list/1.0` — list the actionable deferred
/// presentations (status `Pending`, not yet expired), oldest first and as many as
/// one answer carries ([`PENDING_LIST_BUDGET_BYTES`]). Super-admin only.
pub(super) async fn handle_pending_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }

    // An approval that a restart cut short waits again, and is listed at once.
    if let Err(e) = pending::sweep(&state.vault_ks, crate::clock::now()).await {
        tracing::warn!(error = %e, "pending presentations could not be swept before listing");
    }
    let records = match pending::list(&state.vault_ks).await {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    // Only surface what the holder can still act on — terminal records are
    // deleted (delete-on-terminal), and approval refuses an expired deferral.
    let now = crate::clock::now();
    let waiting = records
        .into_iter()
        .filter(|r| r.status == pending::PendingStatus::Pending && r.expires_at > now)
        .map(summarize)
        .collect();
    let (listed, more) = match first_answer(waiting) {
        Ok(answer) => answer,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    audit!(
        "credential-exchange.pending-list",
        actor = &auth.did,
        resource = "pending-present",
        outcome = "success"
    );
    let listed_count = listed.len();
    let mut reply = serde_json::json!(PendingListResponse { pending: listed });
    if more > 0 {
        tracing::warn!(
            listed = listed_count,
            more,
            "more deferred presentations wait than one answer carries; deciding the listed ones \
             brings up the next"
        );
        reply["ext"] = serde_json::json!({ PENDING_LIST_EXT: { "more": more } });
    }
    success_response(&doc, reply)
}

/// `credential-exchange/pending-approve/1.0` — approve a deferral and
/// re-present, returning the freshly-minted `vp_token`. Super-admin only.
/// Deletes the record on success (delete-on-terminal).
pub(super) async fn handle_pending_approve(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let body: PendingApproveBody = match parse_payload(&doc) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    // A task of its own: the caller's connection may end at any point, and what
    // was approved is presented, sent and recorded all the same.
    let task = {
        let (state, auth, id) = (state.clone(), auth.clone(), body.id);
        tokio::spawn(crate::auth::standing::carry(async move {
            approve_and_send(&state, &auth, &id).await
        }))
    };
    match task.await {
        Ok(Ok(present)) => success_response(&doc, present),
        Ok(Err(e)) => app_error_to_reject(&doc, e),
        Err(e) => app_error_to_reject(
            &doc,
            AppError::Internal(format!("the approval ended without a result: {e}")),
        ),
    }
}

/// Approve the deferral `id` and push the presentation to its verifier. Run to
/// its end by [`handle_pending_approve`].
async fn approve_and_send(
    state: &AppState,
    auth: &AuthClaims,
    id: &str,
) -> Result<PresentBody, AppError> {
    let ApprovedPresentation {
        verifier_did,
        thread,
        present,
        ..
    } = approve_deferred_presentation(
        &state.vault_ks,
        &state.keys_ks,
        &state.contexts_ks,
        &state.key_engine,
        &state.audit_sink,
        auth,
        id,
        state.status_list_resolver.as_deref(),
        crate::clock::now(),
    )
    .await?;
    audit!(
        "credential-exchange.pending-approve",
        actor = &auth.did,
        resource = id,
        outcome = "success"
    );
    // The present answers on the thread the verifier asked on. The operator's
    // response still carries the `vp_token`, so a failed push leaves a relay path
    // rather than a lost presentation. The deferral does not wait again then: the
    // present may have gone out, and one approval presents once.
    let pushed = match serde_json::to_value(&present) {
        Ok(payload) => push_step(state, &verifier_did, cx::PRESENT, payload, &thread).await,
        Err(e) => Err(AppError::Internal(format!("present serialise: {e}"))),
    };
    let (outcome, detail) = match &pushed {
        Ok(_) => (
            "success",
            format!("verifier={verifier_did}: queued for delivery"),
        ),
        Err(e) => {
            tracing::warn!(verifier = %verifier_did, pending = %id, error = %e, "approved presentation could not be pushed to the verifier; the vp_token is in the response for relay");
            (
                "failure",
                format!("verifier={verifier_did}: not known to be sent: {e}"),
            )
        }
    };
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        "credential-exchange.pending-approve",
        &auth.did,
        Some(id),
        outcome,
        Some(TRANSPORT_TRUST_TASK),
        None,
        Some(&detail),
    )
    .await;
    Ok(present)
}

/// `credential-exchange/pending-deny/1.0` — deny a deferral (no presentation).
/// Super-admin only. Deletes the record (delete-on-terminal).
pub(super) async fn handle_pending_deny(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let body: PendingDenyBody = match parse_payload(&doc) {
        Ok(b) => b,
        Err(resp) => return resp,
    };

    if let Err(e) = deny_pending_presentation(&state.vault_ks, &body.id).await {
        return app_error_to_reject(&doc, e);
    }

    audit!(
        "credential-exchange.pending-deny",
        actor = &auth.did,
        resource = &body.id,
        outcome = "success"
    );
    success_response(
        &doc,
        PendingDenyResponse {
            id: body.id,
            status: "denied".to_string(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const ISSUER: &str = "did:key:zIssuerCounterparty";

    fn doc(type_uri: &str, payload: Value) -> TrustTask<Value> {
        serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": ISSUER,
            "recipient": "did:example:vta",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .expect("a Trust Task document")
    }

    fn body(outcome: &TrustTaskOutcome) -> Value {
        serde_json::from_slice(&outcome.body).expect("a JSON document")
    }

    /// An SD-JWT-VC issued by a `did:key` — the credential format the vault
    /// verifies with no DID resolver.
    fn minted_credential() -> String {
        let subject = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        minted_by(
            9,
            &affinidi_crypto::did_key::ed25519_pub_to_did_key(subject.verifying_key().as_bytes()),
        )
    }

    /// One about `subject_did` from the issuer whose key is `seed`.
    fn minted_by(seed: u8, subject_did: &str) -> String {
        use affinidi_sd_jwt::error::SdJwtError;
        use affinidi_sd_jwt::signer::JwtSigner;
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use ed25519_dalek::Signer;

        struct Issuer {
            key: ed25519_dalek::SigningKey,
            kid: String,
        }
        impl JwtSigner for Issuer {
            fn algorithm(&self) -> &str {
                "EdDSA"
            }
            fn key_id(&self) -> Option<&str> {
                Some(&self.kid)
            }
            fn sign_jwt(&self, header: &Value, payload: &Value) -> Result<String, SdJwtError> {
                let h = URL_SAFE_NO_PAD.encode(serde_json::to_string(header)?.as_bytes());
                let p = URL_SAFE_NO_PAD.encode(serde_json::to_string(payload)?.as_bytes());
                let input = format!("{h}.{p}");
                Ok(format!(
                    "{input}.{}",
                    URL_SAFE_NO_PAD.encode(self.key.sign(input.as_bytes()).to_bytes())
                ))
            }
        }

        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let issuer_did =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(key.verifying_key().as_bytes());
        let signer = Issuer {
            key,
            kid: format!("{issuer_did}#key-0"),
        };
        crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct: "https://openvtc.org/credentials/MembershipCredential",
                issuer_did: &issuer_did,
                subject_did,
                claims: &json!({ "givenName": "Alice" }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &signer,
        )
        .expect("mint an SD-JWT-VC")
    }

    /// A delivered credential lands in the vault, and the transport carries
    /// back only the empty `#response` acknowledgement (SPEC §4.4.2).
    #[tokio::test]
    async fn an_issued_credential_is_stored_and_acknowledged() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let issue = doc(
            cx::ISSUE,
            json!({ "credential_response": { "credential": minted_credential() } }),
        );
        let outcome = handle_issue(
            &state,
            &super::super::ceremony::ceremony_claims(ISSUER),
            issue,
        )
        .await;

        let ack = body(&outcome);
        assert_eq!(ack["type"], format!("{}#response", cx::ISSUE), "{ack}");
        assert_eq!(
            ack["payload"],
            json!({}),
            "an acknowledgement carries nothing"
        );
        let stored = state
            .vault_ks
            .prefix_keys("cred:")
            .await
            .expect("scan the credential store");
        assert_eq!(stored.len(), 1, "the credential is in the vault");
    }

    /// An `issue` with no credential in it is refused on the spine as a typed
    /// rejection, not dropped.
    #[tokio::test]
    async fn an_issue_carrying_no_credential_is_refused() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let outcome = handle_issue(
            &state,
            &super::super::ceremony::ceremony_claims(ISSUER),
            doc(cx::ISSUE, json!({})),
        )
        .await;
        let error = body(&outcome);
        assert!(
            error["type"]
                .as_str()
                .is_some_and(|t| t.contains("trust-task-error")),
            "{error}"
        );
    }

    /// With no `credential_holder_did`, this VTA requests nothing from an
    /// issuer, and nothing is pushed.
    #[tokio::test]
    async fn an_offer_is_declined_without_a_configured_holder() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.credential_holder_did = None;
        let offer = doc(
            cx::OFFER,
            json!({ "credential_offer": {
                "credential_issuer": ISSUER,
                "credential_configuration_ids": ["VIC"],
                "grants": { "urn:ietf:params:oauth:grant-type:pre-authorized_code":
                            { "pre-authorized_code": "code" } },
            }}),
        );
        let outcome = handle_offer(
            &state,
            &super::super::ceremony::ceremony_claims(ISSUER),
            offer,
        )
        .await;
        let error = body(&outcome);
        assert_eq!(error["payload"]["code"], "permissionDenied", "{error}");
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        assert!(
            crate::messaging::push::take_pushes(&state).is_empty(),
            "a declined offer sends no request"
        );
    }

    // ── credential-exchange/query: the answer does not say what is held ──

    const HELD_VCT: &str = "https://openvtc.org/credentials/MembershipCredential";
    const UNHELD_VCT: &str = "https://openvtc.org/credentials/NeverIssuedCredential";

    fn query_doc(vct: &str) -> TrustTask<Value> {
        doc(
            cx::QUERY,
            json!({
                "dcql_query": { "credentials": [{
                    "id": "membership",
                    "format": "dc+sd-jwt",
                    "meta": { "vct_values": [vct] },
                    "claims": [{ "path": ["givenName"] }]
                }]},
                "nonce": "verifier-nonce",
                "purpose": "join the Acme community",
            }),
        )
    }

    /// Everything a verifier can read in an answer, less what differs per
    /// request (the answer's own `id`, its `issuedAt`, and the pointers back
    /// to the query: `threadId`, `payload.inResponseTo`).
    fn observable(outcome: &TrustTaskOutcome) -> (u16, Value, Value) {
        let b = body(outcome);
        let mut payload = b["payload"].clone();
        payload
            .as_object_mut()
            .expect("an error payload")
            .remove("inResponseTo");
        (outcome.status.as_u16(), b["type"].clone(), payload)
    }

    async fn pending_count(state: &AppState) -> usize {
        pending::list(&state.vault_ks)
            .await
            .expect("list pending")
            .len()
    }

    /// The deferral is stored after the answer.
    async fn until_deferred(state: &AppState) {
        for _ in 0..500 {
            if pending_count(state).await > 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("nothing was deferred");
    }

    /// One larger than a whole answer keeps no other off the list.
    #[test]
    fn a_deferral_too_large_to_list_is_passed_over() {
        let now = affinidi_time::now();
        let one = |id: &str, bytes: usize| PendingPresentationSummary {
            id: id.into(),
            verifier_did: "did:web:stranger.example".into(),
            requested: Vec::new(),
            purpose: "p".repeat(bytes),
            created_at: now,
            expires_at: now,
        };
        let (listed, more) =
            first_answer(vec![one("a", PENDING_LIST_BUDGET_BYTES), one("b", 10)]).expect("listed");
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].id.as_str(), more), ("b", 1));
    }

    /// More deferrals than one answer carries still reach the operator: the
    /// oldest first, each verifier in turn, and the rest as those are decided.
    #[tokio::test]
    async fn the_pending_list_is_bounded_and_goes_on() {
        const MANY: &str = "did:web:many.example";
        const LATE: &str = "did:web:late.example";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let operator = AuthClaims {
            did: "did:key:z6MkOperator".into(),
            role: crate::acl::Role::Admin,
            ..Default::default()
        };
        let query: QueryBody =
            serde_json::from_value(query_doc(HELD_VCT).payload).expect("a query");
        let base = crate::clock::now() - std::time::Duration::from_secs(1000);
        let mut waiting = Vec::new();
        for i in 0..32 {
            let verifier = if i < 16 { MANY } else { LATE };
            let requested = vec![RequestedCredential {
                credential_query_id: "membership".into(),
                credential_id: "urn:uuid:not-held".into(),
                claims: vec!["c".repeat(11_000)],
                arrived_from: None,
            }];
            let record = defer_presentation(
                &state.vault_ks,
                &format!("thread-{i}"),
                verifier,
                requested,
                &query,
                base + std::time::Duration::from_secs(i),
            )
            .await
            .expect("deferred");
            waiting.push(record.id);
        }

        let mut answers = 0;
        while !waiting.is_empty() {
            let answer =
                handle_pending_list(&state, &operator, doc(cx::PENDING_LIST, json!({}))).await;
            let answer = body(&answer)["payload"].clone();
            let text = answer.to_string();
            assert!(
                text.len() < PENDING_LIST_BUDGET_BYTES + 256,
                "{}",
                text.len()
            );
            let listed = answer["pending"].as_array().expect("a list");
            assert_eq!(listed[0]["id"], waiting[0], "the oldest is there");
            let more = waiting.len() - listed.len();
            if more > 0 {
                assert_eq!(answer["ext"][PENDING_LIST_EXT]["more"], more);
            } else {
                assert!(answer.get("ext").is_none());
            }
            if answers == 0 {
                assert!(more > 0 && listed.len() >= 20, "{}", listed.len());
                assert!(listed.iter().any(|one| one["verifierDid"] == LATE));
            }
            for one in listed {
                let id = one["id"].as_str().expect("an id").to_string();
                let denied = handle_pending_deny(
                    &state,
                    &operator,
                    doc(cx::PENDING_DENY, json!({ "id": id })),
                )
                .await;
                assert_eq!(denied.status.as_u16(), 200, "{}", body(&denied));
                waiting.retain(|w| *w != id);
            }
            answers += 1;
        }
        assert_eq!(answers, 2);
    }

    /// An operator whose connection ends in the middle of an approval has still
    /// decided: the presentation is made and sent, and the outcome is recorded.
    #[tokio::test]
    async fn an_approval_ends_without_its_caller() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.trusted_presentation_verifiers = Vec::new();
        let subject = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", None).await;
        crate::test_support::seed_held_credential(&state.vault_ks, HELD_VCT, "givenName", &subject)
            .await;
        let verifier = super::super::ceremony::ceremony_claims("did:web:stranger.example");
        handle_query(&state, &verifier, query_doc(HELD_VCT)).await;
        until_deferred(&state).await;
        let id = pending::list(&state.vault_ks).await.expect("list")[0]
            .id
            .clone();

        let operator = crate::operations::internal_authority::claims_everywhere("internal:test");
        {
            let approval = handle_pending_approve(
                &state,
                &operator,
                doc(cx::PENDING_APPROVE, json!({ "id": id })),
            );
            tokio::pin!(approval);
            // Dropped as soon as the record is taken.
            loop {
                tokio::select! {
                    biased;
                    _ = &mut approval => panic!("the approval was over before it was seen"),
                    _ = tokio::task::yield_now() => {}
                }
                match pending::get(&state.vault_ks, &id).await.expect("read") {
                    Some(r) if r.status == pending::PendingStatus::Pending => {}
                    _ => break,
                }
            }
        }

        for _ in 0..500 {
            let outcomes = approval_outcomes(&state).await;
            // `failure`: this build of the state has no transport to send over.
            if outcomes.contains(&"success") || outcomes.contains(&"failure") {
                assert!(outcomes.contains(&"started"), "{outcomes:?}");
                assert_eq!(pending_count(&state).await, 0);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "the approval did not end: {:?}",
            approval_outcomes(&state).await
        );
    }

    /// The outcomes the audit log has for approvals.
    async fn approval_outcomes(state: &AppState) -> Vec<&'static str> {
        let rows = state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .expect("audit rows");
        let rows: Vec<String> = rows
            .iter()
            .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
            .filter(|row| row.contains("credential-exchange.pending-approve"))
            .collect();
        ["started", "success", "failure"]
            .into_iter()
            .filter(|outcome| {
                rows.iter()
                    .any(|row| row.contains(&format!("\"{outcome}\"")))
            })
            .collect()
    }

    /// From a verifier the holder does not trust, a query for a type it holds
    /// and one for a type it does not are answered identically —
    /// `consentRequired`, same message, same `details` — and only the held one
    /// leaves a deferral for the operator.
    #[tokio::test]
    async fn an_untrusted_verifier_cannot_tell_held_from_unheld() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.trusted_presentation_verifiers = Vec::new();
        let subject = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", None).await;
        crate::test_support::seed_held_credential(&state.vault_ks, HELD_VCT, "givenName", &subject)
            .await;
        let verifier = super::super::ceremony::ceremony_claims("did:web:stranger.example");

        let unheld = handle_query(&state, &verifier, query_doc(UNHELD_VCT)).await;
        assert_eq!(
            pending_count(&state).await,
            0,
            "nothing matched, nothing deferred"
        );

        let held_query = query_doc(HELD_VCT);
        let held_thread = held_query.id.clone();
        let held = handle_query(&state, &verifier, held_query).await;
        until_deferred(&state).await;

        assert_eq!(
            observable(&unheld),
            observable(&held),
            "held and unheld must be indistinguishable to an untrusted verifier"
        );
        assert_eq!(
            body(&held)["payload"]["code"],
            vti_specs::credential_exchange::query::v0_1::error_codes::CONSENT_REQUIRED.code,
        );
        assert_eq!(
            body(&held)["payload"]["retryable"],
            true,
            "as the task declares it"
        );
        assert!(
            body(&held)["payload"].get("details").is_none(),
            "{}",
            body(&held)
        );

        let deferred = pending::list(&state.vault_ks).await.expect("list pending");
        assert_eq!(deferred.len(), 1, "only the held query is deferred");
        assert_ne!(
            deferred[0].id, held_thread,
            "the approval id is not the thread id"
        );
        assert_eq!(deferred[0].verifier_did, "did:web:stranger.example");

        // One too large to defer, or on too long a thread, is answered the same.
        let mut large = query_doc(HELD_VCT);
        large.payload["nonce"] = json!("n".repeat(pending::MAX_RECORD_BYTES));
        let mut long = query_doc(HELD_VCT);
        long.thread_id = Some("t".repeat(pending::MAX_THREAD_BYTES + 1));
        for query in [large, long] {
            let refused = handle_query(&state, &verifier, query).await;
            assert_eq!(observable(&refused), observable(&held));
        }
        // The one after them is stored, and they are not.
        let last = query_doc(HELD_VCT);
        handle_query(&state, &verifier, last).await;
        for _ in 0..500 {
            if pending_count(&state).await > 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let deferred = pending::list(&state.vault_ks).await.expect("list pending");
        assert_eq!(deferred.len(), 2);
        assert!(deferred.iter().all(|r| r.query.nonce == "verifier-nonce"));
    }

    /// A trusted verifier gets one fixed answer, whether nothing matched or
    /// context policy withholds the only match from it.
    #[tokio::test]
    async fn a_trusted_verifier_gets_one_answer_for_unheld_and_withheld() {
        const VERIFIER: &str = "did:web:trusted.example";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.trusted_presentation_verifiers = vec![VERIFIER.to_string()];
        let subject = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", None).await;

        // The held credential belongs to a context that will disclose only to a
        // different verifier.
        let id = crate::test_support::seed_held_credential(
            &state.vault_ks,
            HELD_VCT,
            "givenName",
            &subject,
        )
        .await;
        let mut stored = crate::vault::storage::get(&state.vault_ks, &id)
            .await
            .expect("read")
            .expect("stored");
        stored.context_id = Some("staff".into());
        crate::vault::storage::put(&state.vault_ks, &stored)
            .await
            .expect("rebind");
        crate::contexts::store_context(
            &state.contexts_ks,
            &crate::contexts::ContextRecord {
                id: "staff".into(),
                name: "Staff".into(),
                did: None,
                description: None,
                parent: None,
                base_path: "m/26'/2'/7'".into(),
                index: 7,
                created_at: affinidi_time::now(),
                updated_at: affinidi_time::now(),
                context_policy: Some(vta_sdk::context_policy::ContextPolicy {
                    trusted_verifiers: Some(
                        ["did:web:someone-else.example".to_string()]
                            .into_iter()
                            .collect(),
                    ),
                    ..vta_sdk::context_policy::ContextPolicy::unrestricted()
                }),
            },
        )
        .await
        .expect("store context");

        let verifier = super::super::ceremony::ceremony_claims(VERIFIER);
        let unheld = handle_query(&state, &verifier, query_doc(UNHELD_VCT)).await;
        let withheld = handle_query(&state, &verifier, query_doc(HELD_VCT)).await;

        assert_eq!(
            observable(&unheld),
            observable(&withheld),
            "unheld and policy-withheld must be one answer"
        );
        assert_eq!(
            body(&withheld)["payload"]["code"],
            vti_specs::credential_exchange::query::v0_1::error_codes::CONSENT_REQUIRED.code,
        );
        assert!(
            body(&withheld)["payload"].get("details").is_none(),
            "{}",
            body(&withheld)
        );
        // One that names no type is answered from the query alone.
        let mut untyped = query_doc(HELD_VCT);
        untyped.payload["dcql_query"]["credentials"][0]
            .as_object_mut()
            .expect("a credential query")
            .remove("meta");
        let untyped = handle_query(&state, &verifier, untyped).await;
        assert_eq!(
            body(&untyped)["payload"]["code"],
            vti_specs::credential_exchange::query::v0_1::error_codes::NO_MATCH.code,
            "{}",
            body(&untyped)
        );
        assert_eq!(
            pending_count(&state).await,
            0,
            "a trusted query defers nothing"
        );
    }

    // ── a credential that nobody here accepted ──

    /// The verifier, an unrelated party and an issuer that the holder knows, as
    /// the seeds of their keys.
    const VERIFIER_SEED: u8 = 51;
    const UNRELATED: u8 = 52;

    /// Deliver a task to this VTA by its front door, signed by `seed`.
    async fn deliver(
        state: &AppState,
        seed: u8,
        type_uri: &str,
        payload: Value,
    ) -> TrustTaskOutcome {
        let sender = crate::test_support::did_for_seed(seed).0;
        let mut sent = serde_json::to_value(doc(type_uri, payload)).expect("a document");
        sent["issuer"] = json!(sender);
        sent["recipient"] = json!(state.config.read().await.vta_did.clone());
        let now = vta_sdk::tt_time::now_rfc3339_secs();
        crate::test_support::sign_received_as(seed, "assertionMethod", &now, &mut sent);
        super::super::accept_from_proven_sender(
            state,
            &sender,
            &serde_json::to_vec(&sent).expect("bytes"),
            super::super::transport::TransportConfidentiality::EndToEnd,
        )
        .await
    }

    /// A state that trusts the verifier, and a holder DID it has the key of.
    async fn holder_state() -> (AppState, tempfile::TempDir, String) {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        state.config.write().await.trusted_presentation_verifiers =
            vec![crate::test_support::did_for_seed(VERIFIER_SEED).0];
        let subject = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", None).await;
        (state, dir, subject)
    }

    /// `seed`'s DID sends this VTA its own credential of the held type.
    async fn send_credential(state: &AppState, seed: u8, subject: &str) {
        let credential = minted_by(seed, subject);
        let out = deliver(
            state,
            seed,
            cx::ISSUE,
            json!({ "credential_response": { "credential": credential } }),
        )
        .await;
        assert!(out.status.is_success(), "{}", body(&out));
    }

    async fn ask(state: &AppState) -> TrustTaskOutcome {
        let query = query_doc(HELD_VCT).payload;
        deliver(state, VERIFIER_SEED, cx::QUERY, query).await
    }

    /// The issuer of each membership that was sent out.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    fn issuers_presented(state: &AppState) -> Vec<String> {
        use base64::Engine;
        crate::messaging::push::take_pushes(state)
            .iter()
            .map(|pushed| {
                let token = pushed.body["payload"]["vp_token"]["membership"]
                    .as_str()
                    .unwrap_or_else(|| panic!("one presentation: {}", pushed.body));
                let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(token.split('.').nth(1).expect("a payload"))
                    .expect("base64url");
                let claims: Value = serde_json::from_slice(&claims).expect("claims");
                claims["iss"].as_str().expect("iss").to_string()
            })
            .collect()
    }

    /// What the holder accepted answers a trusted verifier at once, whatever else
    /// arrived: of the same holder, or of another.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn a_trusted_verifier_is_shown_only_what_the_holder_accepted() {
        let (state, _dir, subject) = holder_state().await;
        let id = crate::test_support::seed_held_credential(
            &state.vault_ks,
            HELD_VCT,
            "givenName",
            &subject,
        )
        .await;
        let held = crate::vault::storage::get(&state.vault_ks, &id)
            .await
            .expect("read")
            .expect("held");
        let another = crate::test_support::did_for_seed(UNRELATED).0;
        for _ in 0..20 {
            send_credential(&state, UNRELATED, &subject).await;
            send_credential(&state, UNRELATED, &another).await;
        }
        ask(&state).await;
        assert_eq!(issuers_presented(&state), [held.issuer_did.expect("iss")]);
        assert_eq!(pending_count(&state).await, 0);
    }

    /// Where only a credential that arrived answers, the holder decides: the
    /// verifier is told so as for any query, and the operator reads who issued it.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn a_credential_that_only_arrived_is_presented_once_approved() {
        let (state, _dir, subject) = holder_state().await;
        let nothing_held = ask(&state).await;
        send_credential(&state, UNRELATED, &subject).await;
        let answered = ask(&state).await;
        until_deferred(&state).await;
        assert_eq!(observable(&answered), observable(&nothing_held));
        assert!(issuers_presented(&state).is_empty(), "nothing was shown");

        let operator = crate::operations::internal_authority::claims_everywhere("internal:test");
        let listed = handle_pending_list(&state, &operator, doc(cx::PENDING_LIST, json!({}))).await;
        let listed = body(&listed)["payload"]["pending"][0].clone();
        let issuer = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            ed25519_dalek::SigningKey::from_bytes(&[UNRELATED; 32])
                .verifying_key()
                .as_bytes(),
        );
        let purpose = listed["purpose"].as_str().expect("a purpose");
        assert!(purpose.contains("unasked"), "{purpose}");
        assert!(purpose.contains(&issuer), "{purpose}");
        assert!(purpose.ends_with("join the Acme community"), "{purpose}");

        // One that arrives meanwhile does not change what is decided.
        send_credential(&state, UNRELATED + 1, &subject).await;
        handle_pending_approve(
            &state,
            &operator,
            doc(cx::PENDING_APPROVE, json!({ "id": listed["id"] })),
        )
        .await;
        assert_eq!(issuers_presented(&state), [issuer]);
    }

    /// A query that is not well formed gets one answer, whatever is held.
    #[tokio::test]
    async fn a_malformed_query_is_answered_alike_whatever_is_held() {
        #[derive(Debug, Clone, Copy)]
        enum Held {
            Nothing,
            Deposited,
            Arrived,
            Withheld,
        }
        for trusted in [true, false] {
            let mut answers = Vec::new();
            for held in [
                Held::Nothing,
                Held::Deposited,
                Held::Arrived,
                Held::Withheld,
            ] {
                let (state, _dir, subject) = holder_state().await;
                if !trusted {
                    state.config.write().await.trusted_presentation_verifiers = Vec::new();
                }
                match held {
                    Held::Nothing => {}
                    Held::Arrived => send_credential(&state, UNRELATED, &subject).await,
                    Held::Deposited | Held::Withheld => {
                        let id = crate::test_support::seed_held_credential(
                            &state.vault_ks,
                            HELD_VCT,
                            "givenName",
                            &subject,
                        )
                        .await;
                        if matches!(held, Held::Withheld) {
                            let mut c = crate::vault::storage::get(&state.vault_ks, &id)
                                .await
                                .expect("read")
                                .expect("held");
                            c.context_id = Some("staff".into());
                            crate::vault::storage::put(&state.vault_ks, &c)
                                .await
                                .expect("bind");
                            let mut staff = crate::contexts::create_context(
                                &state.contexts_ks,
                                "staff",
                                "Staff",
                            )
                            .await
                            .expect("a context");
                            staff.context_policy = Some(vta_sdk::context_policy::ContextPolicy {
                                trusted_verifiers: Some(Default::default()),
                                ..vta_sdk::context_policy::ContextPolicy::unrestricted()
                            });
                            crate::contexts::store_context(&state.contexts_ks, &staff)
                                .await
                                .expect("a policy");
                        }
                    }
                }
                let verifier = super::super::ceremony::ceremony_claims(
                    &crate::test_support::did_for_seed(VERIFIER_SEED).0,
                );
                let mut unknown_claim = query_doc(HELD_VCT);
                unknown_claim.payload["dcql_query"]["credentials"][0]["claim_sets"] =
                    json!([["no-such-claim"]]);
                let mut twice = query_doc(HELD_VCT);
                let one = twice.payload["dcql_query"]["credentials"][0].clone();
                twice.payload["dcql_query"]["credentials"] = json!([one, one]);
                let mut seen = Vec::new();
                for query in [unknown_claim, twice] {
                    let answer = handle_query(&state, &verifier, query).await;
                    assert_eq!(body(&answer)["payload"]["code"], "malformedRequest");
                    seen.push(observable(&answer));
                }
                assert_eq!(pending_count(&state).await, 0, "{held:?}");
                answers.push(seen);
            }
            assert!(
                answers.windows(2).all(|a| a[0] == a[1]),
                "trusted {trusted}: {answers:#?}"
            );
        }
    }

    /// The text for the operator stays within the task's bound, and an issuer
    /// cannot write into it.
    #[test]
    fn the_shown_purpose_is_bounded() {
        let query: QueryBody =
            serde_json::from_value(query_doc(HELD_VCT).payload).expect("a query");
        let mut record = pending::PendingPresentation {
            id: "p".into(),
            verifier_did: "did:web:v.example".into(),
            requested: vec![RequestedCredential {
                credential_query_id: "membership".into(),
                credential_id: "c".into(),
                claims: vec![],
                arrived_from: None,
            }],
            purpose: "p".repeat(500),
            query,
            status: pending::PendingStatus::Pending,
            created_at: crate::clock::now(),
            expires_at: crate::clock::now(),
        };
        assert_eq!(shown_purpose(&record), record.purpose);
        record.requested[0].arrived_from = Some("did:example:x".into());
        assert_eq!(shown_purpose(&record).chars().count(), 500);
    }
}
