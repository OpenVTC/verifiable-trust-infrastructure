// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! The `hcp/*` tasks on the spine (feature `hcp`; task A8 of
//! `docs/05-design-notes/hcp-tasks.md`, design in `docs/05-design-notes/hcp.md`).
//!
//! The VTA is the HCP Provider and Authorization Service. The provider itself
//! is the `vta-hcp` crate, installed in `AppState.hcp` (`StubHcp` until the
//! task modules land); this module is the spine's half: it authenticates and
//! the provider decides (hcp.md §3, §4).
//!
//! # Who reaches which task
//!
//! | Task | Sender | Authority this module establishes |
//! |---|---|---|
//! | `hcp/grants/request` | the agent client, no ACL entry | none: zero-authority admission ([`is_context_client_task`], hcp.md §4.3) |
//! | `hcp/entries/query` | the agent client, no ACL entry | the per-request check ([`vta_hcp::check::verify_grant`]) on its token |
//! | the `hcp/grants/revoked` acknowledgement | the agent client, no ACL entry | none ([`is_context_client_task`]) |
//! | `hcp/entries/create` with no `accessToken` | Keyring, the admin DID | the admin role through `act_scope()`, then [`ManagementAuthority::from_enrolled_admin`] (hcp.md §4.4) |
//! | `hcp/entries/create` with an `accessToken` | a client under a grant | the per-request check |
//! | `hcp/grants/revoke`, `hcp/audit/read`, `hcp/disclosures/summary` | Keyring, the admin DID | the admin role, no `accessToken`, [`ManagementAuthority`] |
//!
//! The agent client holds no ACL entry: an entry confers authority under
//! VTI-ACL-001, and its authority is meant to be the grant and nothing else.
//! `messaging::auth::resolve_trust_task_sender` admits it through
//! [`is_context_client_task`] only after the ACL refused the sender, on a claim
//! that reaches nothing; this module reads that claim only for the proven
//! sender DID.
//!
//! # Refusals
//!
//! - `hcp/*` over REST is refused `permissionDenied`: REST carries no sender
//!   binding (hcp.md §4.2, §11 decision 5).
//! - A request with no proof never reaches a handler: every `hcp/*` request
//!   specification makes the proof REQUIRED, which the spine's
//!   specification-policy check enforces on every transport, and DIDComm and
//!   TSP bind every document to its sender by its proof first (the suite's
//!   question 53).
//! - An [`HcpError`] reaches the wire only through [`HcpError::refusal`]: a
//!   code the answered task declares goes out with the `retryable` the task
//!   declares for it (`helpers::reject_declared_as_declared`), a standard code
//!   through the standard path. Never `scope-denied` or `invalid-token`.
//! - Every refusal this module makes leaves an audit row through
//!   [`vta_hcp::events`]: the task's HCP 8.1 event with outcome `denied`. The
//!   two governance reads have no HCP 8.1 event, so theirs is the spine's own
//!   `task.refused` row. A refusal the provider makes is recorded by the
//!   provider (`HcpProvider`'s contract), never twice.
//!
//! # No token is retained
//!
//! A `hcp/grants/request` response carries a plaintext access token, and every
//! other served request carries one in `accessToken` (hcp.md §3, "Retained
//! copies"):
//!
//! - The duplicate-execution record never keeps a response that carries a
//!   token ([`response_carries_token`], read by `records_response`), so a
//!   re-delivered `hcp/grants/request` reaches its handler again
//!   ([`reissued_on_redelivery`]) and is answered with a newly minted token for
//!   the same grant (hcp.md §5.2). The record keeps the request's digest only.
//! - The idempotency cache never keys `hcp/grants/request`
//!   (`vta_sdk::retry_safety` classes it `RetrySafe`), so it never caches its
//!   response.
//! - No log quotes a payload of a task that carries a token
//!   ([`carries_token`], read by the payload-schema check).
//!
//! `hcp_token_census` (in this module's tests) holds all three, by scanning the
//! stores and the log for the token after a grant, a re-delivery, a query and
//! a create.

use chrono::Utc;
use serde_json::Value;
use sha2::Digest;
use trust_tasks_rs::{StandardCode, TrustTask, TrustTaskCode};

use vta_hcp::check::{Demand, verify_grant};
use vta_hcp::error::NotPermittedCause;
use vta_hcp::events::{self, HcpEvent, HcpEventKind};
use vta_hcp::model::NoticeId;
use vta_hcp::provider::{
    ConsentStatus, EntryAuthor, GrantRequest, GrantRequestOutcome, NoticeAnswer,
};
use vta_hcp::{
    AccessToken, HcpCtx, HcpError, ManagementAuthority, RefusalCode, RequestOrigin, Transport, Vid,
};
use vti_specs::hcp::audit::read::v0_1 as audit_read;
use vti_specs::hcp::disclosures::summary::v0_1 as disclosures_summary;
use vti_specs::hcp::entries::create::v0_1 as entries_create;
use vti_specs::hcp::entries::query::v0_1 as entries_query;
use vti_specs::hcp::grants::request::v0_1 as grants_request;
use vti_specs::hcp::grants::revoke::v0_1 as grants_revoke;

use vta_sdk::trust_tasks::{
    TASK_HCP_AUDIT_READ_0_1, TASK_HCP_DISCLOSURES_SUMMARY_0_1, TASK_HCP_ENTRIES_CREATE_0_1,
    TASK_HCP_ENTRIES_QUERY_0_1, TASK_HCP_GRANTS_REQUEST_0_1, TASK_HCP_GRANTS_REVOKE_0_1,
    TASK_HCP_GRANTS_REVOKED_0_1,
};

use crate::auth::AuthClaims;
use crate::server::AppState;

use super::helpers::{
    TrustTaskOutcome, not_implemented_yet, parse_payload, reject_declared_as_declared,
    reject_with_code, silence, success_response,
};

/// The bare request Type URI of `type_uri` (no `#request`).
fn bare(type_uri: &str) -> &str {
    type_uri.strip_suffix("#request").unwrap_or(type_uri)
}

/// The tasks the agent client sends this VTA with **no ACL entry**: dispatched on
/// a zero-authority claim when the ACL refuses the sender
/// (`messaging::auth::resolve_trust_task_sender`, hcp.md §4.3, §11 decision 6).
///
/// `hcp/grants/request` (authority: the person's decision on the held request),
/// `hcp/entries/query` (authority: the grant token) and the acknowledgement of
/// a `hcp/grants/revoked` notice (§8). Never `PUBLIC_URIS`: these mutate and
/// require a proof. `hcp/entries/create` is not here: in V0 a create comes from
/// Keyring, which holds an ACL entry.
pub(crate) fn is_context_client_task(type_uri: &str) -> bool {
    let uri = bare(type_uri);
    uri == TASK_HCP_GRANTS_REQUEST_0_1 || uri == TASK_HCP_ENTRIES_QUERY_0_1 || is_notice_answer(uri)
}

/// Whether `type_uri` is a client's acknowledgement of a `hcp/grants/revoked`
/// notice: its `#response`. The spine dispatches it rather than dropping it as
/// a reply nobody waits on (a notice is retried for up to 24 hours, long after
/// any waiter).
pub(crate) fn is_notice_answer(type_uri: &str) -> bool {
    type_uri.strip_suffix("#response") == Some(TASK_HCP_GRANTS_REVOKED_0_1)
}

/// Whether a request or response of `type_uri` carries an access token: every
/// served `hcp/*` request but `hcp/grants/request` has an `accessToken` member,
/// and `hcp/grants/request`'s response carries the minted one. Its payload is
/// never quoted in a log.
pub(crate) fn carries_token(type_uri: &str) -> bool {
    let uri = type_uri.split('#').next().unwrap_or(type_uri);
    [
        TASK_HCP_GRANTS_REQUEST_0_1,
        TASK_HCP_GRANTS_REVOKE_0_1,
        TASK_HCP_ENTRIES_QUERY_0_1,
        TASK_HCP_ENTRIES_CREATE_0_1,
        TASK_HCP_AUDIT_READ_0_1,
        TASK_HCP_DISCLOSURES_SUMMARY_0_1,
    ]
    .contains(&uri)
}

/// Whether a successful response to `type_uri` carries a plaintext access token,
/// and so is never kept in the duplicate-execution record (hcp.md §3, "Retained
/// copies"). The `response_record_census` holds every dispatched response with a
/// token member to `records_response`; `hcp_token_census` holds this one by
/// value.
pub(crate) fn response_carries_token(type_uri: &str) -> bool {
    type_uri.split('#').next() == Some(TASK_HCP_GRANTS_REQUEST_0_1)
}

/// Whether a duplicate of an answered `type_uri` reaches its handler again
/// rather than being absorbed. Its response was never recorded
/// ([`response_carries_token`]), and the protocol answers a re-delivered copy
/// with a newly minted token for the same grant (hcp.md §5.2, "A re-delivered
/// copy with the same `id`"): the provider keys the request by (`threadId`,
/// `issuer`), so the copy reads as a resubmission within the hour.
pub(crate) fn reissued_on_redelivery(type_uri: &str) -> bool {
    response_carries_token(type_uri)
}

/// The HCP 8.1 event a refusal of `type_uri` is recorded under, or `None` for
/// the two governance reads, which have none.
fn event_kind(type_uri: &str) -> Option<HcpEventKind> {
    match bare(type_uri) {
        u if u == TASK_HCP_GRANTS_REQUEST_0_1 => Some(HcpEventKind::GrantIssued),
        u if u == TASK_HCP_ENTRIES_QUERY_0_1 => Some(HcpEventKind::ContextRead),
        u if u == TASK_HCP_ENTRIES_CREATE_0_1 => Some(HcpEventKind::ContextCreated),
        u if u == TASK_HCP_GRANTS_REVOKE_0_1 => Some(HcpEventKind::GrantRevoked),
        _ => None,
    }
}

/// What the spine proved about `doc`: the transport-authenticated sender
/// (`auth.did`), the issuer only when its proof verified (`dispatch_claimed`
/// refuses a proof that does not verify, or verifies as anyone but the issuer,
/// and an issuer that is not the sender), the transport and the ids.
fn origin_of(auth: &AuthClaims, doc: &TrustTask<Value>) -> RequestOrigin {
    let transport = match super::transport::binding() {
        Some("tsp") => Transport::Tsp,
        Some("didcomm") => Transport::Didcomm,
        // REST, or a path that recorded no binding: no sender binding either way.
        _ => Transport::Rest,
    };
    let proven_issuer = doc
        .proof
        .as_ref()
        .and(doc.issuer.as_deref())
        .map(|i| Vid::new(i.split('#').next().unwrap_or(i)));
    RequestOrigin::new(
        Vid::new(auth.did.clone()),
        proven_issuer,
        transport,
        doc.id.clone(),
        doc.thread_id.clone(),
    )
}

fn ctx<'a>(state: &'a AppState, origin: &'a RequestOrigin) -> HcpCtx<'a> {
    HcpCtx::new(
        &state.hcp.stores,
        &state.audit_sink,
        &*state.hcp.keys,
        &state.hcp.policy,
        origin,
        Utc::now(),
    )
}

/// `err` on the wire, answering `doc`: through [`HcpError::refusal`], a declared
/// code with its declared `retryable`, a standard code through the standard
/// path. Records nothing (the provider recorded its own refusal; this module's
/// own go through [`refuse`]).
fn to_wire(doc: &TrustTask<Value>, err: &HcpError) -> TrustTaskOutcome {
    if let HcpError::Internal(cause) = err {
        // The cause is for the log only; it names a store or encoding fault,
        // never a token.
        tracing::error!(type_uri = %doc.type_uri, cause, "hcp task failed");
    }
    let refusal = err.refusal(bare(&doc.type_uri.for_routing().to_string()));
    match refusal.code() {
        RefusalCode::Declared(code) => reject_declared_as_declared(doc, code, refusal.message()),
        RefusalCode::Standard(code) => {
            reject_with_code(doc, TrustTaskCode::Standard(code), refusal.message(), None)
        }
        // `RefusalCode` is non-exhaustive: a code this build does not know is
        // not sent.
        _ => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::InternalError),
            "internal error",
            None,
        ),
    }
}

/// Refuse `doc` with `err`, recording the refusal first: the task's HCP 8.1
/// event with outcome `denied` (a wrong-VID token also logs
/// `security_alert = true`), or the spine's `task.refused` row for a task with
/// no HCP event. Best effort: a refusal is never turned into another answer by
/// a failed audit write, and the failure is itself reported.
async fn refuse(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    err: HcpError,
) -> TrustTaskOutcome {
    let type_uri = doc.type_uri.for_routing().to_string();
    match event_kind(&type_uri) {
        Some(kind) => {
            let ev = HcpEvent::denied(kind, &err).with_client(ctx.origin().sender());
            events::record_best_effort(ctx, &ev).await;
        }
        None => {
            let refusal = err.refusal(bare(&type_uri));
            let outcome = format!("denied:{}", refusal.trust_task_code());
            let cause = format!("{err:?}");
            vta_audit::record_with_detail_best_effort(
                &state.audit_sink,
                "task.refused",
                ctx.origin().sender().as_str(),
                Some(bare(&type_uri)),
                &outcome,
                Some(ctx.origin().transport().as_str()),
                None,
                Some(&cause),
            )
            .await;
        }
    }
    to_wire(doc, &err)
}

/// `hcp/*` over REST is refused (hcp.md §4.2, §11 decision 5): REST carries no
/// sender binding, so neither a token's binding nor the Management Client's
/// identity can be checked.
async fn refuse_unbound(
    state: &AppState,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
) -> Option<TrustTaskOutcome> {
    match ctx.origin().transport() {
        Transport::Tsp | Transport::Didcomm => None,
        _ => Some(
            refuse(
                state,
                ctx,
                doc,
                HcpError::NotPermitted(NotPermittedCause::UnboundTransport),
            )
            .await,
        ),
    }
}

/// The person's Management Client (hcp.md §4.4, §11 decision 7): the ACL admin
/// role through `act_scope()` (an admin whose act scope is unrestricted), and
/// then the sender, the proven issuer and that admin DID are one identifier.
/// Any other caller is `permissionDenied`.
fn management_authority(
    auth: &AuthClaims,
    origin: &RequestOrigin,
) -> Result<ManagementAuthority, HcpError> {
    if !auth.is_super_admin() {
        return Err(HcpError::NotPermitted(
            NotPermittedCause::NotManagementClient,
        ));
    }
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(auth.did.clone()))
}

/// Hex SHA-256 of the payload's canonical JSON (RFC 8785): the hold's identity
/// check and the task-consent binding.
fn payload_digest(payload: &Value) -> Result<String, HcpError> {
    let canonical = serde_json_canonicalizer::to_vec(payload)
        .map_err(|e| HcpError::Internal(format!("payload canonicalisation: {e}")))?;
    Ok(hex::encode(sha2::Sha256::digest(&canonical)))
}

/// Where the person's decision on this request's hold stands.
///
/// **The A3 seam.** The task-consent hold (hcp.md §5.2) reads the pending
/// `task-consent/request` bound to (`threadId`, `issuer`) and the payload digest
/// here, and the consent producer raises one for a newly held request
/// (`GrantRequestOutcome::Held { ask: Some(..) }`, below). Until then nothing is
/// ever raised, and `StubHcp` approves a first submission at once.
async fn consent_status(
    _state: &AppState,
    _origin: &RequestOrigin,
    _payload_digest: &str,
) -> ConsentStatus {
    ConsentStatus::NotRaised
}

/// `hcp/grants/request/0.1` (HCP 6.1): from the agent client, on a
/// zero-authority claim. The provider holds a first submission, answers a
/// resubmission from the person's decision, and within the hour after approval
/// mints a new token for the same grant.
pub(super) async fn handle_grants_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_request::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let digest = match payload_digest(&doc.payload) {
        Ok(d) => d,
        Err(e) => return to_wire(&doc, &e),
    };
    let consent = consent_status(state, &origin, &digest).await;
    let request = GrantRequest {
        payload: &payload,
        payload_digest: &digest,
        consent,
    };
    match state.hcp.provider.request_grant(&ctx, request).await {
        // The one place the plaintext token is copied out (`IssuedGrant::
        // into_response`); the response goes to the sender and nowhere else.
        Ok(GrantRequestOutcome::Issued(issued)) => match issued.into_response() {
            Ok(response) => success_response(&doc, response),
            Err(e) => to_wire(&doc, &e),
        },
        // The A3 seam: a held request answers `trust-task-next-step` with
        // `continuation: resubmit` and `hint.retryAfter`, never an error
        // (hcp.md §5.2, §11 decision 4), and a newly raised hold pushes its
        // `task-consent/request`. `StubHcp` never holds.
        Ok(GrantRequestOutcome::Held { .. }) => not_implemented_yet(
            doc,
            "a held hcp/grants/request is answered by the task-consent hold (A3)",
        ),
        Ok(_) => to_wire(
            &doc,
            &HcpError::Internal("unknown grant request outcome".into()),
        ),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/query/0.1` (HCP 5.2.1): from the agent client, on a
/// zero-authority claim. Its authority is the per-request check on its token.
pub(super) async fn handle_entries_query(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_query::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let token = AccessToken::presented(&payload.access_token);
    let categories = payload
        .categories
        .as_ref()
        .map(|cs| cs.iter().map(|c| c.to_string()).collect());
    let demand = Demand::read(categories, payload.purpose.0.clone());
    let grant = match verify_grant(&ctx, &token, &demand).await {
        Ok(g) => g,
        Err(e) => return refuse(state, &ctx, &doc, e).await,
    };
    match state
        .hcp
        .provider
        .query_entries(&ctx, &grant, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/entries/create/0.1` (HCP 5.2.2). With no `accessToken`, the person's own
/// write through the Management Client (hcp.md §4.4; the suite's question 56):
/// the admin role and the enrolled admin DID. With one, a client's write under
/// its grant, through the per-request check on every category it writes.
pub(super) async fn handle_entries_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: entries_create::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    let author = match payload.access_token.as_ref() {
        None => match management_authority(auth, &origin) {
            Ok(by) => EntryAuthor::Person(by),
            Err(e) => return refuse(state, &ctx, &doc, e).await,
        },
        Some(presented) => {
            let token = AccessToken::presented(presented);
            let mut verified = None;
            for category in &payload.classification.categories {
                match verify_grant(&ctx, &token, &Demand::write(category.to_string())).await {
                    Ok(g) => verified = verified.or(Some(g)),
                    Err(e) => return refuse(state, &ctx, &doc, e).await,
                }
            }
            match verified {
                Some(g) => EntryAuthor::Grant(Box::new(g)),
                None => {
                    return to_wire(
                        &doc,
                        &HcpError::Malformed("an entry names at least one category"),
                    );
                }
            }
        }
    };
    match state.hcp.provider.create_entry(&ctx, author, payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// The governance tasks' common gate (hcp.md §4.4): the Management Client, with
/// no `accessToken` (a Context Client's token is refused whatever it names:
/// `hcp/grants/revoke`, "Authorization").
async fn governance(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &HcpCtx<'_>,
    doc: &TrustTask<Value>,
    carries_token: bool,
) -> Result<ManagementAuthority, TrustTaskOutcome> {
    if let Some(out) = refuse_unbound(state, ctx, doc).await {
        return Err(out);
    }
    let by = match management_authority(auth, ctx.origin()) {
        Ok(by) => by,
        Err(e) => return Err(refuse(state, ctx, doc, e).await),
    };
    if carries_token {
        return Err(refuse(
            state,
            ctx,
            doc,
            HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance),
        )
        .await);
    }
    Ok(by)
}

/// `hcp/grants/revoke/0.1` (HCP 6.2): the Management Client revokes a grant.
/// Takes effect at once; the notice it may owe is A5's to send.
pub(super) async fn handle_grants_revoke(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: grants_revoke::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    let by = match governance(state, auth, &ctx, &doc, payload.access_token.is_some()).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.revoke_grant(&ctx, &by, &payload).await {
        Ok(outcome) => {
            // The A5 seam: `outcome.notice` is the `hcp/grants/revoked` notice
            // to push through `push_trust_task`, a fresh document per attempt
            // under one `noticeId` (hcp.md §8). `StubHcp` owes none.
            if let Some(plan) = &outcome.notice {
                tracing::warn!(
                    notice = %plan.notice_id,
                    "an hcp revocation notice is owed and not yet sent (A5)"
                );
            }
            match grants_revoke::Response::builder().try_into() {
                Ok(response) => {
                    let response: grants_revoke::Response = response;
                    success_response(&doc, response)
                }
                Err(e) => to_wire(&doc, &HcpError::Internal(format!("revoke response: {e}"))),
            }
        }
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/audit/read/0.1` (HCP 8.1): the Management Client reads the HCP audit log.
pub(super) async fn handle_audit_read(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: audit_read::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    let by = match governance(state, auth, &ctx, &doc, payload.access_token.is_some()).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state.hcp.provider.read_audit(&ctx, &by, &payload).await {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// `hcp/disclosures/summary/0.1` (HCP 6.2.4): the Management Client reads what
/// each client received, with each one's notice state.
pub(super) async fn handle_disclosures_summary(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: disclosures_summary::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let ctx = ctx(state, &origin);
    let by = match governance(state, auth, &ctx, &doc, payload.access_token.is_some()).await {
        Ok(by) => by,
        Err(out) => return out,
    };
    match state
        .hcp
        .provider
        .disclosures_summary(&ctx, &by, &payload)
        .await
    {
        Ok(response) => success_response(&doc, response),
        Err(e) => to_wire(&doc, &e),
    }
}

/// A client's acknowledgement of a `hcp/grants/revoked` notice (the empty
/// `#response`, hcp.md §8): from the agent client, on a zero-authority claim.
/// Delivered to the provider, which records `revocation.notified` once and stops
/// the retries. Answered with nothing: it is itself an answer.
///
/// The notice is named by the acknowledgement's `threadId`: every attempt at one
/// notice carries the same `threadId`, which A5 sets to the notice's
/// `noticeId`. A client's non-retryable error to a notice (which abandons
/// delivery) arrives as a `trust-task-error` and is A5's to route.
pub(super) async fn handle_notice_answer(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, &doc);
    if !matches!(origin.transport(), Transport::Tsp | Transport::Didcomm) {
        return silence();
    }
    let Some(thread) = doc.thread_id.as_deref() else {
        tracing::info!(id = %doc.id, "hcp notice acknowledgement with no threadId — dropped");
        return silence();
    };
    let ctx = ctx(state, &origin);
    if let Err(e) = state
        .hcp
        .provider
        .notice_answered(&ctx, &NoticeId::new(thread), NoticeAnswer::Acknowledged)
        .await
    {
        tracing::warn!(error = %e, "hcp notice acknowledgement not recorded");
    }
    silence()
}

#[cfg(all(test, any(feature = "didcomm", feature = "tsp")))]
#[path = "hcp_tests.rs"]
mod tests;
