// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! A one-scan start for a site's grant request: `hcp/grants/fetch-request/0.1`
//! and `hcp/grants/issued/0.1` (dtgwg-trust-tasks-tf #1502, the suite's
//! questions 77 and 78; hcp.md §5.3).
//!
//! A site shows a code naming itself (`sitePeerDid`) and an offer
//! (`requestId`). The person scans it with their Management Client, which asks
//! this VTA to fetch the site's request (**leg A**). The VTA asks the site
//! (**leg B**) over the transports the site's DID document advertises — TSP,
//! then DIDComm, then REST, through [`crate::operations::outbound::Outbound`]
//! with its finite timeouts and endpoint policy, never a URL the payload
//! names — verifies the site's answer and the request inside it over the
//! documents as received, and holds the request exactly as an
//! `hcp/grants/request` the site sent: its `issuer` is the site, it is put to
//! the person through the Management Client, and every rule of the hold
//! applies. Leg A is answered with the held request's `threadId`.
//!
//! The site did not send the request and is not polling, so once the person
//! approves, the grant is pushed to it with `hcp/grants/issued` through the
//! push engine ([`crate::messaging::push::push_trust_task_until_answered`]),
//! one push per grant, every attempt a fresh document carrying a fresh
//! response with a newly minted token, for at most the hour after approval.
//! The site may still collect the grant by resubmitting on the request's
//! thread. The Management Client never receives the token.
//!
//! Invariants, and where each is held:
//!
//! | Invariant | Held in |
//! |---|---|
//! | Only the Management Client in effect asks (a candidate where none is, refused `managementClientNotConfigured`); every other issuer is `permissionDenied` | [`fetch_authority`] |
//! | Leg B goes only to the DID the code named, over what its DID document advertises | [`ask_site`] |
//! | Nothing the site returned is held unless the answer and the request inside it verify as the site's, over the bytes received | [`verify_answer`], [`verify_fetched`] |
//! | A fetched request is held once: a `threadId` already held is `invalidRequest` | [`hold_fetched`] |
//! | The grant is pushed once per approval, by compare-and-set on the fetched record; each attempt mints a fresh token | [`deliver`], [`reissue`] |
//! | No token is kept once a push ends | [`redact`], through `PushReissuer::redact_settled` |

use std::time::Duration;

use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;

use vta_hcp::error::NotPermittedCause;
use vta_hcp::model::{FetchedDelivery, FetchedRequest, GrantId, HoldKey};
use vta_hcp::provider::{ConsentStatus, GrantRequest, GrantRequestOutcome};
use vta_hcp::{HcpError, ManagementAuthority, RequestOrigin, Transport, Vid};
// Leg A is served at 0.1 and 0.2, whose payloads differ only in
// `sitePeerDid`'s bound (2,048 and 4,096 characters, checked by the spine
// against the version asked); leg B is sent at 0.1, which every site serves
// and whose payload carries no DID.
use vti_specs::hcp::grants::fetch_request::v0_2 as fetch_request;
use vti_specs::hcp::grants::request::v0_3 as grants_request;

use vta_sdk::trust_tasks::{
    TASK_HCP_GRANTS_FETCH_REQUEST_0_1, TASK_HCP_GRANTS_ISSUED_0_1, TASK_HCP_GRANTS_REQUEST_0_1,
    TASK_HCP_GRANTS_REQUEST_0_2, TASK_HCP_GRANTS_REQUEST_0_3,
};

use crate::auth::AuthClaims;
use crate::server::AppState;

use super::super::helpers::{TrustTaskOutcome, parse_payload, silence, success_response};
use super::{
    bare, consent_status, ctx, live_policy, management_candidates, origin_of, payload_digest,
    raise_consent, refuse, refuse_unbound, resolve_management_client, to_wire,
};

/// The provider's bound on leg B: how long the Management Client's ask waits
/// for the site, over every transport tried, before it is `notFetched`.
pub(crate) const FETCH_BOUND: Duration = Duration::from_secs(30);

/// The `hcp/grants/request` versions a fetched request may be signed at: the
/// ones this VTA serves.
const SERVED_REQUEST_VERSIONS: [&str; 3] = [
    TASK_HCP_GRANTS_REQUEST_0_1,
    TASK_HCP_GRANTS_REQUEST_0_2,
    TASK_HCP_GRANTS_REQUEST_0_3,
];

fn base_did(did: &str) -> &str {
    did.split('#').next().unwrap_or(did)
}

/// `hcp/grants/fetch-request/0.1` and `0.2`, leg A: the Management Client asks for the
/// site's request; answered with the held request's `threadId` once leg B has
/// ended and the request is held, or with an error.
pub(in crate::trust_tasks) async fn handle_grants_fetch_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: fetch_request::Payload = match parse_payload(&doc) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let origin = origin_of(auth, &doc);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    if let Some(out) = refuse_unbound(state, &ctx, &doc).await {
        return out;
    }
    // Leg A names the site; leg B (the site as recipient) does not, and is
    // never served here: this VTA is the provider, not a site.
    let Some(site) = payload.site_peer_did.as_ref().map(|d| d.to_string()) else {
        return refuse(
            state,
            &ctx,
            &doc,
            HcpError::Malformed("a fetch from the Management Client names the site: sitePeerDid"),
        )
        .await;
    };
    if let Err(e) = fetch_authority(state, auth, &origin).await {
        return refuse(state, &ctx, &doc, e).await;
    }
    let request_id = payload.request_id.to_string();
    match fetch_and_hold(state, auth, &origin, base_did(&site), &request_id).await {
        Ok(thread) => success_response(&doc, json!({ "requestThreadId": thread })),
        // The provider recorded its own refusal of the held request.
        Err(Refused::Recorded(e)) => to_wire(&doc, &e),
        Err(Refused::Spine(e)) => refuse(state, &ctx, &doc, e).await,
    }
}

/// Who may ask for a fetch (the suite's `hcp/grants/fetch-request`,
/// Authorization): an admin unrestricted in scope who is, proven and as the
/// sender, a key on the Management Client list in effect. With none in effect, a candidate
/// asking is told `managementClientNotConfigured` (`ambiguous`: several and
/// none named); anyone else is `permissionDenied`.
async fn fetch_authority(
    state: &AppState,
    auth: &AuthClaims,
    origin: &RequestOrigin,
) -> Result<(), HcpError> {
    let denied = || HcpError::NotPermitted(NotPermittedCause::NotManagementClient);
    if !auth.is_super_admin() {
        return Err(denied());
    }
    let resolution = resolve_management_client(state).await?;
    vta_hcp::management_client::drop_stale(&state.hcp.stores, &resolution).await;
    match resolution.enrolled() {
        // Any key on the list may ask (the suite's
        // `hcp/management-client/set`, Definitions).
        Ok(e) => ManagementAuthority::from_listed_key(origin, &e.listed, &e.person).map(|_| ()),
        Err(HcpError::ManagementClientNotConfigured { ambiguous }) => {
            let Some(issuer) = origin.proven_issuer() else {
                return Err(denied());
            };
            if issuer == origin.sender() && management_candidates(state).await?.contains(issuer) {
                Err(HcpError::ManagementClientNotConfigured { ambiguous })
            } else {
                Err(denied())
            }
        }
        Err(e) => Err(e),
    }
}

/// A refusal of leg A: one the provider already recorded (its refusal of the
/// held request), or one this module records.
enum Refused {
    Recorded(HcpError),
    Spine(HcpError),
}

impl From<HcpError> for Refused {
    fn from(e: HcpError) -> Self {
        Self::Spine(e)
    }
}

/// Leg B, then the hold: the held request's `threadId`.
async fn fetch_and_hold(
    state: &AppState,
    auth: &AuthClaims,
    asked: &RequestOrigin,
    site: &str,
    request_id: &str,
) -> Result<String, Refused> {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .ok_or(HcpError::SubjectUnavailable)?;
    let mut leg_b = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": TASK_HCP_GRANTS_FETCH_REQUEST_0_1,
        "issuer": vta_did,
        "recipient": site,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        // Fresh per leg (the spec's Correlation).
        "threadId": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "payload": { "requestId": request_id },
    });
    if !super::super::sign_outbound_request(state, &mut leg_b).await {
        return Err(HcpError::Internal("leg B could not be signed".into()).into());
    }
    let answer = match ask_site(state, auth, site, leg_b).await {
        Ok(a) => a,
        Err(why) => {
            // One answer for every cause (the code's meaning); the cause is
            // for the operator. It names a transport or the site, never the
            // offer.
            tracing::info!(site, cause = %why, "a site's grant request was not fetched");
            return Err(HcpError::NotFetched.into());
        }
    };
    let fetched = verify_answer(state, site, &vta_did, &answer).await?;
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        tracing::info!(site, error = %e, "a fetched grant request was not held");
        return Err(HcpError::NotPermitted(NotPermittedCause::NotManagementClient).into());
    }
    hold_fetched(state, asked, site, fetched).await
}

/// A fetched request, verified, with the served version it was signed at.
struct Fetched {
    doc: TrustTask<Value>,
    version: &'static str,
}

/// Send leg B to `site` and return its answer as received: the transports its
/// DID document advertises, TSP before DIDComm before REST
/// ([`crate::operations::outbound::Outbound`]: the REST endpoint held to this
/// VTA's endpoint policy, every transport with a finite timeout), within
/// [`FETCH_BOUND`] overall. The answer's proof is checked by the caller,
/// over the document as received.
async fn ask_site(
    state: &AppState,
    auth: &AuthClaims,
    site: &str,
    leg_b: Value,
) -> Result<Value, String> {
    #[cfg(test)]
    if let Some(answer) = test_seam::answer(site, &leg_b) {
        return answer;
    }
    let Some(resolver) = state.did_resolver.as_ref() else {
        return Err("this VTA has no DID resolver".into());
    };
    let out = crate::operations::outbound::Outbound::from_app_state(state, resolver, auth);
    match tokio::time::timeout(
        FETCH_BOUND,
        out.send(
            site,
            leg_b,
            // Verified below over the answer as received, so a key-retrieval
            // failure and a bad proof can be told apart.
            crate::operations::outbound::ReplyTrust::TransportAuthenticated,
        ),
    )
    .await
    {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("no answer within {}s", FETCH_BOUND.as_secs())),
    }
}

/// Holding the fetched request, steps 1 and 2 (the leg B response): its
/// `proof` verifies as `site`'s over the answer as received, it is this task's
/// response, and its payload is the site's answer (`request`).
async fn verify_answer(
    state: &AppState,
    site: &str,
    vta_did: &str,
    answer: &Value,
) -> Result<Fetched, Refused> {
    let invalid = |why| Refused::Spine(HcpError::FetchedRequestInvalid(why));
    let ty = answer
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if ty.starts_with("https://trusttasks.org/spec/trust-task-error/") {
        // The site refused: no request under the id, expired, or handed over.
        let code = answer
            .pointer("/payload/code")
            .and_then(Value::as_str)
            .unwrap_or_default();
        tracing::info!(site, code, "the site refused to hand over a grant request");
        return Err(HcpError::NotFetched.into());
    }
    if ty != format!("{TASK_HCP_GRANTS_FETCH_REQUEST_0_1}#response") {
        return Err(invalid("the site's answer is not a fetch-request response"));
    }
    proven_by(state, answer, site, "the site's answer").await?;
    if answer.get("issuer").and_then(Value::as_str).map(base_did) != Some(site) {
        return Err(invalid("the site's answer is issued by another DID"));
    }
    let payload = answer.get("payload").cloned().unwrap_or(Value::Null);
    let schema = vti_specs::schema_index::schema_for(&format!(
        "{TASK_HCP_GRANTS_FETCH_REQUEST_0_1}#response"
    ))
    .ok_or(HcpError::Internal("fetch-request is not pinned".into()))?;
    if vta_sdk::schema_cache::check(schema, &payload).is_err() {
        return Err(invalid(
            "the site's answer does not match the response schema",
        ));
    }
    let Some(request) = payload.get("request") else {
        // `requestThreadId` is the provider's answer to leg A, not a site's.
        return Err(invalid("the site's answer carries no request"));
    };
    verify_fetched(state, site, vta_did, request).await
}

/// Holding the fetched request, steps 2 and 3 (the request inside the
/// answer), over the document as received: an `hcp/grants/request` version
/// this VTA serves, addressed to it, issued and proven by `site`, inside the
/// acceptance window, its payload valid against that version's schema.
async fn verify_fetched(
    state: &AppState,
    site: &str,
    vta_did: &str,
    request: &Value,
) -> Result<Fetched, Refused> {
    let invalid = |why| Refused::Spine(HcpError::FetchedRequestInvalid(why));
    let ty = request
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Some(version) = SERVED_REQUEST_VERSIONS
        .iter()
        .copied()
        .find(|v| bare(ty) == *v)
    else {
        return Err(invalid(
            "not an hcp/grants/request version this provider serves",
        ));
    };
    if request
        .get("recipient")
        .and_then(Value::as_str)
        .map(base_did)
        != Some(base_did(vta_did))
    {
        return Err(invalid("the request is not addressed to this provider"));
    }
    if request.get("issuer").and_then(Value::as_str).map(base_did) != Some(site) {
        return Err(invalid(
            "the request's issuer is not the site that answered",
        ));
    }
    proven_by(state, request, site, "the fetched request").await?;
    let doc: TrustTask<Value> = serde_json::from_value(request.clone())
        .map_err(|_| invalid("the request is not a Trust Task document"))?;
    let now = affinidi_time::now();
    let window = vti_common::trust_task::acceptance::VTI_ACCEPTANCE_WINDOW;
    // Judged as instants, as the spine's acceptance window is.
    let Some(issued_at) = doc.issued_at.as_ref().map(|t| t.system_time()) else {
        return Err(invalid("the request states no issuedAt"));
    };
    // A clock past what `SystemTime` holds refuses (fail closed).
    let future = now
        .checked_add(window.clock_skew)
        .is_none_or(|latest| issued_at > latest);
    if future || window.refuses(issued_at, now) {
        return Err(invalid("the request is outside the acceptance window"));
    }
    if doc
        .expires_at
        .as_ref()
        .is_some_and(|e| e.system_time() <= now)
    {
        return Err(invalid("the request has expired"));
    }
    if doc.thread_id.as_deref().is_none_or(str::is_empty) {
        return Err(invalid("the request carries no threadId"));
    }
    let schema = vti_specs::schema_index::schema_for(version).ok_or(HcpError::Internal(
        "hcp/grants/request is not pinned".into(),
    ))?;
    if vta_sdk::schema_cache::check(schema, &doc.payload).is_err() {
        return Err(invalid("the request's payload does not match its schema"));
    }
    Ok(Fetched { doc, version })
}

/// `document`'s proof verifies, over the document as received, as made by a
/// verification method of `site`. A key that cannot be retrieved is not a bad
/// proof: that is `notFetched` (retryable), anything else `invalidRequest`.
async fn proven_by(
    state: &AppState,
    document: &Value,
    site: &str,
    what: &'static str,
) -> Result<(), Refused> {
    let resolver = state.trust_task_vm_resolver();
    match vti_common::auth::verify_trust_task_issuer(document, &resolver).await {
        Ok(signer) if base_did(&signer) == site => Ok(()),
        Ok(_) => Err(HcpError::FetchedRequestInvalid("signed by another DID").into()),
        Err(vti_common::auth::DiProofError::ResolverFailed(e)) => {
            tracing::info!(site, what, error = %e, "the site's key could not be retrieved");
            Err(HcpError::NotFetched.into())
        }
        Err(e) => {
            tracing::info!(site, what, error = %e, "a fetched document's proof does not verify");
            Err(HcpError::FetchedRequestInvalid("its proof does not verify").into())
        }
    }
}

/// Hold the fetched request exactly as an `hcp/grants/request` received from
/// `site`: the provider holds it, and it is put to the person through the
/// Management Client ([`raise_consent`]). Its record (`FetchedRequest`) is
/// written first, so the approval always finds it; a hold that fails leaves
/// it to be swept.
async fn hold_fetched(
    state: &AppState,
    asked: &RequestOrigin,
    site: &str,
    fetched: Fetched,
) -> Result<String, Refused> {
    let doc = fetched.doc;
    let thread = doc.thread_id.clone().unwrap_or_default();
    // The thread keys the hold (`hold:<threadId>\0<issuer>`): NUL or another
    // control character in it would move a key segment boundary.
    if !vta_hcp::model::is_key_segment(&thread) {
        return Err(
            HcpError::FetchedRequestInvalid("its threadId holds a control character").into(),
        );
    }
    let stores = &state.hcp.stores;
    // "Its threadId is fresh": a request already held, from the site or
    // anyone, is never put to the person twice.
    if !stores.holds_on_thread(&thread).await?.is_empty() {
        return Err(HcpError::FetchedRequestInvalid("its threadId is already held").into());
    }
    let payload: grants_request::Payload = serde_json::from_value(doc.payload.clone())
        .map_err(|_| HcpError::FetchedRequestInvalid("its payload does not read"))?;
    let digest = payload_digest(&doc.payload)?;
    let site_vid = Vid::new(site);
    let origin = RequestOrigin::new(
        site_vid.clone(),
        Some(site_vid.clone()),
        asked.transport(),
        doc.id.clone(),
        Some(thread.clone()),
    );
    let key = HoldKey {
        thread_id: thread.clone(),
        issuer: site_vid,
    };
    let asked_by = asked
        .proven_issuer()
        .cloned()
        .unwrap_or_else(|| asked.sender().clone());
    stores
        .put_fetched(&FetchedRequest::new(
            key.clone(),
            fetched.version,
            asked_by,
            std::time::SystemTime::now(),
        ))
        .await?;
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let outcome = state
        .hcp
        .provider
        .request_grant(
            &ctx,
            GrantRequest {
                payload: &payload,
                payload_digest: &digest,
                consent: ConsentStatus::NotRaised,
            },
        )
        .await;
    let held = match outcome {
        Ok(GrantRequestOutcome::Held { ask, .. }) => match ask {
            Some(ask) => raise_consent(state, &origin, &digest, &ask)
                .await
                .map_err(Refused::Spine),
            None => Ok(()),
        },
        Ok(_) => Err(Refused::Spine(HcpError::Internal(
            "a fetched request was answered without a hold".into(),
        ))),
        // A payload the provider will not hold is not a request it can hold.
        Err(HcpError::Malformed(_)) => Err(Refused::Recorded(HcpError::FetchedRequestInvalid(
            "the provider refused its payload",
        ))),
        Err(e) => Err(Refused::Recorded(e)),
    };
    if let Err(e) = held {
        if let Err(r) = stores.remove_fetched(&key).await {
            tracing::warn!(error = %r, "a fetched request's record not removed");
        }
        return Err(e);
    }
    Ok(thread)
}

// ---- the grant's push (`hcp/grants/issued`) ---------------------------------

/// The person decided a held request (`consent_decided`): for a fetched one,
/// an approval issues the grant and pushes it; a decline ends it, and nothing
/// is pushed.
pub(crate) async fn decided(state: &AppState, key: &HoldKey, approved: bool) {
    let Ok(Some(read)) = state.hcp.stores.fetched_for_update(key).await else {
        return;
    };
    if !approved {
        let mut ended = read.record.clone();
        ended.delivery = FetchedDelivery::Ended;
        let _ = state.hcp.stores.replace_fetched(&read, &ended).await;
        return;
    }
    if matches!(read.record.delivery, FetchedDelivery::Awaiting) {
        deliver(state, read).await;
    }
}

/// Every fetched request whose grant is owed and that no push carries: issued
/// and pushed now (an approval whose push could not be queued, a persistence
/// election that closed), or pushed again on its thread (the first attempt
/// was never queued), until the hour after approval ends. Run on the push
/// engine's sweep, through the same engine, which stays the one retry owner.
pub(crate) async fn deliver_due(state: &AppState) {
    let in_flight =
        match vti_common::trust_task_push::unsettled_threads(&state.trust_task_pushes_ks).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(error = %e, "push records not read; fetched grants not delivered");
                return;
            }
        };
    let rows = match state.hcp.stores.fetched_requests().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "fetched requests not read");
            return;
        }
    };
    // A push whose own first attempt may still be queueing is never doubled
    // (as for a revocation notice).
    let settle = vta_hcp::policy::NOTICE_REQUEUE_AFTER;
    let now = std::time::SystemTime::now();
    for row in rows.into_iter().filter(FetchedRequest::owed) {
        if row.push_thread().is_some_and(|t| in_flight.contains(t)) {
            continue;
        }
        if let FetchedDelivery::Pushing { first_at, .. } = &row.delivery
            && first_at
                .checked_add(settle)
                .is_none_or(|settled| now < settled)
        {
            continue;
        }
        if let Ok(Some(read)) = state.hcp.stores.fetched_for_update(&row.key).await {
            deliver(state, read).await;
        }
    }
}

/// Collect the grant for a fetched request as a resubmission from the site
/// would (the person's approval is consumed here, single-use), and push it.
/// The fetched record moves to `Pushing` by compare-and-set before anything
/// is queued, so one approval is pushed once.
async fn deliver(state: &AppState, read: vta_hcp::store::Read<FetchedRequest>) {
    let row = read.record.clone();
    let first_at = match &row.delivery {
        FetchedDelivery::Pushing { first_at, .. } => {
            if window_end(state, *first_at).is_some_and(|end| std::time::SystemTime::now() >= end) {
                end(state, &read).await;
                return;
            }
            Some(*first_at)
        }
        _ => None,
    };
    let Ok(Some(hold)) = state.hcp.stores.hold(&row.key).await else {
        return;
    };
    let origin = site_origin(&row);
    let (consent, taken) = match consent_status(state, &origin, &hold.payload_digest).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "a fetched request's consent not read");
            return;
        }
    };
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let outcome = state
        .hcp
        .provider
        .request_grant(
            &ctx,
            GrantRequest {
                payload: &hold.payload,
                payload_digest: &hold.payload_digest,
                consent,
            },
        )
        .await;
    if outcome.is_err()
        && let Some(grant) = taken
        && let Err(e) = crate::policy::consent::store_grant(&state.task_consent_ks, &grant).await
    {
        tracing::warn!(error = %e, "an hcp approval could not be put back after a failed issue");
    }
    match outcome {
        Ok(GrantRequestOutcome::Issued(issued)) => {
            let grant_id = GrantId::new(issued.grant.grant_id.to_string());
            let thread = row
                .push_thread()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            let response = match signed_response(state, &row, *issued).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "a fetched grant's response not built");
                    return;
                }
            };
            let mut pushing = row.clone();
            let first_at = first_at.unwrap_or_else(std::time::SystemTime::now);
            pushing.delivery = FetchedDelivery::Pushing {
                thread: thread.clone(),
                grant_id,
                first_at,
            };
            match state.hcp.stores.replace_fetched(&read, &pushing).await {
                Ok(true) => {}
                // Another path moved it first and pushes it; this token is
                // never sent.
                _ => return,
            }
            let deliver_by =
                window_end(state, first_at).map_or(state.hcp.policy.resubmit_window, |end| {
                    end.duration_since(std::time::SystemTime::now())
                        .unwrap_or(Duration::ZERO)
                });
            if let Err(e) = push(state, &row, &thread, response, deliver_by).await {
                // Pushed again by `deliver_due` on the next sweep.
                tracing::warn!(error = %e, "a fetched grant's push not queued");
            }
        }
        // Still with the person, or awaiting their election; a resubmission
        // that needs the person asked again asks them.
        Ok(GrantRequestOutcome::Held { ask, .. }) => {
            if let Some(ask) = ask
                && let Err(e) = raise_consent(state, &origin, &hold.payload_digest, &ask).await
            {
                tracing::warn!(error = %e, "a fetched request not put to the person again");
            }
        }
        Ok(_) => {}
        // Declined, timed out, or past the hour: nothing is pushed.
        Err(HcpError::NotPermitted(_)) => end(state, &read).await,
        Err(e) => tracing::warn!(error = %e, "a fetched grant not issued; retried next sweep"),
    }
}

async fn end(state: &AppState, read: &vta_hcp::store::Read<FetchedRequest>) {
    let mut ended = read.record.clone();
    ended.delivery = FetchedDelivery::Ended;
    if let Err(e) = state.hcp.stores.replace_fetched(read, &ended).await {
        tracing::warn!(error = %e, "a fetched request's end not recorded");
    }
}

/// The hour of retries (`hcp/grants/issued`, Delivery rule 3): the
/// resubmission window after approval.
/// `None` past the clock's range: the window never ends.
fn window_end(state: &AppState, first_at: std::time::SystemTime) -> Option<std::time::SystemTime> {
    first_at.checked_add(state.hcp.policy.resubmit_window)
}

/// The site, as the request's proven issuer, resubmitting on its thread.
fn site_origin(row: &FetchedRequest) -> RequestOrigin {
    RequestOrigin::new(
        row.key.issuer.clone(),
        Some(row.key.issuer.clone()),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        Some(row.key.thread_id.clone()),
    )
}

/// The signed `hcp/grants/request` response the site would receive by
/// resubmitting, at the version it signed its request at: `threadId` the
/// request's, `recipient` its issuer.
async fn signed_response(
    state: &AppState,
    row: &FetchedRequest,
    issued: vta_hcp::provider::IssuedGrant,
) -> Result<Value, HcpError> {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .ok_or(HcpError::SubjectUnavailable)?;
    let to_value = |v: Result<Value, serde_json::Error>| {
        v.map_err(|e| HcpError::Internal(format!("grant response: {e}")))
    };
    let payload = match row.request_type.as_str() {
        v if v == TASK_HCP_GRANTS_REQUEST_0_1 => {
            to_value(serde_json::to_value(issued.into_response_0_1()?))?
        }
        v if v == TASK_HCP_GRANTS_REQUEST_0_2 => {
            to_value(serde_json::to_value(issued.into_response_0_2()?))?
        }
        _ => to_value(serde_json::to_value(issued.into_response()?))?,
    };
    let mut request = TrustTask::new(
        row.key.thread_id.clone(),
        row.request_type
            .parse()
            .map_err(|_| HcpError::Internal("a fetched request's type".into()))?,
        Value::Null,
    );
    request.issuer = Some(row.key.issuer.as_str().to_owned());
    request.recipient = Some(vta_did);
    request.thread_id = Some(row.key.thread_id.clone());
    let response = request.respond_with(format!("urn:uuid:{}", uuid::Uuid::new_v4()), payload);
    let mut response = to_value(serde_json::to_value(response))?;
    if !super::super::sign_outbound_response(state, &mut response).await {
        return Err(HcpError::Internal(
            "a grant response could not be signed".into(),
        ));
    }
    Ok(response)
}

/// Push `response` to the site's notice VID — the request's `issuer`, which
/// the client registration names (the suite's question 52) — on `thread`,
/// repeated until acknowledged or `deliver_by`.
async fn push(
    state: &AppState,
    row: &FetchedRequest,
    thread: &str,
    response: Value,
    deliver_by: Duration,
) -> Result<String, String> {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .ok_or_else(|| "no VTA DID".to_string())?;
    let recipient = row.key.issuer.as_str();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": TASK_HCP_GRANTS_ISSUED_0_1,
        "issuer": vta_did,
        "recipient": recipient,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "threadId": thread,
        "payload": { "response": response },
    });
    if !super::super::sign_outbound_request(state, &mut doc).await {
        return Err("the grant push could not be signed".into());
    }
    crate::messaging::push::push_trust_task_until_answered(state, recipient, doc, deliver_by)
        .await
        .map_err(|e| e.to_string())
}

/// Whether `document` is an `hcp/grants/issued` push.
fn is_issued(document: &Value) -> bool {
    document
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| bare(t) == TASK_HCP_GRANTS_ISSUED_0_1)
}

/// The fetched record a push or an answer on `thread` belongs to.
async fn by_thread(state: &AppState, thread: &str) -> Option<vta_hcp::store::Read<FetchedRequest>> {
    let rows = state.hcp.stores.fetched_requests().await.ok()?;
    let row = rows.into_iter().find(|r| r.push_thread() == Some(thread))?;
    state
        .hcp
        .stores
        .fetched_for_update(&row.key)
        .await
        .ok()
        .flatten()
}

/// The push engine's `still_owed` for an `hcp/grants/issued` push: until the
/// site acknowledges or refuses it, or the hour after approval ends. `None`
/// for any other document.
pub(crate) async fn still_owed(state: &AppState, document: &Value) -> Option<bool> {
    if !is_issued(document) {
        return None;
    }
    let thread = document.get("threadId").and_then(Value::as_str)?;
    Some(match by_thread(state, thread).await {
        Some(read) => match &read.record.delivery {
            FetchedDelivery::Pushing { first_at, .. } => {
                window_end(state, *first_at).is_none_or(|end| std::time::SystemTime::now() < end)
            }
            _ => false,
        },
        None => false,
    })
}

/// A new attempt at an `hcp/grants/issued` push carries a fresh response with
/// a newly minted token under the same grant (Delivery rule 3): the provider
/// answers it as a resubmission on the request's thread within the hour. An
/// error leaves the attempt unsigned, and so unsent. Any other document is
/// left alone.
pub(crate) async fn reissue(state: &AppState, next: &mut Value) -> Result<(), String> {
    if !is_issued(next) {
        return Ok(());
    }
    let thread = next
        .get("threadId")
        .and_then(Value::as_str)
        .ok_or("a grant push with no thread")?
        .to_owned();
    let read = by_thread(state, &thread)
        .await
        .ok_or("a grant push for no fetched request")?;
    let row = read.record;
    let hold = state
        .hcp
        .stores
        .hold(&row.key)
        .await
        .map_err(|e| e.to_string())?
        .ok_or("a grant push for a forgotten hold")?;
    let origin = site_origin(&row);
    let policy = live_policy(state).await;
    let ctx = ctx(state, &policy, &origin);
    let outcome = state
        .hcp
        .provider
        .request_grant(
            &ctx,
            GrantRequest {
                payload: &hold.payload,
                payload_digest: &hold.payload_digest,
                // Approved holds answer from the grant whatever this says.
                consent: ConsentStatus::NotRaised,
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    let GrantRequestOutcome::Issued(issued) = outcome else {
        return Err("the grant is no longer collectable".into());
    };
    let response = signed_response(state, &row, *issued)
        .await
        .map_err(|e| e.to_string())?;
    next["payload"]["response"] = response;
    Ok(())
}

/// The push engine's `redact_settled`: a finished `hcp/grants/issued` push
/// keeps no token ("keeps no copy of any token it sent").
pub(crate) fn redact(document: &mut Value) {
    if is_issued(document)
        && let Some(payload) = document
            .pointer_mut("/payload/response/payload")
            .and_then(Value::as_object_mut)
    {
        payload.remove("accessToken");
    }
}

/// Whether `type_uri` is the site's acknowledgement of a grant push.
pub(crate) fn is_issued_answer(type_uri: &str) -> bool {
    type_uri.strip_suffix("#response") == Some(TASK_HCP_GRANTS_ISSUED_0_1)
}

/// The site's acknowledgement (`hcp/grants/issued` `#response`): from the VID
/// the push went to, naming the grant pushed, it ends the push. Anything else
/// counts for nothing. Answered with nothing.
pub(crate) async fn handle_issued_answer(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let origin = origin_of(auth, &doc);
    if !matches!(origin.transport(), Transport::Tsp | Transport::Didcomm) {
        return silence();
    }
    let Some(thread) = doc.thread_id.as_deref() else {
        return silence();
    };
    let Some(read) = by_thread(state, thread).await else {
        tracing::info!(id = %doc.id, "a grant acknowledgement for no push — dropped");
        return silence();
    };
    let FetchedDelivery::Pushing { grant_id, .. } = &read.record.delivery else {
        return silence();
    };
    let named = doc.payload.get("grantId").and_then(Value::as_str);
    if origin.sender() != &read.record.key.issuer || named != Some(grant_id.as_str()) {
        tracing::info!(id = %doc.id, "a grant acknowledgement from another VID or for another grant — ignored");
        return silence();
    }
    let mut acked = read.record.clone();
    acked.delivery = FetchedDelivery::Acknowledged {
        thread: thread.to_owned(),
        grant_id: GrantId::new(grant_id.as_str()),
        at: std::time::SystemTime::now(),
    };
    #[cfg(test)]
    test_seam::meanwhile(thread).await;
    // Audited only when this is what ended the push: where a refusal or
    // another copy of the acknowledgement was recorded first, that one stands.
    match state.hcp.stores.replace_fetched(&read, &acked).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(id = %doc.id, "a grant acknowledgement for a push that already ended");
            return silence();
        }
        Err(e) => {
            tracing::warn!(error = %e, "a grant acknowledgement not recorded");
            return silence();
        }
    }
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        "hcp_grant_push.acknowledged",
        origin.sender().as_str(),
        Some(TASK_HCP_GRANTS_ISSUED_0_1),
        "success",
        Some(origin.transport().as_str()),
        None,
        Some(grant_id.as_str()),
    )
    .await;
    silence()
}

/// The site's `trust-task-error` on a grant push's thread: a non-retryable
/// one (`hcp/grants/issued:unknownRequest`) ends the push; a retryable one
/// leaves it to be retried. Honoured only from the VID the push went to, and
/// only with that VID's proof (`error_is_proven`): without one the push goes on
/// until it is acknowledged or its hour ends, and the grant stays.
/// `true` when the error answered a push, so the spine consumes it.
pub(crate) async fn error(state: &AppState, sender: &str, doc: &Value) -> bool {
    let Some(thread) = doc.get("threadId").and_then(Value::as_str) else {
        return false;
    };
    let Some(read) = by_thread(state, thread).await else {
        return false;
    };
    if read.record.key.issuer.as_str() != base_did(sender) {
        return true;
    }
    let retryable = doc
        .pointer("/payload/retryable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let code = doc
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if retryable || code == "unavailable" || !read.record.owed() {
        return true;
    }
    if !super::super::error_is_proven(state, sender, doc).await {
        return true;
    }
    #[cfg(test)]
    test_seam::meanwhile(thread).await;
    tracing::warn!(
        code,
        site = read.record.key.issuer.as_str(),
        "the site refused a pushed grant; no further attempt"
    );
    let pushed = match &read.record.delivery {
        FetchedDelivery::Pushing { grant_id, .. } => Some(GrantId::new(grant_id.as_str())),
        _ => None,
    };
    let mut refused = read.record.clone();
    refused.delivery = FetchedDelivery::Refused {
        thread: thread.to_owned(),
        at: std::time::SystemTime::now(),
    };
    // Only the refusal that ended the push revokes: where the site took the
    // grant while this error's proof was checked, the grant is in use.
    match state.hcp.stores.replace_fetched(&read, &refused).await {
        Ok(true) => {}
        Ok(false) => return true,
        Err(e) => {
            tracing::warn!(error = %e, "a grant push refusal not recorded");
            return true;
        }
    }
    // `hcp/grants/issued:unknownRequest`: "The provider stops pushing and
    // SHOULD revoke the grant, since no client is using it." Any other
    // non-retryable error only ends the push.
    if code == UNKNOWN_REQUEST
        && let Some(grant_id) = pushed
    {
        revoke_refused_push(state, &read.record.key.issuer, &grant_id).await;
    }
    true
}

/// `hcp/grants/issued`'s code for a push answering no request the site
/// expects an answer on.
const UNKNOWN_REQUEST: &str = "hcp/grants/issued:unknownRequest";

/// Revoke the grant a site refused as pushed, as the provider, through the one
/// revocation path ([`vta_hcp::revoke::revoke_unused_push`]: tombstone, its
/// `grant.revoked`, any notice owed, which is queued as a person's revoke's
/// is). Best effort: a failure is logged, and the grant stays usable only by a
/// token the site says it never took.
async fn revoke_refused_push(state: &AppState, site: &Vid, grant_id: &GrantId) {
    let vta_did = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .unwrap_or_default();
    let origin = RequestOrigin::new(
        Vid::new(vta_did.clone()),
        Some(Vid::new(vta_did)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    let policy = super::live_policy(state).await;
    let ctx = super::ctx(state, &policy, &origin);
    match vta_hcp::revoke::revoke_unused_push(&ctx, grant_id, site).await {
        Ok(Some(outcome)) => {
            tracing::info!(
                grant = %grant_id,
                revoked_now = outcome.revoked_now,
                "hcp: revoked a pushed grant its site refused as unknown"
            );
            if let Some(plan) = &outcome.notice
                && let Err(e) = super::send_notice(state, plan).await
            {
                tracing::warn!(
                    notice = %plan.notice_id,
                    error = %e,
                    "hcp revocation notice not queued; the push sweep queues it again"
                );
            }
        }
        Ok(None) => tracing::info!(
            grant = %grant_id,
            "hcp: a refused push's grant was not revoked (in use, or not the site's)"
        ),
        Err(e) => tracing::warn!(
            grant = %grant_id,
            error = %e,
            "hcp: a refused push's grant was not revoked"
        ),
    }
}

/// Stand-ins for a site answering leg B (unit tests): keyed by the site's
/// DID, each test its own.
#[cfg(test)]
pub(crate) mod test_seam {
    use serde_json::Value;
    use std::collections::HashMap;
    use std::pin::Pin;
    use std::sync::{Arc, LazyLock, Mutex};

    type Answer = Arc<dyn Fn(&Value) -> Result<Value, String> + Send + Sync>;
    type Event = Pin<Box<dyn Future<Output = ()> + Send>>;

    /// What happens while an answer on a push's thread is being handled.
    static MEANWHILE: LazyLock<Mutex<HashMap<String, Event>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Have `event` happen, once, after the next answer on `thread` was checked
    /// and before it is recorded.
    pub(crate) fn have_happen_meanwhile(
        thread: &str,
        event: impl Future<Output = ()> + Send + 'static,
    ) {
        MEANWHILE
            .lock()
            .unwrap()
            .insert(thread.to_string(), Box::pin(event));
    }

    pub(super) async fn meanwhile(thread: &str) {
        let event = MEANWHILE.lock().unwrap().remove(thread);
        if let Some(event) = event {
            event.await;
        }
    }

    static SITES: LazyLock<Mutex<HashMap<String, Answer>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));

    /// Stand in for `site`: `answer` answers each leg B sent to it.
    pub(crate) fn stand_in(
        site: &str,
        answer: impl Fn(&Value) -> Result<Value, String> + Send + Sync + 'static,
    ) {
        SITES
            .lock()
            .unwrap()
            .insert(site.to_string(), Arc::new(answer));
    }

    pub(super) fn answer(site: &str, leg_b: &Value) -> Option<Result<Value, String>> {
        let f = SITES.lock().unwrap().get(site).cloned()?;
        Some(f(leg_b))
    }
}
