//! `vta/dids/changes/{list,advance}/0.1` and `0.3` and `abort/0.1`: what an administrator sees of a
//! key change that waits for the service holding the keys, and the two things
//! they can do about one (CONVENTIONS §22.8). The change itself is
//! `operations::did_webvh::key_roles_held`'s.
//!
//! - **list** answers changes of the contexts the caller administers, and
//!   leaves out the rest without a word.
//! - **advance** records the caller's word in place of one holder's answer at
//!   one gate. It always needs a step-up bound to the request (§6.5), and
//!   shortens no wait.
//! - **abort** ends a change nothing of which can have been published, and
//!   destroys its new keys.
//!
//! Keys removed without waiting for their holder are a `removal` at 0.3, and a
//! revocation or removal that ended after 90 days because a holder never answered
//! is `unanswered`. 0.1 has no name for either: they are left out of the list
//! there, and unknown to `advance`, never shown as `aborted`, which says that
//! nothing was published (§22.8).
//!
//! Both need the rights a change to a DID's keys does
//! (`operations::key_authority`), as the rotation that started it did.
//!
//! A party to the change (its holder, or the identity itself) moves it by
//! neither, whatever its entry allows. A credential that was ever given the
//! identity's private keys may be a service's, so its request needs an approval
//! that shows a person was there.

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};

use super::dids_step_up::{fit_reason, payload_approval};
use super::helpers::{
    app_error_to_reject, parse_payload, reject_with, reject_with_code, success_response,
};
use super::{AppState, TrustTaskOutcome};
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::did_webvh::key_role_append::AppendDeps;
use crate::operations::did_webvh::key_roles_held as held;
use crate::operations::dids::held_change::{self, Advance, Gate, HeldChange, State, StepRefusal};
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::{self, DidStores, holder_record};
use crate::operations::key_authority;
use vti_specs::vta::dids::changes as spec;

/// The audit action of an administrator's word for a holder.
pub const ADVANCED_ACTION: &str = "did.changes.advance";
/// The audit action of a change ended before it was published.
pub const ABORTED_ACTION: &str = "did.changes.abort";

const CHANNEL: &str = "trust-task";
/// The most changes a page holds (`limit`'s maximum).
const PAGE: usize = 100;

const NOT_FOUND: &str = "vta/dids:notFound";
const UNKNOWN_CHANGE: &str = "vta/dids/changes:unknownChange";
const NOT_WAITING: &str = "vta/dids/changes/advance:notWaiting";
const ALREADY_PUBLISHED: &str = "vta/dids/changes/abort:alreadyPublished";
const WOULD_STRAND_TRANSPORT: &str = "vta/dids:wouldStrandTransport";

/// Why a request moved nothing.
enum Refused {
    Code(&'static str, String, Option<Value>),
    Denied(String),
    App(AppError),
    /// Held for its step-up, or refused by it.
    Held(TrustTaskOutcome),
}

impl From<AppError> for Refused {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

fn code(code: &'static str, message: impl Into<String>) -> Refused {
    Refused::Code(code, message.into(), None)
}

fn unknown(id: &str) -> Refused {
    code(
        UNKNOWN_CHANGE,
        format!("no key change {id} of this identity is kept"),
    )
}

impl Refused {
    fn answer(self, doc: &TrustTask<Value>) -> TrustTaskOutcome {
        match self {
            Self::Code(code, message, details) => {
                let (slug, local) = code.split_once(':').unwrap_or((code, ""));
                let code = TrustTaskCode::Extended {
                    slug: slug.to_string(),
                    local: local.to_string(),
                };
                reject_with_code(doc, code, message, details)
            }
            Self::Denied(reason) => reject_with(doc, RejectReason::PermissionDenied { reason }),
            Self::App(e) => app_error_to_reject(doc, e),
            Self::Held(outcome) => outcome,
        }
    }

    /// The audit row's outcome and code.
    fn audited(&self) -> (&'static str, String) {
        match self {
            Self::Code(code, ..) => ("denied", (*code).to_string()),
            Self::Denied(_) => ("denied", "permissionDenied".into()),
            Self::Held(_) => ("pending", "stepUp".into()),
            Self::App(e) => ("failure", e.to_string()),
        }
    }
}

/// Whether 0.1 has no name for `change`, or for how it ended.
fn is_new_at_0_3(change: &HeldChange) -> bool {
    change.is_unanswered() || change.is_removal()
}

/// Whether `doc` asks at 0.3, which has a name for every change.
fn names_all(doc: &TrustTask<Value>) -> bool {
    let uri = doc.type_uri.to_string();
    [
        vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_3,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
    ]
    .contains(&uri.as_str())
}

fn administers(auth: &AuthClaims, context_id: &str) -> bool {
    auth.role == Role::Admin && auth.has_context_access(context_id)
}

/// `response` as `R`'s schema has it.
fn answer<R: serde::de::DeserializeOwned + serde::Serialize>(
    doc: &TrustTask<Value>,
    response: Value,
) -> TrustTaskOutcome {
    match serde_json::from_value::<R>(response).and_then(serde_json::to_value) {
        Ok(r) => success_response(doc, r),
        Err(e) => reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("{} response does not match its schema: {e}", doc.type_uri),
            },
        ),
    }
}

// ── list ────────────────────────────────────────────────────────────────────

/// `vta/dids/changes/list/0.1` and `0.3`. The request is the same in both.
#[allow(deprecated)] // 0.4 adds what a holder declined, which cannot be recorded yet.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = parse_payload::<spec::list::v0_3::Payload>(&doc) {
        return r;
    }
    let all = names_all(&doc);
    let config = state.config.read().await.clone();
    let Some(resolver) = state.did_resolver.as_ref() else {
        return no_resolver(&doc);
    };
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    match list(&deps, auth, &doc.payload, all).await {
        Ok(page) if all => answer::<spec::list::v0_3::Response>(&doc, page),
        Ok(page) => answer::<spec::list::v0_1::Response>(&doc, page),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

fn no_resolver(doc: &TrustTask<Value>) -> TrustTaskOutcome {
    app_error_to_reject(doc, AppError::Internal("DID resolver not available".into()))
}

async fn list(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    raw: &Value,
    all: bool,
) -> Result<Value, AppError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let wanted = s("changeId");
    let ended = wanted.is_some() || raw["includeEnded"] == true;
    let log_did = match s("did") {
        Some(did) => Some(holder_record::log_did(deps.webvh_ks, did).await?),
        None => None,
    };
    let mut found: Vec<HeldChange> = Vec::new();
    for (did, changes) in held_change::all(deps.webvh_ks).await? {
        if log_did.as_ref().is_some_and(|d| *d != did) {
            continue;
        }
        found.extend(changes.into_iter().filter(|c| {
            administers(auth, &c.context_id)
                && s("contextId").is_none_or(|id| id == c.context_id)
                && wanted.is_none_or(|id| id == c.change_id)
                && (ended || c.state.is_open())
                && (all || !is_new_at_0_3(c))
        }));
    }
    found.sort_by(|a, b| (b.started_at, &b.change_id).cmp(&(a.started_at, &a.change_id)));
    // The cursor is the last change answered, so a change that starts
    // meanwhile moves no page. It opens nothing: every page is filtered by
    // what the caller administers.
    if let Some(cursor) = s("cursor") {
        let Some(at) = found.iter().position(|c| c.change_id == cursor) else {
            return Err(AppError::Validation(
                "cursor: not one this VTA issued".into(),
            ));
        };
        found.drain(..=at);
    }
    let limit = raw["limit"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(PAGE)
        .clamp(1, PAGE);
    let more = found.len() > limit;
    found.truncate(limit);
    let mut changes = Vec::with_capacity(found.len());
    for c in &found {
        changes.push(held::view(deps, c).await?);
    }
    let mut page = json!({ "changes": changes });
    if more && let Some(last) = found.last() {
        page["nextCursor"] = json!(last.change_id);
    }
    Ok(page)
}

// ── advance and abort ───────────────────────────────────────────────────────

/// A change the caller may move, and its DID's log.
struct Found {
    log_did: String,
    change: HeldChange,
}

/// The change a request names, for a caller who may move it: refused in the
/// order that says least to one who may not (*Conformance* item 1).
async fn find(
    state: &AppState,
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    raw: &Value,
) -> Result<Found, Refused> {
    let did = raw["did"].as_str().unwrap_or_default();
    let id = raw["changeId"].as_str().unwrap_or_default();
    let not_found = || {
        code(
            NOT_FOUND,
            format!("no identity {did} is held here that you may change"),
        )
    };
    let Some(summary) = dids::get(DidStores::from_state(state), auth, did).await? else {
        return Err(not_found());
    };
    let context_id = summary.context_id.ok_or_else(not_found)?;
    if !administers(auth, &context_id) {
        return Err(Refused::Denied(format!(
            "changing the keys of {did} needs the admin role in context `{context_id}`"
        )));
    }
    if let Some(why) = key_authority::refusal(
        auth,
        Some(&context_id),
        Some(did),
        key_authority::Change::Other,
        "a change to a DID's keys",
    )
    .await?
    {
        return Err(Refused::Denied(why));
    }
    let log_did = holder_record::log_did(deps.webvh_ks, did).await?;
    let change = held_change::changes(deps.webvh_ks, &log_did)
        .await?
        .into_iter()
        .find(|c| c.change_id == id);
    if held::is_party(deps, &log_did, change.as_ref(), &auth.did).await? {
        return Err(code(
            held::PARTY_TO_CHANGE,
            format!(
                "you hold keys of {did}, or are {did}: an administrator who does not can do this"
            ),
        ));
    }
    let change = change.ok_or_else(|| unknown(id))?;
    // Directly before the change is moved.
    crate::auth::standing::recheck(auth).await?;
    Ok(Found { log_did, change })
}

async fn audit(
    deps: &AppendDeps<'_>,
    action: &str,
    auth: &AuthClaims,
    did: &str,
    outcome: &str,
    detail: &str,
) {
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        action,
        &auth.did,
        Some(did),
        outcome,
        Some(CHANNEL),
        None,
        Some(detail),
    )
    .await;
}

fn step_refused(e: StepRefusal, id: &str) -> Refused {
    match e {
        StepRefusal::Unknown => unknown(id),
        StepRefusal::NotWaiting => code(
            NOT_WAITING,
            "the change does not wait for that holder at that gate; list it again",
        ),
        StepRefusal::AlreadyPublished(state) => published(state),
        StepRefusal::Failed(e) => Refused::App(e),
    }
}

fn published(state: State) -> Refused {
    Refused::Code(
        ALREADY_PUBLISHED,
        "an entry of the change has left this VTA, so it can only be completed: advance it, or \
         rotate the role again once it has ended"
            .into(),
        Some(json!({ "state": state })),
    )
}

/// `vta/dids/changes/advance/0.1` and `0.3`, which adds the gate `removed`.
#[allow(deprecated)] // 0.1 is superseded by 0.3 and still served beside it.
pub(super) async fn handle_advance(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let at_0_3 = names_all(&doc);
    let parsed = match at_0_3 {
        true => parse_payload::<spec::advance::v0_3::Payload>(&doc).map(drop),
        false => parse_payload::<spec::advance::v0_1::Payload>(&doc).map(drop),
    };
    if let Err(r) = parsed {
        return r;
    }
    let config = state.config.read().await.clone();
    let Some(resolver) = state.did_resolver.as_ref() else {
        return no_resolver(&doc);
    };
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    let outcome = advance(state, &deps, auth, &doc).await;
    match at_0_3 {
        true => {
            finish::<spec::advance::v0_3::Response>(&deps, auth, &doc, ADVANCED_ACTION, outcome)
                .await
        }
        false => {
            finish::<spec::advance::v0_1::Response>(&deps, auth, &doc, ADVANCED_ACTION, outcome)
                .await
        }
    }
}

/// Audit a refusal, and answer.
async fn finish<R: serde::de::DeserializeOwned + serde::Serialize>(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    action: &str,
    outcome: Result<Value, Refused>,
) -> TrustTaskOutcome {
    match outcome {
        Ok(change) => answer::<R>(doc, json!({ "change": change })),
        Err(refused) => {
            let (result, why) = refused.audited();
            let s = |k: &str| doc.payload[k].as_str().unwrap_or("-").to_string();
            let detail = format!(
                "changeId={} holder={} gate={} code={why}",
                s("changeId"),
                s("holder"),
                s("gate")
            );
            audit(deps, action, auth, &s("did"), result, &detail).await;
            refused.answer(doc)
        }
    }
}

async fn advance(
    state: &AppState,
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<Value, Refused> {
    let raw = &doc.payload;
    let s = |k: &str| raw[k].as_str().unwrap_or_default();
    let Found { log_did, change } = find(state, deps, auth, raw).await?;
    if is_new_at_0_3(&change) && !names_all(doc) {
        return Err(code(
            UNKNOWN_CHANGE,
            format!(
                "the key change {} is one this version cannot describe; \
                 vta/dids/changes/advance/0.3 and vta/dids/changes/list/0.3 can",
                change.change_id
            ),
        ));
    }
    let gate: Gate = serde_json::from_value(raw["gate"].clone())
        .map_err(|e| AppError::Validation(e.to_string()))?;
    if held::is_transport(deps, &log_did).await? {
        return Err(code(
            WOULD_STRAND_TRANSPORT,
            "it is the mediator this VTA connects through: only its own proof counts online",
        ));
    }
    let mut entry = None;
    for h in &change.holders {
        let named = held_change::credential_of(deps.acl_ks, &h.entry).await?;
        if named.as_deref().unwrap_or(&h.entry) == s("holder") {
            entry = Some(h);
        }
    }
    let not_waiting = || step_refused(StepRefusal::NotWaiting, &change.change_id);
    let holder = entry.ok_or_else(not_waiting)?;
    if holder.has_met_for_all(gate) {
        return Ok(held::view(deps, &change).await?);
    }
    if change.state != State::WaitingForHolder || change.phase.gate() != gate {
        return Err(not_waiting());
    }
    // §6.5: always.
    let words = fit_reason(None, |f| {
        let done = match gate {
            Gate::Loaded => "has loaded the new keys. They are then published",
            Gate::Switched => {
                "uses the new keys. The old ones are then removed when their overlap ends"
            }
            Gate::Retired | Gate::Revoked => "has destroyed the old keys, which ends the change",
            Gate::Removed => "stopped using the removed keys, which ends the change",
        };
        format!(
            "Confirm for {} that it {done}. Key change of {}. It has not proved this: if it is \
             not so, the service stops working",
            f.id(s("holder")),
            f.id(s("did"))
        )
    });
    let person = held::took_keys(deps, &log_did, &auth.did).await?;
    let approval = payload_approval(state, doc, &auth.did, &log_did, &words, person)
        .await
        .map_err(Refused::Held)?;
    let plans = PlanStore::new(deps.plans_ks);
    // Before it is recorded, and so before any step taken because of it
    // (*Conformance* item 4).
    audit(
        deps,
        ADVANCED_ACTION,
        auth,
        &log_did,
        "success",
        &format!(
            "changeId={} holder={} gate={} confirmedBy=administrator reason={}",
            change.change_id,
            s("holder"),
            gate.as_str(),
            s("reason")
        ),
    )
    .await;
    let step = Advance {
        change_id: &change.change_id,
        entry: &holder.entry,
        gate,
        by: Some(&auth.did),
        reason: Some(s("reason")),
    };
    match held_change::advance(deps.webvh_ks, &log_did, step).await {
        Ok(change) => {
            plans.complete(approval).await?;
            Ok(held::view(deps, &change).await?)
        }
        Err(e) => {
            plans.release(approval).await?;
            Err(step_refused(e, &change.change_id))
        }
    }
}

/// `vta/dids/changes/abort/0.1`.
pub(super) async fn handle_abort(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = parse_payload::<spec::abort::v0_1::Payload>(&doc) {
        return r;
    }
    let config = state.config.read().await.clone();
    let Some(resolver) = state.did_resolver.as_ref() else {
        return no_resolver(&doc);
    };
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    let outcome = abort(state, &deps, auth, &doc).await;
    finish::<spec::abort::v0_1::Response>(&deps, auth, &doc, ABORTED_ACTION, outcome).await
}

async fn abort(
    state: &AppState,
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<Value, Refused> {
    let raw = &doc.payload;
    let reason = raw["reason"].as_str();
    let Found { log_did, change } = find(state, deps, auth, raw).await?;
    if !held::may_abort(deps, &log_did, &change).await? {
        if change.is_unanswered() {
            // 0.1 has no name for how it ended.
            return Err(code(
                ALREADY_PUBLISHED,
                "a revocation is published, and this one has ended: not every holder answered it",
            ));
        }
        return Err(published(change.state));
    }
    let approval = if change.state.is_open() && held::took_keys(deps, &log_did, &auth.did).await? {
        let words = fit_reason(None, |f| {
            format!(
                "End the key change of {}: it keeps its present keys, and the {} new one(s), \
                 which are not published, are destroyed",
                f.id(&change.did),
                change.add.len()
            )
        });
        Some(
            payload_approval(state, doc, &auth.did, &log_did, &words, true)
                .await
                .map_err(Refused::Held)?,
        )
    } else {
        None
    };
    let plans = PlanStore::new(deps.plans_ks);
    let was_open = change.state.is_open();
    let ended = held::abort(deps, &log_did, &change, reason).await;
    match (&ended, approval) {
        (Ok(_), Some(approval)) => plans.complete(approval).await?,
        (Err(_), Some(approval)) => plans.release(approval).await?,
        (_, None) => {}
    }
    let ended = ended.map_err(|e| step_refused(e, &change.change_id))?;
    if was_open {
        audit(
            deps,
            ABORTED_ACTION,
            auth,
            &log_did,
            "success",
            &format!(
                "changeId={} destroyed={} reason={}",
                ended.change_id,
                ended
                    .add
                    .iter()
                    .map(|k| k.public_key.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
                reason.unwrap_or("-")
            ),
        )
        .await;
    }
    Ok(held::view(deps, &ended).await?)
}
