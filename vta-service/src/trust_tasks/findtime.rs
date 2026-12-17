// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Finding a time with contacts (`vta/findtime/*/0.1`, VTI-PEV-050 – 063).
//!
//! Three kinds of caller, kept apart:
//!
//! - **The host's client** (`create`, `show`, `list`, `close`, `delete`) acts in a trust context
//!   it has standing in (VTI-PEV-050), through the ordinary dispatch spine.
//! - **An invitee** (`invitee/*`) reaches the VTA only through the host's collected identifier
//!   (VTI-NTF-087's exception, extended to this family): the collector proves the sender,
//!   charges the request to the budget for senders without standing (VTI-PEV-052), and signs the
//!   answer as the host. Here the request is accepted only from an identifier the request names,
//!   for the request it names — every other request is answered as one that does not exist.
//! - **The invitee's client** (`invited/*`, `settings/*`) acts on the requests its VTA holds for
//!   the principal (VTI-PEV-060, VTI-PEV-063).
//!
//! Audited by reference only — never a title, a candidate time or an answer (VTI-PEV-057).

use chrono::Utc;
use serde_json::{Value, json};
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask, TrustTaskCode};
use vti_specs::vta::findtime as spec;

use crate::auth::AuthClaims;
use crate::operations::findtime::{self as ft, AnswerRefusal, CreateRefusal, FindTime, Setting};
use crate::operations::invited_events::InvitedError;
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared,
    reject_with, reject_with_code, success_response,
};
use super::hosted_invitations::InviteeCall;

type Doc = TrustTask<Value>;

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn respond<R: serde::de::DeserializeOwned + serde::Serialize>(
    doc: &Doc,
    value: Value,
) -> TrustTaskOutcome {
    match serde_json::from_value::<R>(value) {
        Ok(r) => success_response(doc, r),
        Err(e) => reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("{} response does not match its schema: {e}", doc.type_uri),
            },
        ),
    }
}

fn denied(doc: &Doc) -> TrustTaskOutcome {
    reject_with(
        doc,
        RejectReason::PermissionDenied {
            reason: "no standing in this trust context".into(),
        },
    )
}

fn not_found(doc: &Doc, code: DeclaredErrorCode) -> TrustTaskOutcome {
    reject_declared(
        doc,
        code,
        "no request by this identifier is held where the caller may read it",
    )
}

/// VTI-PEV-057: by reference — the request — never a title, a time or an answer.
async fn audit(state: &AppState, action: &str, actor: &str, ctx: &str, what: &str) {
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        actor,
        None,
        "success",
        Some(TRANSPORT_TRUST_TASK),
        Some(ctx),
        Some(what),
    )
    .await;
}

/// Send the request's notifications now; a failure is left for the sweeper's next pass.
async fn settle_now(state: &AppState, ctx: &str, id: &str) {
    if let Err(e) = ft::settle(state, ctx, id).await {
        tracing::warn!(request = %id, error = %e, "a request's notifications were not settled; the sweeper retries");
    }
}

/// The request `doc` names in a context the caller has standing in.
async fn find(
    state: &AppState,
    auth: &AuthClaims,
    doc: &Doc,
    missing: DeclaredErrorCode,
) -> Result<FindTime, TrustTaskOutcome> {
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        return Err(not_found(doc, missing));
    }
    let id = str_of(&doc.payload, "requestId").unwrap_or_default();
    match ft::get(&state.calendar_ks, ctx, id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(not_found(doc, missing)),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

// ─── the host's client ───────────────────────────────────────────────────

pub(super) async fn handle_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::create::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let ctx = str_of(p, "contextId").unwrap_or_default().to_string();
    // Item 2.
    if !auth.has_context_access(&ctx) {
        return denied(&doc);
    }
    let host = str_of(p, "host").unwrap_or_default().to_string();
    match crate::operations::notifications::held_context_of(state, &host).await {
        Ok(Some(held)) if held == ctx => {}
        Ok(_) => {
            return reject_declared(
                &doc,
                t::error_codes::HOST_UNKNOWN,
                "`host` is not an identifier this VTA holds for its principal in `contextId`",
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }
    // Item 3.
    let slots = p
        .get("slots")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let invitees: Vec<String> = p
        .get("invitees")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    match ft::check_new(&slots, &host, &invitees) {
        Ok(()) => {}
        Err(CreateRefusal::Slots(why)) => {
            return reject_declared(&doc, t::error_codes::SLOTS_INVALID, why);
        }
        Err(CreateRefusal::Invitee(why)) => {
            return reject_declared(&doc, t::error_codes::INVITEE_INVALID, why);
        }
    }
    // VTI-PEV-051: only contacts the host may invite to an event (VTI-PEV-010).
    for who in &invitees {
        match crate::operations::hosted_invitations::is_contact(state, &ctx, &host, who).await {
            Ok(true) => {}
            Ok(false) => {
                return reject_declared(
                    &doc,
                    t::error_codes::INVITEE_INVALID,
                    format!("`{who}` is not a contact of the host in this trust context"),
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }
    // Item 4: held, and every invitation recorded, before anything is sent.
    let r = ft::new_request(p, std::time::SystemTime::from(Utc::now()));
    {
        let _g = ft::lock().await;
        if let Err(e) = ft::put(&state.calendar_ks, &r).await {
            return app_error_to_reject(&doc, e);
        }
    }
    // Item 5.
    audit(
        state,
        "findtime.create",
        &auth.did,
        &ctx,
        &format!("request {}", r.request_id),
    )
    .await;
    for i in &r.invitees {
        audit(
            state,
            "findtime.invite",
            &auth.did,
            &ctx,
            &format!(
                "request {} notification {}",
                r.request_id, i.notice.notification_id
            ),
        )
        .await;
    }
    settle_now(state, &ctx, &r.request_id).await;
    let r = match ft::get(&state.calendar_ks, &ctx, &r.request_id).await {
        Ok(Some(r)) => r,
        Ok(None) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    respond::<t::Response>(&doc, json!({ "request": r.host_view() }))
}

pub(super) async fn handle_show(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(r) => respond::<t::Response>(&doc, json!({ "request": r.host_view() })),
        Err(r) => r,
    }
}

pub(super) async fn handle_list(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        return denied(&doc);
    }
    let want = str_of(&doc.payload, "state");
    match ft::in_context(&state.calendar_ks, ctx).await {
        Ok(rs) => respond::<t::Response>(
            &doc,
            json!({ "requests": rs
                .iter()
                .filter(|r| want.is_none_or(|w| r.state == w))
                .take(500)
                .map(FindTime::host_view)
                .collect::<Vec<_>>() }),
        ),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

pub(super) async fn handle_close(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::close::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let chosen = str_of(&doc.payload, "chosenSlotId").map(str::to_string);
    let now = Utc::now();
    let r = {
        let _g = ft::lock().await;
        let mut r = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
            Ok(r) => r,
            Err(o) => return o,
        };
        if !r.open() {
            return reject_declared(
                &doc,
                t::error_codes::ALREADY_CLOSED,
                "the request is already closed",
            );
        }
        // Item 4: a draft of the time chosen, held by the host; nobody invited.
        let slot = match &chosen {
            Some(id) => match r
                .slots
                .iter()
                .find(|s| str_of(s, "slotId") == Some(id.as_str()))
            {
                Some(s) => Some(s.clone()),
                None => {
                    return reject_declared(
                        &doc,
                        t::error_codes::SLOT_UNKNOWN,
                        "`chosenSlotId` is not a time this request holds",
                    );
                }
            },
            None => None,
        };
        if let Some(slot) = &slot {
            let draft = ft::draft_of(&r, slot, std::time::SystemTime::from(now));
            {
                let _e = crate::operations::hosted_events::lock().await;
                if let Err(e) =
                    crate::operations::hosted_events::put(&state.calendar_ks, &draft).await
                {
                    return app_error_to_reject(&doc, e);
                }
            }
            r.event_id = Some(draft.event_id);
        }
        // Item 3.
        ft::close(&mut r, chosen.as_deref(), std::time::SystemTime::from(now));
        if let Err(e) = ft::put(&state.calendar_ks, &r).await {
            return app_error_to_reject(&doc, e);
        }
        r
    };
    // Item 5.
    audit(
        state,
        "findtime.close",
        &auth.did,
        &r.context_id,
        &match &r.event_id {
            Some(e) => format!("request {} draft {e}", r.request_id),
            None => format!("request {}", r.request_id),
        },
    )
    .await;
    settle_now(state, &r.context_id, &r.request_id).await;
    let r = ft::get(&state.calendar_ks, &r.context_id, &r.request_id)
        .await
        .ok()
        .flatten()
        .unwrap_or(r);
    respond::<t::Response>(&doc, json!({ "request": r.host_view() }))
}

pub(super) async fn handle_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::delete::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let r = {
        let _g = ft::lock().await;
        let r = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
            Ok(r) => r,
            Err(o) => return o,
        };
        if let Err(e) = ft::remove(&state.calendar_ks, &r).await {
            return app_error_to_reject(&doc, e);
        }
        r
    };
    // A deleted request's open notifications are withdrawn: closed first, sent, then gone.
    if r.open() {
        let mut closing = r.clone();
        ft::close(&mut closing, None, std::time::SystemTime::from(Utc::now()));
        let _ = ft::put(&state.calendar_ks, &closing).await;
        settle_now(state, &r.context_id, &r.request_id).await;
        let _ = ft::remove(&state.calendar_ks, &closing).await;
    }
    audit(
        state,
        "findtime.delete",
        &auth.did,
        &r.context_id,
        &format!("request {}", r.request_id),
    )
    .await;
    respond::<t::Response>(&doc, json!({ "deleted": true }))
}

// ─── an invitee, through the host's collected identifier ─────────────────

/// The request `doc` names, held under this host, naming the sender as an invitee — `None` for
/// anything an invitee must be told does not exist (VTI-PEV-052).
async fn invited_request(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: &Doc,
) -> Result<Option<FindTime>, vti_common::error::AppError> {
    let id = str_of(&doc.payload, "requestId").unwrap_or_default();
    let Some(r) = ft::get(&state.calendar_ks, call.context_id, id).await? else {
        return Ok(None);
    };
    if vta_sdk::notifications::identity(&r.host) != vta_sdk::notifications::identity(call.host)
        || r.invitee(call.sender).is_none()
    {
        return Ok(None);
    }
    Ok(Some(r))
}

pub(crate) async fn handle_invitee_show(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    match invited_request(state, call, &doc).await {
        Ok(Some(r)) => {
            respond::<t::Response>(&doc, json!({ "request": r.invitee_view(call.sender) }))
        }
        Ok(None) => not_found(&doc, t::error_codes::NOT_FOUND),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

pub(crate) async fn handle_invitee_answer(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::answer::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let by = str_of(p, "answeredBy").unwrap_or("invitee").to_string();
    let display_name = str_of(p, "displayName").map(str::to_string);
    let answers = p.get("answers").and_then(ft::answers_of);
    let r = {
        let _g = ft::lock().await;
        let mut r = match invited_request(state, call, &doc).await {
            Ok(Some(r)) => r,
            Ok(None) => return not_found(&doc, t::error_codes::NOT_FOUND),
            Err(e) => return app_error_to_reject(&doc, e),
        };
        match ft::take_answer(
            &mut r,
            call.sender,
            answers,
            &by,
            display_name,
            std::time::SystemTime::from(Utc::now()),
        ) {
            Ok(()) => {}
            Err(AnswerRefusal::Closed) => {
                return reject_declared(&doc, t::error_codes::CLOSED, "the request is closed");
            }
            Err(AnswerRefusal::SlotUnknown) => {
                return reject_declared(
                    &doc,
                    t::error_codes::SLOT_UNKNOWN,
                    "an answer names a time this request does not hold, or one twice",
                );
            }
            Err(AnswerRefusal::InviteeAnswered) => {
                return reject_declared(
                    &doc,
                    t::error_codes::INVITEE_ANSWERED,
                    "the invitee answered this request themselves; their agent answers it no more",
                );
            }
        }
        if let Err(e) = ft::put(&state.calendar_ks, &r).await {
            return app_error_to_reject(&doc, e);
        }
        r
    };
    respond::<t::Response>(&doc, json!({ "request": r.invitee_view(call.sender) }))
}

// ─── the invitee's client ────────────────────────────────────────────────

/// The codes `invited/show` and `invited/answer` share, one task's at a time.
struct Codes {
    not_found: DeclaredErrorCode,
    no_matching_protocol: DeclaredErrorCode,
    host_unreachable: DeclaredErrorCode,
    host_refused: DeclaredErrorCode,
}

fn refuse(doc: &Doc, e: InvitedError, c: &Codes) -> TrustTaskOutcome {
    match e {
        // A held request the host withdrew is one the caller can no longer read.
        InvitedError::NotFound | InvitedError::Withdrawn => {
            reject_declared(doc, c.not_found, e.to_string())
        }
        InvitedError::NoMatchingProtocol(_) => {
            reject_declared(doc, c.no_matching_protocol, e.to_string())
        }
        InvitedError::HostUnreachable(_) => reject_declared(doc, c.host_unreachable, e.to_string()),
        // The host's own code, unchanged, in `details`.
        InvitedError::HostRefused {
            ref code,
            ref message,
        } => reject_with_code(
            doc,
            TrustTaskCode::Extended {
                slug: c.host_refused.namespace().to_string(),
                local: c.host_refused.local().to_string(),
            },
            e.to_string(),
            Some(json!({ "code": code, "message": message })),
        ),
        InvitedError::Store(a) => app_error_to_reject(doc, a),
    }
}

pub(super) async fn handle_invited_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invited::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        return denied(&doc);
    }
    let want = str_of(&doc.payload, "status");
    match ft::held(state, ctx).await {
        Ok(hs) => respond::<t::Response>(
            &doc,
            json!({ "requests": hs
                .iter()
                .filter(|h| want.is_none_or(|w| h.status == w))
                .take(500)
                .map(ft::Held::to_wire)
                .collect::<Vec<_>>() }),
        ),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

pub(super) async fn handle_invited_show(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invited::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: t::error_codes::NOT_FOUND,
        no_matching_protocol: t::error_codes::NO_MATCHING_PROTOCOL,
        host_unreachable: t::error_codes::HOST_UNREACHABLE,
        host_refused: t::error_codes::HOST_REFUSED,
    };
    let p = &doc.payload;
    let ctx = str_of(p, "contextId").unwrap_or_default().to_string();
    if !auth.has_context_access(&ctx) {
        return refuse(&doc, InvitedError::NotFound, &codes);
    }
    let host = str_of(p, "host").unwrap_or_default().to_string();
    let id = str_of(p, "requestId").unwrap_or_default().to_string();
    match ft::show(state, auth, &ctx, &host, &id).await {
        Ok(view) => {
            audit(
                state,
                "findtime.invited.show",
                &auth.did,
                &ctx,
                &format!("host {host} request {id}"),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "request": view }))
        }
        Err(e) => refuse(&doc, e, &codes),
    }
}

pub(super) async fn handle_invited_answer(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invited::answer::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: t::error_codes::NOT_FOUND,
        no_matching_protocol: t::error_codes::NO_MATCHING_PROTOCOL,
        host_unreachable: t::error_codes::HOST_UNREACHABLE,
        host_refused: t::error_codes::HOST_REFUSED,
    };
    let p = &doc.payload;
    let ctx = str_of(p, "contextId").unwrap_or_default().to_string();
    if !auth.has_context_access(&ctx) {
        return refuse(&doc, InvitedError::NotFound, &codes);
    }
    let host = str_of(p, "host").unwrap_or_default().to_string();
    let id = str_of(p, "requestId").unwrap_or_default().to_string();
    let answers = p.get("answers").cloned().unwrap_or(Value::Null);
    // What a retry holds stable (VTI-PEV-034): the request's `idempotencyKey`, else its `id`,
    // scoped to the caller.
    let request_key = match super::idempotency::key_of(&doc) {
        Some(k) => format!("key:{}:{k}", auth.did),
        None => format!("id:{}:{}", auth.did, doc.id),
    };
    match ft::answer(
        state,
        auth,
        &ctx,
        &host,
        &id,
        &answers,
        str_of(p, "displayName"),
        &request_key,
    )
    .await
    {
        Ok(view) => {
            audit(
                state,
                "findtime.invited.answer",
                &auth.did,
                &ctx,
                &format!("host {host} request {id}"),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "request": view }))
        }
        Err(e) => refuse(&doc, e, &codes),
    }
}

pub(super) async fn handle_settings_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::settings::set::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = doc.payload.clone();
    // Item 2.
    let ctx = str_of(&p, "contextId").unwrap_or_default().to_string();
    if !auth.has_context_access(&ctx) {
        return denied(&doc);
    }
    let host = str_of(&p, "host").unwrap_or_default().to_string();
    let enabled = p.get("enabled").and_then(Value::as_bool).unwrap_or(false);
    let mut also_count: Vec<String> = p
        .get("alsoCount")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    also_count.retain(|c| c != &ctx);
    also_count.sort();
    also_count.dedup();
    if !also_count.is_empty() {
        let held = match vta_support::contexts::list_contexts(&state.contexts_ks).await {
            Ok(cs) => cs.into_iter().map(|c| c.id).collect::<Vec<_>>(),
            Err(e) => return app_error_to_reject(&doc, e),
        };
        if also_count
            .iter()
            .any(|c| !held.contains(c) || !auth.has_context_access(c))
        {
            return reject_declared(
                &doc,
                t::error_codes::CONTEXT_UNKNOWN,
                "`alsoCount` names a context this VTA does not hold, or one you have no standing in",
            );
        }
    }
    // Item 3: the answers come from the synced calendar (VTI-CAL-010).
    if enabled {
        match crate::operations::calendar::settings(&state.calendar_ks, &ctx).await {
            Ok(s) if s.sync => {}
            Ok(_) => {
                return reject_declared(
                    &doc,
                    t::error_codes::SYNC_OFF,
                    "requests are answered from the synced calendar; turn sync on for this context first",
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }
    // Item 4.
    let setting = Setting {
        context_id: ctx.clone(),
        host: host.clone(),
        enabled,
        also_count,
        updated_by: auth.did.clone(),
        updated_at: std::time::SystemTime::from(Utc::now()),
    };
    if let Err(e) = ft::set_setting(&state.calendar_ks, &setting).await {
        return app_error_to_reject(&doc, e);
    }
    audit(
        state,
        "findtime.settings.set",
        &auth.did,
        &ctx,
        &format!(
            "host {host} enabled {enabled}, counting {} other context(s)",
            setting.also_count.len()
        ),
    )
    .await;
    if enabled
        && let Err(e) =
            ft::settle_invitee(state, &ctx, std::time::SystemTime::from(Utc::now())).await
    {
        tracing::warn!(context = %ctx, error = %e, "requests to find a time not answered now; the sweeper retries");
    }
    respond::<t::Response>(&doc, json!({ "choice": setting.to_wire() }))
}

pub(super) async fn handle_settings_show(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::settings::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        return denied(&doc);
    }
    match ft::settings(&state.calendar_ks, ctx).await {
        Ok(ss) => respond::<t::Response>(
            &doc,
            json!({ "choices": ss.iter().map(Setting::to_wire).collect::<Vec<_>>() }),
        ),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

#[cfg(test)]
#[path = "findtime_tests.rs"]
mod tests;
