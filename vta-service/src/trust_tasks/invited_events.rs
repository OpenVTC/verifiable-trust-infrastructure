// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Answering a person's invitation (`vta/events/invited/*/0.1`, VTI-PEV-032 – 036).
//!
//! The principal's client — or its assistant — lists the invitations the VTA holds from people
//! hosting events, opens one and answers it. Every task acts in a trust context the caller has
//! standing in (VTI-PEV-033); an invitation held anywhere else is answered as one that does not
//! exist. `list` sends nothing; `show` and `respond` send to the host as the invited identifier
//! ([`crate::operations::invited_events`]). Audited by reference only — the host and the event's
//! identifier, never a title, an answer or the host's reply (VTI-PEV-036).

use chrono::Utc;
use serde_json::{Value, json};
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask, TrustTaskCode};
use vti_specs::vta::events::invited as spec;

use crate::auth::AuthClaims;
use crate::operations::invited_events::{self as inv, Answer, InvitedError, InvitedState};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared,
    reject_with, reject_with_code, success_response,
};

type Doc = TrustTask<Value>;

fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

fn respond_as<R: serde::de::DeserializeOwned + serde::Serialize>(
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

/// The codes `show` and `respond` share, one task's at a time.
struct Codes {
    not_found: DeclaredErrorCode,
    withdrawn: DeclaredErrorCode,
    no_matching_protocol: DeclaredErrorCode,
    host_unreachable: DeclaredErrorCode,
    host_refused: DeclaredErrorCode,
}

fn refuse(doc: &Doc, e: InvitedError, c: &Codes) -> TrustTaskOutcome {
    match e {
        InvitedError::NotFound => reject_declared(doc, c.not_found, e.to_string()),
        InvitedError::Withdrawn => reject_declared(doc, c.withdrawn, e.to_string()),
        InvitedError::NoMatchingProtocol(_) => {
            reject_declared(doc, c.no_matching_protocol, e.to_string())
        }
        InvitedError::HostUnreachable(_) => reject_declared(doc, c.host_unreachable, e.to_string()),
        // The host's own code, unchanged, in `details` (VTI-PEV-035).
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

/// The caller's standing in `contextId`, or the request is answered as one for an invitation
/// that does not exist (VTI-PEV-033).
fn context_of<'a>(
    doc: &'a Doc,
    auth: &AuthClaims,
    not_found: DeclaredErrorCode,
) -> Result<&'a str, TrustTaskOutcome> {
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if auth.has_context_access(ctx) {
        Ok(ctx)
    } else {
        Err(reject_declared(
            doc,
            not_found,
            "no invitation is held where the caller has standing",
        ))
    }
}

/// VTI-PEV-036: by reference — the host and the event — never what was said.
async fn audit(state: &AppState, action: &str, actor: &str, ctx: &str, host: &str, event: &str) {
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        actor,
        None,
        "success",
        Some(TRANSPORT_TRUST_TASK),
        Some(ctx),
        Some(&format!("host {host} event {event}")),
    )
    .await;
}

pub(super) async fn handle_list(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let ctx = match context_of(&doc, auth, t::error_codes::NOT_FOUND) {
        Ok(c) => c.to_string(),
        Err(r) => return r,
    };
    let p = &doc.payload;
    let states: Vec<InvitedState> = p["states"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter_map(InvitedState::parse)
                .collect()
        })
        .filter(|v: &Vec<InvitedState>| !v.is_empty())
        .unwrap_or_else(|| vec![InvitedState::InForce]);
    let all = match inv::invitations(state, &ctx, std::time::SystemTime::from(Utc::now())).await {
        Ok(v) => v,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let items: Vec<Value> = all
        .iter()
        .filter(|i| states.contains(&i.state))
        .map(inv::Invited::to_wire)
        .collect();
    let mut binding: Vec<&str> = states.iter().map(|s| s.as_str()).collect();
    binding.sort_unstable();
    let binding = format!("{ctx}\0{}", binding.join(","));
    let Some(offset) =
        super::hosted_events::cursor_offset(&auth.did, &binding, str_of(p, "cursor"))
    else {
        return app_error_to_reject(
            &doc,
            crate::error::AppError::Validation(
                "this cursor is not this caller's for these filters".into(),
            ),
        );
    };
    let limit = p
        .get("limit")
        .and_then(Value::as_u64)
        .map_or(50, |l| l.clamp(1, 200) as usize);
    let end = (offset + limit).min(items.len());
    let page = items
        .get(offset..end)
        .map(<[Value]>::to_vec)
        .unwrap_or_default();
    let mut body = json!({ "items": page });
    if end < items.len() {
        body["nextCursor"] = json!(super::hosted_events::cursor_token(&auth.did, &binding, end));
    }
    respond_as::<t::Response>(&doc, body)
}

pub(super) async fn handle_show(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: t::error_codes::NOT_FOUND,
        withdrawn: t::error_codes::INVITATION_WITHDRAWN,
        no_matching_protocol: t::error_codes::NO_MATCHING_PROTOCOL,
        host_unreachable: t::error_codes::HOST_UNREACHABLE,
        host_refused: t::error_codes::HOST_REFUSED,
    };
    let ctx = match context_of(&doc, auth, codes.not_found) {
        Ok(c) => c.to_string(),
        Err(r) => return r,
    };
    let host = str_of(&doc.payload, "host").unwrap_or_default().to_string();
    let event_id = str_of(&doc.payload, "eventId")
        .unwrap_or_default()
        .to_string();
    match inv::show(state, auth, &ctx, &host, &event_id).await {
        Ok(shown) => {
            audit(
                state,
                "events.invited.show",
                &auth.did,
                &ctx,
                &host,
                &event_id,
            )
            .await;
            let mut body = json!({ "event": shown.event });
            if let Some(r) = shown.registration {
                body["registration"] = r;
            }
            respond_as::<t::Response>(&doc, body)
        }
        Err(e) => refuse(&doc, e, &codes),
    }
}

pub(super) async fn handle_respond(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::respond::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: t::error_codes::NOT_FOUND,
        withdrawn: t::error_codes::INVITATION_WITHDRAWN,
        no_matching_protocol: t::error_codes::NO_MATCHING_PROTOCOL,
        host_unreachable: t::error_codes::HOST_UNREACHABLE,
        host_refused: t::error_codes::HOST_REFUSED,
    };
    let ctx = match context_of(&doc, auth, codes.not_found) {
        Ok(c) => c.to_string(),
        Err(r) => return r,
    };
    let p = &doc.payload;
    let host = str_of(p, "host").unwrap_or_default().to_string();
    let event_id = str_of(p, "eventId").unwrap_or_default().to_string();
    let Some(answer) = str_of(p, "answer").and_then(Answer::parse) else {
        // The schema admits only the three answers; parse_payload already refused any other.
        return reject_with(
            &doc,
            RejectReason::InternalError {
                reason: "an answer the schema admits was not recognised".into(),
            },
        );
    };
    // What a retry holds stable (VTI-PEV-034): the request's `idempotencyKey`, which a client
    // keeps across attempts of one operation; with none, the request's own `id`, which a
    // transport's resend keeps. Scoped to the caller, so two callers' keys never meet.
    let request_id = match super::idempotency::key_of(&doc) {
        Some(k) => format!("key:{}:{k}", auth.did),
        None => format!("id:{}:{}", auth.did, doc.id),
    };
    match inv::respond(state, auth, &ctx, &host, &event_id, answer, p, &request_id).await {
        Ok(done) => {
            audit(
                state,
                "events.invited.respond",
                &auth.did,
                &ctx,
                &host,
                &event_id,
            )
            .await;
            respond_as::<t::Response>(
                &doc,
                json!({
                    "registration": done.registration,
                    "event": done.event,
                    "receipt": done.receipt,
                }),
            )
        }
        Err(e) => refuse(&doc, e, &codes),
    }
}

#[cfg(test)]
#[path = "invited_events_tests.rs"]
mod tests;
