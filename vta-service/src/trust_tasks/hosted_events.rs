// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Events hosted by a person (`vta/events/*/0.1`, VTI-PEV-001 – 043; dtgwg-vti-spec
//! `10c-vta-events.md`): the principal's client creates, changes, publishes, cancels, deletes,
//! lists and shows the events this VTA holds under one of the principal's persona identifiers.
//!
//! Every task acts only in a trust context the caller has standing in (VTI-PEV-003). An event
//! held in a context the caller has no standing in is answered as one that does not exist
//! (VTI-PEV-001), and a listing never says another context holds anything. The domain logic
//! is [`crate::operations::hosted_events`].

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_common::error::AppError;
use vti_specs::vta::events as spec;

use crate::auth::AuthClaims;
use crate::operations::hosted_events::{self as ev, HostedEvent, UpdateRefusal, WhenRefusal};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared,
    reject_with, success_response,
};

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

/// An event that does not exist, or is held where the caller has no standing — one answer for
/// both (VTI-PEV-001), as the task's declared `notFound` (tt-tf #1431).
fn not_found(doc: &Doc, code: trust_tasks_rs::DeclaredErrorCode) -> TrustTaskOutcome {
    reject_declared(
        doc,
        code,
        "no event by this identifier is held where the caller has standing",
    )
}

/// Whether the caller has standing in any trust context at all. `vta/events/create` and
/// `vta/events/list` refuse a caller with none with `permissionDenied` (their processing item 2),
/// and answer one with standing elsewhere `notFound` for a context it has none in: what is held
/// there is not the caller's to learn of, so a context it may not see answers like one holding
/// nothing (VTI-PEV-001).
fn stands_anywhere(auth: &AuthClaims) -> bool {
    !matches!(auth.act_scope(), vta_sdk::acl::ActScope::None)
}

/// VTI-PEV-043: audited by reference — event, context, host — never a title, an answer or
/// access details.
async fn audit(state: &AppState, action: &str, actor: &str, event: &HostedEvent) {
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        actor,
        None,
        "success",
        Some(TRANSPORT_TRUST_TASK),
        Some(&event.context_id),
        Some(&format!("event {} host {}", event.event_id, event.host)),
    )
    .await;
}

/// The event `eventId` names, when the caller has standing where it is held.
async fn find(
    state: &AppState,
    auth: &AuthClaims,
    doc: &Doc,
    missing: trust_tasks_rs::DeclaredErrorCode,
) -> Result<HostedEvent, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    match ev::get(&state.calendar_ks, id).await {
        Ok(Some(e)) if auth.has_context_access(&e.context_id) => Ok(e),
        Ok(_) => Err(not_found(doc, missing)),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

fn when_refusal(
    doc: &Doc,
    r: WhenRefusal,
    zone: trust_tasks_rs::DeclaredErrorCode,
    invalid: trust_tasks_rs::DeclaredErrorCode,
) -> TrustTaskOutcome {
    match r {
        WhenRefusal::TimeZoneUnknown => reject_declared(
            doc,
            zone,
            "`when.timeZone` is not a zone this VTA's time zone database knows",
        ),
        WhenRefusal::Invalid(why) => reject_declared(doc, invalid, why),
    }
}

// ─── create, update, publish, cancel, delete ─────────────────────────────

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
    let ctx = str_of(p, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        if stands_anywhere(auth) {
            return not_found(&doc, t::error_codes::NOT_FOUND);
        }
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: "no standing in any trust context".into(),
            },
        );
    }
    // VTI-PEV-001: the host is an identifier this VTA holds for its principal, in this context.
    let host = str_of(p, "host").unwrap_or_default();
    match crate::operations::notifications::held_context_of(state, host).await {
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
    let registration = p.get("registration").cloned().unwrap_or(Value::Null);
    if let Err(r) = ev::check_when(p.get("when").unwrap_or(&Value::Null), &registration) {
        return when_refusal(
            &doc,
            r,
            t::error_codes::TIME_ZONE_UNKNOWN,
            t::error_codes::WHEN_INVALID,
        );
    }
    let event = ev::draft_from(p, std::time::SystemTime::from(Utc::now()));
    {
        let _g = ev::lock().await;
        if let Err(e) = ev::put(&state.calendar_ks, &event).await {
            return app_error_to_reject(&doc, e);
        }
    }
    audit(state, "events.create", &auth.did, &event).await;
    respond::<t::Response>(&doc, json!({ "event": event.to_wire(true) }))
}

pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::update::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let _g = ev::lock().await;
    let mut event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    match ev::apply_update(
        &mut event,
        &doc.payload,
        std::time::SystemTime::from(Utc::now()),
    ) {
        Ok(_raised) => {}
        Err(UpdateRefusal::Cancelled) => {
            return reject_declared(
                &doc,
                t::error_codes::EVENT_CANCELLED,
                "the event is cancelled and changes no more",
            );
        }
        Err(UpdateRefusal::RosterLocked) => {
            return reject_declared(
                &doc,
                t::error_codes::ROSTER_LOCKED,
                "the event is published, so its roster setting is fixed",
            );
        }
        Err(UpdateRefusal::When(r)) => {
            return when_refusal(
                &doc,
                r,
                t::error_codes::TIME_ZONE_UNKNOWN,
                t::error_codes::WHEN_INVALID,
            );
        }
    }
    if let Err(e) = ev::put(&state.calendar_ks, &event).await {
        return app_error_to_reject(&doc, e);
    }
    drop(_g);
    settle_after(state, &event.event_id).await;
    respond::<t::Response>(&doc, json!({ "event": event.to_wire(true) }))
}

pub(super) async fn handle_publish(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::publish::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let _g = ev::lock().await;
    let mut event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let now = Utc::now();
    if event.status != "draft" {
        return reject_declared(
            &doc,
            t::error_codes::NOT_DRAFT,
            "the event is already published or is cancelled",
        );
    }
    if event.ended(std::time::SystemTime::from(now)) {
        return reject_declared(&doc, t::error_codes::EVENT_ENDED, "the event's end is past");
    }
    // VTI-EVT-051: the roster setting is fixed from here on. VTI-PEV-013: publishing invites
    // nobody.
    event.status = "published".into();
    event.published_at = Some(std::time::SystemTime::from(now));
    event.updated_at = std::time::SystemTime::from(now);
    if let Err(e) = ev::put(&state.calendar_ks, &event).await {
        return app_error_to_reject(&doc, e);
    }
    drop(_g);
    audit(state, "events.publish", &auth.did, &event).await;
    settle_after(state, &event.event_id).await;
    respond::<t::Response>(&doc, json!({ "event": event.to_wire(true) }))
}

pub(super) async fn handle_cancel(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::cancel::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let _g = ev::lock().await;
    let mut event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let now = Utc::now();
    if event.status != "published" {
        return reject_declared(
            &doc,
            t::error_codes::NOT_PUBLISHED,
            "the event is a draft (delete it with vta/events/delete) or is already cancelled",
        );
    }
    if event.ended(std::time::SystemTime::from(now)) {
        return reject_declared(
            &doc,
            t::error_codes::EVENT_ENDED,
            "the event has already ended",
        );
    }
    // VTI-EVT-004: kept, with its registrations, so registrants see it was cancelled.
    event.status = "cancelled".into();
    event.sequence += 1;
    event.cancelled_at = Some(std::time::SystemTime::from(now));
    event.cancel_reason = str_of(&doc.payload, "reason").map(str::to_string);
    event.updated_at = std::time::SystemTime::from(now);
    if let Err(e) = ev::put(&state.calendar_ks, &event).await {
        return app_error_to_reject(&doc, e);
    }
    drop(_g);
    audit(state, "events.cancel", &auth.did, &event).await;
    settle_after(state, &event.event_id).await;
    respond::<t::Response>(&doc, json!({ "event": event.to_wire(true) }))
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
    let _g = ev::lock().await;
    let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    if event.status != "draft" {
        return reject_declared(
            &doc,
            t::error_codes::NOT_DRAFT,
            "the event is published or cancelled; cancel a published event with \
             vta/events/cancel",
        );
    }
    if let Err(e) =
        crate::operations::hosted_invitations::remove_for_event(&state.calendar_ks, &event).await
    {
        return app_error_to_reject(&doc, e);
    }
    if let Err(e) = ev::remove(&state.calendar_ks, &event).await {
        return app_error_to_reject(&doc, e);
    }
    drop(_g);
    audit(state, "events.delete", &auth.did, &event).await;
    respond::<t::Response>(&doc, json!({ "eventId": event.event_id, "deleted": true }))
}

// ─── list, show ──────────────────────────────────────────────────────────

fn instant(v: &Value, key: &str) -> Option<DateTime<Utc>> {
    str_of(v, key)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&Utc))
}

fn digest(s: &str) -> String {
    use sha2::Digest as _;
    hex::encode(&sha2::Sha256::digest(s.as_bytes())[..12])
}

/// An opaque offset cursor bound to the caller and the filters (`vta/events/list` item 5).
/// An opaque paging cursor bound to `who` and the filters (`binding`).
pub(super) fn cursor_token(who: &str, binding: &str, offset: usize) -> String {
    use base64::Engine as _;
    let tag = digest(&format!("{who}\0{binding}"));
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(format!("{tag}:{offset}"))
}

/// The offset a cursor from [`cursor_token`] names — `None` for one not issued to `who` for
/// these filters.
pub(super) fn cursor_offset(who: &str, binding: &str, cursor: Option<&str>) -> Option<usize> {
    let Some(c) = cursor else {
        return Some(0);
    };
    use base64::Engine as _;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(c)
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (tag, off) = s.split_once(':')?;
    if tag != digest(&format!("{who}\0{binding}")) {
        return None;
    }
    off.parse().ok()
}

pub(super) async fn handle_list(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let from = instant(p, "from");
    let to = instant(p, "to");
    if let (Some(f), Some(t_)) = (from, to)
        && (t_ <= f || t_ - f > Duration::days(400))
    {
        return reject_declared(
            &doc,
            t::error_codes::RANGE_INVALID,
            "`to` comes after `from`, at most 400 days later",
        );
    }
    let strings = |k: &str| -> Option<Vec<String>> {
        p.get(k).and_then(Value::as_array).map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
    };
    let named = strings("contextIds");
    // `vta/events/list` item 2: a named context the caller has no standing in is answered
    // `notFound`, the same whether or not anything is held there (VTI-PEV-001).
    if let Some(n) = named.as_deref()
        && n.iter().any(|c| !auth.has_context_access(c))
    {
        if !stands_anywhere(auth) {
            return reject_with(
                &doc,
                RejectReason::PermissionDenied {
                    reason: "no standing in any trust context".into(),
                },
            );
        }
        return not_found(&doc, t::error_codes::NOT_FOUND);
    }
    let statuses = strings("statuses").unwrap_or_default();
    // VTI-PEV-001 (`vta/events/list` item 3): only the contexts the caller has standing in.
    let contexts =
        match crate::operations::calendar::contexts_for(state, auth, named.as_deref()).await {
            Ok(c) => c,
            Err(e) => return app_error_to_reject(&doc, e),
        };
    let mut all = Vec::new();
    for ctx in &contexts {
        match ev::in_context(&state.calendar_ks, ctx).await {
            Ok(events) => all.extend(events),
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }
    all.retain(|e| statuses.is_empty() || statuses.contains(&e.status));
    all.retain(|e| match e.period() {
        Some((start, end)) => {
            from.is_none_or(|f| end > std::time::SystemTime::from(f))
                && to.is_none_or(|t_| start < std::time::SystemTime::from(t_))
        }
        None => from.is_none() && to.is_none(),
    });
    all.sort_by(|a, b| {
        (a.period().map(|p| p.0), &a.event_id).cmp(&(b.period().map(|p| p.0), &b.event_id))
    });
    let binding = format!("list|{contexts:?}|{from:?}|{to:?}|{statuses:?}");
    let Some(offset) = cursor_offset(&auth.did, &binding, str_of(p, "cursor")) else {
        return app_error_to_reject(
            &doc,
            AppError::Validation("this cursor is not this caller's for these filters".into()),
        );
    };
    let limit = p
        .get("limit")
        .and_then(Value::as_u64)
        .map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX))
        .clamp(1, 200);
    let start = offset.min(all.len());
    let end = (start + limit).min(all.len());
    // `vta/events/list` item 4: no access details in a listing.
    let mut body = json!({
        "items": all[start..end].iter().map(|e| e.to_wire(false)).collect::<Vec<_>>(),
    });
    if end < all.len() {
        body["nextCursor"] = json!(cursor_token(&auth.did, &binding, end));
    }
    respond::<t::Response>(&doc, body)
}

pub(super) async fn handle_show(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    use crate::operations::hosted_invitations as hi;
    let (invs, regs) = match (
        hi::invitations(&state.calendar_ks, &event).await,
        hi::registrations(&state.calendar_ks, &event).await,
    ) {
        (Ok(i), Ok(r)) => (i, r),
        (Err(e), _) | (_, Err(e)) => return app_error_to_reject(&doc, e),
    };
    let mut wire = event.to_wire(true);
    wire["goingCount"] = json!(hi::going_count(&regs));
    wire["invitationCount"] = json!(invs.iter().filter(|i| i.active()).count());
    wire["full"] = json!(hi::full(&event, &regs));
    let body = json!({
        "event": wire,
        "invitations": invs.iter().map(hi::Invitation::to_wire).collect::<Vec<_>>(),
    });
    respond::<t::Response>(&doc, body)
}

/// Settle the event's invitations after a change that may move them — a new revision on a
/// `sequence` change, a withdrawal on cancellation (VTI-PEV-012). A failure is left for the
/// sweeper's next pass.
async fn settle_after(state: &AppState, event_id: &str) {
    if let Err(e) = crate::operations::hosted_invitations::settle(state, event_id).await {
        tracing::warn!(event = %event_id, error = %e, "invitations not settled; the sweeper retries");
    }
}

#[cfg(test)]
#[path = "hosted_events_tests.rs"]
mod tests;
