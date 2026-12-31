//! The principal's personal agenda (`vta/calendar/agenda/{add,remove,list}/0.1`,
//! VTI-CAL-080 – 084; [`crate::operations::agenda`]).
//!
//! The agenda is held by this VTA alone and never sent anywhere (VTI-CAL-080). The community is
//! asked for a session (`vtc/events/sessions/show`) and, only where the principal asks, a seat
//! (`vtc/events/sessions/seats/{reserve,release}`), signed as the identifier the event is read
//! as (VTI-CAL-081, 083). A seat is audited by the session's reference; the agenda never is
//! (VTI-CAL-084).
//!
//! An `anonymous` event's seat is made with the attestation operation `seatReserve` (or
//! `seatRelease`) by the member's events engine and returned to the client as `document`, which
//! sends it from a connection that does not name the member (VTI-CAL-083, VTI-EVT-214); the item
//! holds the seat as `requested`. An anonymous registration is never named by the community, so
//! the calendar holds no `going` entry for such an event: `add` reads the event to learn its
//! roster is `anonymous`, and leaves whether the registration holding the tag is `going` to the
//! community, which refuses the seat request `notGoing` where it is not.

use serde_json::{Value, json};
use trust_tasks_rs::TrustTaskCode;
use vti_specs::vta::calendar as spec;

use super::super::helpers::reject_with_code;
use super::{
    Doc, TrustTaskOutcome, app_error_to_reject, audit, cursor_for, denied, foreign_cursor,
    limit_of, offset_of, page, parse_payload, reject_declared, respond, str_of,
};
use crate::auth::AuthClaims;
use crate::operations::agenda::{self as ag, AgendaItem, Asked, Seat};
use crate::operations::calendar as cal;
use crate::operations::pcs_member::Operation;
use crate::server::AppState;

/// The context the payload names: one the caller has standing in, and one the VTA holds.
async fn held_context(
    state: &AppState,
    auth: &AuthClaims,
    doc: &Doc,
    unknown: trust_tasks_rs::DeclaredErrorCode,
) -> Result<String, TrustTaskOutcome> {
    let ctx = str_of(&doc.payload, "contextId").unwrap_or_default();
    if !auth.has_context_access(ctx) {
        return Err(denied(doc, "no standing in this trust context"));
    }
    let held = vta_support::contexts::list_contexts(&state.contexts_ks)
        .await
        .map_err(|e| app_error_to_reject(doc, e))?;
    if !held.iter().any(|c| c.id == ctx) {
        return Err(reject_declared(
            doc,
            unknown,
            "this VTA holds no trust context by this identifier",
        ));
    }
    Ok(ctx.to_string())
}

/// The calendar reads this context's communities (VTI-CAL-010).
async fn syncing(state: &AppState, ctx: &str) -> Result<bool, vti_common::error::AppError> {
    Ok(cal::settings(&state.calendar_ks, ctx).await?.sync)
}

/// A community's refusal, carried unchanged (VTI-CAL-083).
fn refused(doc: &Doc, declared: trust_tasks_rs::DeclaredErrorCode, code: &str) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        TrustTaskCode::Extended {
            slug: declared.namespace().to_string(),
            local: declared.local().to_string(),
        },
        format!("the community refused the seat request: {code}"),
        Some(json!({ "code": code })),
    )
}

/// `vta/calendar/agenda/add/0.1` (items 1 – 5).
pub(in crate::trust_tasks) async fn handle_agenda_add(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::agenda::add::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    // Item 1.
    let ctx = match held_context(state, auth, &doc, t::error_codes::CONTEXT_UNKNOWN).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match syncing(state, &ctx).await {
        Ok(true) => {}
        Ok(false) => {
            return reject_declared(
                &doc,
                t::error_codes::SYNC_OFF,
                "the agenda is read with the calendar; turn sync on for this context first",
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }
    let p = doc.payload.clone();
    let community = str_of(&p, "community").unwrap_or_default().to_string();
    let event = str_of(&p, "eventId").unwrap_or_default().to_string();
    let session = str_of(&p, "sessionId").unwrap_or_default().to_string();
    let reserve = p.get("reserveSeat").and_then(Value::as_bool) == Some(true);
    let ks = &state.calendar_ks;
    // Item 4: a repeat answers the item unchanged.
    match ag::get(ks, &ctx, &community, &event, &session).await {
        Ok(Some(item)) => {
            let entry = ag::entry_of(state, &ctx, &community, &event)
                .await
                .ok()
                .flatten();
            return respond::<t::Response>(&doc, json!({ "item": item.to_wire(entry.as_ref()) }));
        }
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, e),
    }
    // Item 2: read as the identifier the event is read as (VTI-CAL-011, 081).
    let not_found = || {
        reject_declared(
            &doc,
            t::error_codes::NOT_FOUND,
            "the community answered no such session, or you may not see its event",
        )
    };
    // The event as the calendar holds it names the identity its registration was made by — the
    // membership, or a persona the calendar reads as (VTI-CAL-015); the session is read, and a
    // seat reserved, as that identity alone (VTI-CAL-081, 083).
    let held = match ag::entry_of(state, &ctx, &community, &event).await {
        Ok(e) => e,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let m = match held {
        Some(e) => crate::operations::calendar::Membership {
            community: community.clone(),
            identifier: e.identifier,
        },
        None => match ag::membership(state, &ctx, &community).await {
            Ok(Some(m)) => m,
            Ok(None) => return not_found(),
            Err(e) => return app_error_to_reject(&doc, e),
        },
    };
    let auth_bg = ag::acting_as(&ctx);
    let read = match ag::ask(
        state,
        &auth_bg,
        &m,
        ag::SESSION_SHOW_TYPE,
        json!({ "sessionId": session }),
    )
    .await
    {
        Asked::Answered(p) => p.get("session").cloned().unwrap_or(Value::Null),
        Asked::Refused(_) => return not_found(),
        Asked::Unreachable(why) => {
            return reject_declared(
                &doc,
                t::error_codes::COMMUNITY_UNREACHABLE,
                format!("the community did not answer: {why}"),
            );
        }
    };
    if read.get("eventId").and_then(Value::as_str) != Some(event.as_str()) {
        return not_found();
    }
    let entry = match ag::entry_of(state, &ctx, &community, &event).await {
        Ok(e) => e,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // An anonymous registration is never named by the community, so the calendar holds no
    // `going` entry for an anonymous event: that event is read as the community shows it, and
    // its seat is the community's to refuse (VTI-CAL-083).
    let mut anonymous: Option<Value> = None;
    if entry.as_ref().is_none_or(|e| e.status() != "going") {
        match ag::anonymous_event(state, &auth_bg, &m, &event).await {
            Ok(Some(ev)) => anonymous = Some(ev),
            Ok(None) | Err(Asked::Refused(_)) | Err(Asked::Answered(_)) => {
                return reject_declared(
                    &doc,
                    t::error_codes::NOT_GOING,
                    "a session goes on the agenda only for an event you are going to",
                );
            }
            Err(Asked::Unreachable(why)) => {
                return reject_declared(
                    &doc,
                    t::error_codes::COMMUNITY_UNREACHABLE,
                    format!("the community did not answer: {why}"),
                );
            }
        }
    }
    // The community has been asked, more than once perhaps: what follows is done for the
    // caller. Once a seat is reserved the item is recorded whatever changes after it.
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        return app_error_to_reject(&doc, e);
    }
    // Item 3.
    let mut seat = Seat::None;
    let mut session_now = read;
    let mut document = None;
    if reserve && let Some(ev) = &anonymous {
        if !ag::has_seats(&session_now) {
            return reject_declared(
                &doc,
                t::error_codes::NO_SEATS,
                "this session has no seats: anyone going to the event may come",
            );
        }
        // Made here, sent by the client from a connection that does not name the member
        // (VTI-EVT-214): the seat is requested until the community's answer is read back.
        match anonymous_seat(
            state,
            auth,
            &ctx,
            &community,
            ev,
            &session,
            Operation::SeatReserve,
        )
        .await
        {
            Ok(d) => {
                document = Some(d);
                seat = Seat::Requested;
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
    } else if reserve {
        if !ag::has_seats(&session_now) {
            return reject_declared(
                &doc,
                t::error_codes::NO_SEATS,
                "this session has no seats: anyone going to the event may come",
            );
        }
        match ag::ask_for(
            state,
            &auth_bg,
            auth,
            &m,
            ag::SEAT_RESERVE_TYPE,
            json!({ "sessionId": session }),
        )
        .await
        {
            Asked::Answered(p) => {
                if let Some(s) = p.get("session") {
                    session_now = s.clone();
                }
                seat = Seat::Held;
            }
            Asked::Refused(code) => {
                return refused(&doc, t::error_codes::COMMUNITY_REFUSED, &code);
            }
            Asked::Unreachable(why) => {
                return reject_declared(
                    &doc,
                    t::error_codes::COMMUNITY_UNREACHABLE,
                    format!("the community did not answer: {why}"),
                );
            }
        }
    }
    // Item 4: held here alone.
    let now = crate::clock::now();
    let item = AgendaItem {
        context_id: ctx.clone(),
        community: community.clone(),
        identifier: m.identifier.clone(),
        event_id: event.clone(),
        session_id: session.clone(),
        session: session_now,
        seat,
        added_at: now,
        read_at: now,
        fired_for: None,
        fired: Vec::new(),
    };
    if let Err(e) = ag::put(ks, &item).await {
        return app_error_to_reject(&doc, e);
    }
    // Item 5: a seat, by the session's reference; never the agenda itself.
    if seat != Seat::None {
        audit(
            state,
            if seat == Seat::Held {
                "calendar.agenda.seat.reserve"
            } else {
                "calendar.agenda.seat.request"
            },
            &auth.did,
            Some(&ctx),
            &format!("session {session}"),
        )
        .await;
    }
    let mut out = json!({ "item": item.to_wire(entry.as_ref()) });
    if let Some(d) = document {
        out["document"] = d;
    }
    respond::<t::Response>(&doc, out)
}

/// The signed `vtc/events/sessions/seats/anonymous/{reserve,release}` document for `session` of
/// the anonymous event `ev`, made by the member's events engine with a key made for it alone
/// (VTI-CAL-083, VTI-EVT-309). Never sent from here.
async fn anonymous_seat(
    state: &AppState,
    auth: &AuthClaims,
    ctx: &str,
    community: &str,
    ev: &Value,
    session: &str,
    operation: Operation,
) -> Result<Value, vti_common::error::AppError> {
    let caller = crate::operations::pcs::Caller {
        auth,
        did: &auth.did,
        channel: super::TRANSPORT_TRUST_TASK,
    };
    crate::operations::pcs_member::attest(
        state,
        &caller,
        auth,
        ctx,
        community,
        ev,
        operation,
        &json!({ "sessionId": session }),
        None,
    )
    .await
    .map(|(document, _tag)| document)
    .map_err(|e| match e {
        crate::operations::pcs::PcsError::App(a) => a,
        other => vti_common::error::AppError::Validation(format!(
            "the member's events engine cannot make the seat request: {other}"
        )),
    })
}

/// `vta/calendar/agenda/remove/0.1` (items 1 – 3).
pub(in crate::trust_tasks) async fn handle_agenda_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::agenda::remove::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    // Item 1.
    let ctx = match held_context(state, auth, &doc, t::error_codes::CONTEXT_UNKNOWN).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let p = doc.payload.clone();
    let community = str_of(&p, "community").unwrap_or_default().to_string();
    let event = str_of(&p, "eventId").unwrap_or_default().to_string();
    let session = str_of(&p, "sessionId").unwrap_or_default().to_string();
    let keep = p.get("keepSeat").and_then(Value::as_bool) == Some(true);
    let ks = &state.calendar_ks;
    let item = match ag::get(ks, &ctx, &community, &event, &session).await {
        Ok(Some(i)) => i,
        Ok(None) => {
            return reject_declared(
                &doc,
                t::error_codes::NOT_FOUND,
                "this session is not on your agenda in this context",
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // Item 2: a held seat goes with it, unless asked to keep it.
    let mut released = false;
    if item.seat == Seat::Held && !keep {
        match syncing(state, &ctx).await {
            Ok(true) => {}
            Ok(false) => {
                return reject_declared(
                    &doc,
                    t::error_codes::SYNC_OFF,
                    "the seat is released with the calendar's reads; turn sync on for this \
                     context first, or keep the seat",
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
        let m = cal::Membership {
            community: item.community.clone(),
            identifier: item.identifier.clone(),
        };
        match ag::ask_for(
            state,
            &ag::acting_as(&ctx),
            auth,
            &m,
            ag::SEAT_RELEASE_TYPE,
            json!({ "sessionId": session }),
        )
        .await
        {
            Asked::Answered(p) => {
                released = p.get("changed").and_then(Value::as_bool) == Some(true);
            }
            Asked::Refused(code) => {
                return refused(&doc, t::error_codes::COMMUNITY_REFUSED, &code);
            }
            Asked::Unreachable(why) => {
                return reject_declared(
                    &doc,
                    t::error_codes::COMMUNITY_UNREACHABLE,
                    format!("the community did not answer: {why}"),
                );
            }
        }
    }
    // On an anonymous event the release is made here and returned for the client to send
    // (VTI-CAL-083): the community never learns whose seat it was.
    let mut document = None;
    if item.seat == Seat::Requested && !keep {
        let m = cal::Membership {
            community: item.community.clone(),
            identifier: item.identifier.clone(),
        };
        let ev = match ag::anonymous_event(state, &ag::acting_as(&ctx), &m, &event).await {
            Ok(Some(ev)) => ev,
            Ok(None) | Err(Asked::Refused(_)) | Err(Asked::Answered(_)) => {
                return reject_declared(
                    &doc,
                    t::error_codes::NOT_FOUND,
                    "the community no longer shows this session's anonymous event",
                );
            }
            Err(Asked::Unreachable(why)) => {
                return reject_declared(
                    &doc,
                    t::error_codes::COMMUNITY_UNREACHABLE,
                    format!("the community did not answer: {why}"),
                );
            }
        };
        // The community was asked for the event.
        if let Err(e) = crate::auth::standing::recheck(auth).await {
            return app_error_to_reject(&doc, e);
        }
        match anonymous_seat(
            state,
            auth,
            &ctx,
            &item.community,
            &ev,
            &session,
            Operation::SeatRelease,
        )
        .await
        {
            Ok(d) => document = Some(d),
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }
    // Item 3.
    if let Err(e) = ag::remove(ks, &item).await {
        return app_error_to_reject(&doc, e);
    }
    if released {
        audit(
            state,
            "calendar.agenda.seat.release",
            &auth.did,
            Some(&ctx),
            &format!("session {session}"),
        )
        .await;
    }
    let mut out = json!({ "removed": true });
    if item.seat == Seat::Held && !keep {
        out["seatReleased"] = json!(released);
    }
    if let Some(d) = document {
        out["document"] = d;
    }
    respond::<t::Response>(&doc, out)
}

/// `vta/calendar/agenda/list/0.1` (items 1, 2): what the VTA holds, sending nothing anywhere.
pub(in crate::trust_tasks) async fn handle_agenda_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::agenda::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let ctx = match held_context(state, auth, &doc, t::error_codes::CONTEXT_UNKNOWN).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let event = str_of(&doc.payload, "eventId");
    let all = match ag::items(&state.calendar_ks, &ctx).await {
        Ok(items) => items
            .into_iter()
            .filter(|i| event.is_none_or(|e| i.event_id == e))
            .collect::<Vec<_>>(),
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let binding = format!("agenda|{ctx}|{}", event.unwrap_or_default());
    let Ok(offset) = offset_of(auth, &binding, str_of(&doc.payload, "cursor")) else {
        return foreign_cursor(&doc);
    };
    let (items, next) = page(&all, offset, limit_of(&doc.payload, 200));
    let mut wire = Vec::with_capacity(items.len());
    for i in &items {
        let entry = ag::entry_of(state, &ctx, &i.community, &i.event_id)
            .await
            .ok()
            .flatten();
        wire.push(i.to_wire(entry.as_ref()));
    }
    let mut body = json!({ "items": wire });
    if let Some(n) = next {
        body["nextCursor"] = json!(cursor_for(auth, &binding, n));
    }
    respond::<t::Response>(&doc, body)
}
