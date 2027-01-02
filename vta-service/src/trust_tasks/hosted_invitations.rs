// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Invitations to, and registrations for, events hosted by a person (`vta/events/*/0.1`,
//! VTI-PEV-010 – 031).
//!
//! Two kinds of caller, kept apart:
//!
//! - **The principal's client** (`invitations/send`, `invitations/revoke`,
//!   `registrations/list`, `registrations/decide`) acts in a trust context it has standing in
//!   (VTI-PEV-003), through the ordinary dispatch spine.
//! - **An invitee** (`invitee/*`) reaches the VTA only through the host's collected
//!   identifier (VTI-NTF-087's exception for this chapter): the collector proves the sender,
//!   charges the request to the budget for senders without standing (VTI-PEV-021), and signs
//!   the answer as the host. Here the request is accepted only from the identifier an
//!   invitation in force names, for the event it names — every other request is answered as an
//!   event that does not exist (VTI-PEV-020, VTI-PEV-040).

use crate::clock;
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask};
use vta_sdk::notifications::identity;
use vti_specs::vta::events as spec;

use crate::auth::AuthClaims;
use crate::operations::hosted_events::{self as ev, HostedEvent};
use crate::operations::hosted_invitations::{self as hi, Invitation, Registration};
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

fn not_found(doc: &Doc, code: DeclaredErrorCode) -> TrustTaskOutcome {
    reject_declared(
        doc,
        code,
        "no event by this identifier is held where the caller has standing",
    )
}

/// VTI-PEV-043: by reference, never a title, an answer, a note or access details.
async fn audit(state: &AppState, action: &str, actor: &str, e: &HostedEvent, what: &str) {
    vta_audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        actor,
        None,
        "success",
        Some(TRANSPORT_TRUST_TASK),
        Some(&e.context_id),
        Some(&format!("event {} {what}", e.event_id)),
    )
    .await;
}

async fn find(
    state: &AppState,
    auth: &AuthClaims,
    doc: &Doc,
    missing: DeclaredErrorCode,
) -> Result<HostedEvent, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    match ev::get(&state.calendar_ks, id).await {
        Ok(Some(e)) if auth.has_context_access(&e.context_id) => Ok(e),
        Ok(_) => Err(not_found(doc, missing)),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

// ─── the principal's client ──────────────────────────────────────────────

pub(super) async fn handle_invitations_send(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitations::send::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let invitees: Vec<String> = doc.payload["invitees"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let now = clock::now();
    let event = {
        let _g = ev::lock().await;
        let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
            Ok(e) => e,
            Err(r) => return r,
        };
        if event.ended(now) {
            return reject_declared(&doc, t::error_codes::EVENT_ENDED, "the event has ended");
        }
        if event.status != "published" {
            return reject_declared(
                &doc,
                t::error_codes::NOT_PUBLISHED,
                "invite to a published event",
            );
        }
        // VTI-PEV-010: every invitee is a contact of the host, or nobody is invited.
        let mut strangers = Vec::new();
        for who in &invitees {
            match hi::is_contact(state, &event.context_id, &event.host, who).await {
                Ok(true) => {}
                Ok(false) => strangers.push(who.clone()),
                Err(e) => return app_error_to_reject(&doc, e),
            }
        }
        if !strangers.is_empty() {
            return super::helpers::reject_with_code(
                &doc,
                trust_tasks_rs::TrustTaskCode::Extended {
                    slug: t::error_codes::NOT_CONTACT.namespace().to_string(),
                    local: t::error_codes::NOT_CONTACT.local().to_string(),
                },
                "not every invitee is a contact of the host in this trust context; nobody was \
                 invited",
                Some(json!({ "invitees": strangers })),
            );
        }
        event
    };
    let mut out = Vec::new();
    {
        let _g = ev::lock().await;
        // Nobody is invited where one still has to be told of too many withdrawals.
        for who in &invitees {
            match hi::invitation_for(&state.calendar_ks, &event, who).await {
                Ok(Some(held)) if !held.active() && !held.can_invite_again(&event) => {
                    return app_error_to_reject(
                        &doc,
                        vti_common::error::AppError::Conflict(format!(
                            "`{who}` was invited and revoked {} times and could not be told of \
                             any withdrawal yet; nobody was invited",
                            hi::MAX_OWED + 1
                        )),
                    );
                }
                Ok(_) => {}
                Err(e) => return app_error_to_reject(&doc, e),
            }
        }
        for who in &invitees {
            // VTI-PEV-011: the invitation is recorded before anything is sent.
            let inv = match hi::invitation_for(&state.calendar_ks, &event, who).await {
                Ok(Some(mut held)) if !held.active() => {
                    // Re-activated: a fresh notification.
                    held.invite_again(&event, now);
                    held
                }
                Ok(Some(held)) => {
                    out.push(held.to_wire());
                    continue;
                }
                Ok(None) => hi::new_invitation(&event, who, now),
                Err(e) => return app_error_to_reject(&doc, e),
            };
            if let Err(e) = hi::put_invitation(&state.calendar_ks, &inv).await {
                return app_error_to_reject(&doc, e);
            }
            audit(
                state,
                "events.invite",
                &auth.did,
                &event,
                &format!("invitation {}", inv.invitation_id),
            )
            .await;
            out.push(inv.to_wire());
        }
    }
    hi::settle_soon(state, &event.event_id);
    respond::<t::Response>(&doc, json!({ "invitations": out }))
}

pub(super) async fn handle_invitations_revoke(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitations::revoke::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let id = str_of(&doc.payload, "invitationId").unwrap_or_default();
    let (event, inv) = {
        let _g = ev::lock().await;
        let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
            Ok(e) => e,
            Err(r) => return r,
        };
        let invs = match hi::invitations(&state.calendar_ks, &event).await {
            Ok(i) => i,
            Err(e) => return app_error_to_reject(&doc, e),
        };
        let Some(mut inv) = invs.into_iter().find(|i| i.invitation_id == id) else {
            return not_found(&doc, t::error_codes::NOT_FOUND);
        };
        if inv.active() {
            inv.status = "revoked".into();
            inv.updated_at = clock::now();
            if let Err(e) = hi::put_invitation(&state.calendar_ks, &inv).await {
                return app_error_to_reject(&doc, e);
            }
            audit(
                state,
                "events.invite.revoke",
                &auth.did,
                &event,
                &format!("invitation {}", inv.invitation_id),
            )
            .await;
        }
        (event, inv)
    };
    // VTI-PEV-012: its notification is withdrawn.
    hi::settle_soon(state, &event.event_id);
    respond::<t::Response>(&doc, json!({ "invitation": inv.to_wire() }))
}

pub(super) async fn handle_registrations_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::registrations::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let statuses: Vec<String> = doc.payload["statuses"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let regs = match hi::registrations(&state.calendar_ks, &event).await {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // Oldest first; the waitlist in queue order.
    let mut items: Vec<&Registration> = regs
        .iter()
        .filter(|r| statuses.is_empty() || statuses.contains(&r.status))
        .collect();
    items.sort_by_key(|r| {
        (
            r.status == "waitlisted",
            if r.status == "waitlisted" {
                r.waitlisted_at
            } else {
                Some(r.created_at)
            },
            r.registration_id.clone(),
        )
    });
    let binding = format!("reglist|{}|{statuses:?}", event.event_id);
    let Some(offset) =
        super::hosted_events::cursor_offset(&auth.did, &binding, str_of(&doc.payload, "cursor"))
    else {
        return app_error_to_reject(
            &doc,
            vti_common::error::AppError::Validation(
                "this cursor is not this caller's for these filters".into(),
            ),
        );
    };
    let limit = doc.payload["limit"]
        .as_u64()
        .map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX))
        .clamp(1, 200);
    let start = offset.min(items.len());
    let end = (start + limit).min(items.len());
    let mut body = json!({
        "items": items[start..end]
            .iter()
            .map(|r| r.to_wire(hi::position(&regs, r)))
            .collect::<Vec<_>>(),
    });
    if end < items.len() {
        body["nextCursor"] = json!(super::hosted_events::cursor_token(&auth.did, &binding, end));
    }
    respond::<t::Response>(&doc, body)
}

pub(super) async fn handle_registrations_decide(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::registrations::decide::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let reg_id = str_of(p, "registrationId").unwrap_or_default();
    let decision = str_of(p, "decision").unwrap_or_default();
    let note = str_of(p, "note").map(str::to_string);
    let now = clock::now();
    let _g = ev::lock().await;
    let event = match find(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    if event.status == "cancelled" {
        return reject_declared(
            &doc,
            t::error_codes::EVENT_CANCELLED,
            "the event is cancelled",
        );
    }
    let mut regs = match hi::registrations(&state.calendar_ks, &event).await {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let Some(i) = regs.iter().position(|r| r.registration_id == reg_id) else {
        return not_found(&doc, t::error_codes::NOT_FOUND);
    };
    let pending = regs[i].status == "pending";
    let held = matches!(
        regs[i].status.as_str(),
        "going" | "maybe" | "pending" | "waitlisted"
    );
    match decision {
        "accept" | "decline" if !pending => {
            return reject_declared(
                &doc,
                t::error_codes::NOT_PENDING,
                "only a pending registration is accepted or declined",
            );
        }
        "remove" if !held => {
            return reject_declared(
                &doc,
                t::error_codes::NOT_PENDING,
                "the registration holds nothing to remove",
            );
        }
        _ => {}
    }
    let waitlist = event.registration["waitlist"].as_bool() == Some(true);
    match decision {
        "accept" => {
            let others: u64 = hi::going_count(&regs);
            let need = 1 + regs[i].guests;
            let fits = hi::capacity(&event).is_none_or(|c| others + need <= c);
            if fits {
                regs[i].status = "going".into();
            } else if waitlist {
                regs[i].status = "waitlisted".into();
                regs[i].waitlisted_at = Some(now);
            } else {
                return reject_declared(&doc, t::error_codes::FULL, "the event is full");
            }
        }
        "decline" => regs[i].status = "declined".into(),
        _ => {
            regs[i].status = "removed".into();
            regs[i].waitlisted_at = None;
        }
    }
    regs[i].note = note;
    regs[i].updated_at = now;
    regs[i].event_sequence = event.sequence;
    let mut changed = vec![regs[i].registration_id.clone()];
    changed.extend(hi::promote(&event, &mut regs, now));
    for r in regs.iter().filter(|r| changed.contains(&r.registration_id)) {
        if let Err(e) = hi::put_registration(&state.calendar_ks, r).await {
            return app_error_to_reject(&doc, e);
        }
    }
    audit(
        state,
        "events.registration.decide",
        &auth.did,
        &event,
        &format!("registration {reg_id} {decision}"),
    )
    .await;
    let reg = &regs[i];
    respond::<t::Response>(
        &doc,
        json!({
            "registration": reg.to_wire(hi::position(&regs, reg)),
            "event": hi::event_ref(&event),
        }),
    )
}

// ─── invitees, through the host's collected identifier ───────────────────

/// Who an invitee request reached and who proved it: the host the collector holds, and the
/// transport-proven sender.
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) struct InviteeCall<'a> {
    pub context_id: &'a str,
    pub host: &'a str,
    pub sender: &'a str,
}

/// The event `doc` names, held under this host, published or cancelled — and the sender's
/// invitation of it. `None` for anything an invitee must be told does not exist (VTI-PEV-020,
/// VTI-PEV-040): no such event, another host's, a draft, or no invitation naming the sender.
async fn invitee_event(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: &Doc,
) -> Result<Option<(HostedEvent, Option<Invitation>)>, vti_common::error::AppError> {
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    let Some(e) = ev::get(&state.calendar_ks, id).await? else {
        return Ok(None);
    };
    if e.context_id != call.context_id
        || identity(&e.host) != identity(call.host)
        || e.status == "draft"
    {
        return Ok(None);
    }
    let inv = hi::invitation_for(&state.calendar_ks, &e, call.sender).await?;
    Ok(Some((e, inv)))
}

/// [`invitee_event`] for every task but withdraw: the invitation must be in force.
async fn invited(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: &Doc,
    missing: DeclaredErrorCode,
) -> Result<HostedEvent, TrustTaskOutcome> {
    match invitee_event(state, call, doc).await {
        Ok(Some((e, Some(inv)))) if inv.active() => Ok(e),
        Ok(_) => Err(not_found(doc, missing)),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

/// `VtaEventInviteeView`: no access details, no counts, no other invitee (VTI-PEV-041).
fn invitee_view(e: &HostedEvent, regs: &[Registration]) -> Value {
    let mut v = json!({
        "eventId": e.event_id,
        "host": e.host,
        "kind": e.kind,
        "status": e.status,
        "title": e.title,
        "when": e.when,
        "registration": e.registration,
        "roster": e.roster,
        "sequence": e.sequence,
        "full": hi::full(e, regs),
    });
    for (k, val) in [
        ("description", e.description.as_ref().map(|s| json!(s))),
        ("placeSummary", e.place_summary.as_ref().map(|s| json!(s))),
        (
            "suggestedReminderMinutes",
            e.suggested_reminder_minutes.clone(),
        ),
        ("cancelReason", e.cancel_reason.as_ref().map(|s| json!(s))),
    ] {
        if let Some(val) = val {
            v[k] = val;
        }
    }
    v
}

/// VTI-PEV-024: under `visible`, to a registrant who is `going` or `maybe`, the others who are,
/// by display name or none — never an identifier.
fn roster_for(e: &HostedEvent, regs: &[Registration], me: Option<&Registration>) -> Option<Value> {
    let me = me?;
    if e.roster != "visible" || !matches!(me.status.as_str(), "going" | "maybe") {
        return None;
    }
    Some(Value::Array(
        regs.iter()
            .filter(|r| {
                r.registration_id != me.registration_id
                    && matches!(r.status.as_str(), "going" | "maybe")
            })
            .map(|r| {
                let mut entry = json!({ "status": r.status, "guests": r.guests });
                if let Some(n) = &r.display_name {
                    entry["displayName"] = json!(n);
                }
                entry
            })
            .collect(),
    ))
}

#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) async fn handle_invitee_show(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let e = match invited(state, call, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    let regs = match hi::registrations(&state.calendar_ks, &e).await {
        Ok(r) => r,
        Err(err) => return app_error_to_reject(&doc, err),
    };
    let mine = regs
        .iter()
        .find(|r| identity(&r.registrant_did) == identity(call.sender));
    let mut body = json!({ "event": invitee_view(&e, &regs) });
    if let Some(r) = mine {
        body["registration"] = r.to_wire(hi::position(&regs, r));
    }
    if let Some(roster) = roster_for(&e, &regs, mine) {
        body["roster"] = roster;
    }
    respond::<t::Response>(&doc, body)
}

/// Check an invitee's answers against the event's questions (VTI-EVT-034).
fn answers_ok(e: &HostedEvent, answers: Option<&Value>) -> Result<(), String> {
    let questions = e.registration["questions"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let given = answers.and_then(Value::as_object);
    if let Some(given) = given {
        for k in given.keys() {
            if !questions.iter().any(|q| q["questionId"] == k.as_str()) {
                return Err(format!("`{k}` answers no question of this event"));
            }
        }
    }
    for q in &questions {
        let id = q["questionId"].as_str().unwrap_or_default();
        let a = given.and_then(|g| g.get(id));
        match a {
            None if q["required"].as_bool() == Some(true) => {
                return Err(format!("`{id}` must be answered"));
            }
            None => {}
            Some(a) => {
                let ok = match q["kind"].as_str() {
                    Some("boolean") => a.is_boolean(),
                    Some("choice") => a.as_str().is_some_and(|s| {
                        q["choices"]
                            .as_array()
                            .is_some_and(|c| c.iter().any(|x| x == s))
                    }),
                    _ => a.as_str().is_some_and(|s| s.chars().count() <= 500),
                };
                if !ok {
                    return Err(format!("`{id}` is not an answer this question takes"));
                }
            }
        }
    }
    Ok(())
}

fn instant(v: &Value) -> Option<SystemTime> {
    v.as_str().and_then(clock::parse)
}

#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) async fn handle_invitee_register(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::register::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let now = clock::now();
    let _g = ev::lock().await;
    let e = match invited(state, call, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.status == "cancelled" {
        return reject_declared(
            &doc,
            t::error_codes::EVENT_CANCELLED,
            "the event is cancelled",
        );
    }
    let settings = &e.registration;
    let mode = settings["mode"].as_str().unwrap_or("closed");
    if mode == "closed" {
        return reject_declared(
            &doc,
            t::error_codes::NOT_OPEN,
            "the event takes no registrations",
        );
    }
    let opens = instant(&settings["opensAt"]).or(e.published_at);
    let closes = instant(&settings["closesAt"]).or_else(|| e.period().map(|(s, _)| s));
    let now_at = now;
    if opens.is_some_and(|o| now_at < o) || closes.is_some_and(|c| now_at >= c) {
        return reject_declared(
            &doc,
            t::error_codes::WINDOW_CLOSED,
            "registration is not open at this time",
        );
    }
    let mut regs = match hi::registrations(&state.calendar_ks, &e).await {
        Ok(r) => r,
        Err(err) => return app_error_to_reject(&doc, err),
    };
    let existing = regs
        .iter()
        .position(|r| identity(&r.registrant_did) == identity(call.sender));
    let status = str_of(p, "status").unwrap_or("going");
    if status == "maybe" && mode == "approval" {
        return reject_declared(
            &doc,
            t::error_codes::MAYBE_NOT_ACCEPTED,
            "the host decides registrations for this event; register `going`",
        );
    }
    let guests = p["guests"]
        .as_u64()
        .unwrap_or_else(|| existing.map_or(0, |i| regs[i].guests));
    if guests > settings["plusOnes"].as_u64().unwrap_or(0) {
        return reject_declared(
            &doc,
            t::error_codes::TOO_MANY_GUESTS,
            "more guests than the event allows",
        );
    }
    let answers = p
        .get("answers")
        .cloned()
        .or_else(|| existing.and_then(|i| regs[i].answers.clone()));
    if let Err(why) = answers_ok(&e, answers.as_ref()) {
        return reject_declared(&doc, t::error_codes::ANSWERS_INVALID, why);
    }
    let coc = str_of(p, "codeOfConductAcknowledged").map(str::to_string);
    if let Some(want) = settings["codeOfConduct"]["sha256"].as_str()
        && coc.as_deref() != Some(want)
    {
        return reject_declared(
            &doc,
            t::error_codes::CODE_OF_CONDUCT_REQUIRED,
            "acknowledge the event's code of conduct by its sha256",
        );
    }
    // A host's decision stands: a declined or removed registration is not reopened by its
    // registrant (VTI-EVT-032).
    if let Some(i) = existing
        && matches!(regs[i].status.as_str(), "declined" | "removed")
    {
        return reject_declared(
            &doc,
            t::error_codes::HOST_DECIDED,
            "the host decided this registration",
        );
    }
    let display_name = str_of(p, "displayName").map(str::to_string);
    let was_created = existing.is_none();
    let i = match existing {
        Some(i) => i,
        None => {
            regs.push(Registration {
                registration_id: hi::new_registration_id(),
                event_id: e.event_id.clone(),
                context_id: e.context_id.clone(),
                registrant_did: call.sender.to_string(),
                display_name: None,
                status: "withdrawn".into(),
                guests: 0,
                answers: None,
                code_of_conduct_acknowledged: None,
                waitlisted_at: None,
                roster: e.roster.clone(),
                event_sequence: e.sequence,
                note: None,
                created_at: now,
                updated_at: now,
            });
            regs.len() - 1
        }
    };
    let before = regs[i].clone();
    // Decide the status (VTI-EVT-031 – 033): `maybe` holds no place; `going` takes one where
    // it fits, waits where the event keeps a waitlist, else is refused; `approval` waits for
    // the host.
    let new_status = if status == "maybe" {
        "maybe".to_string()
    } else if mode == "approval" && !matches!(before.status.as_str(), "going" | "waitlisted") {
        "pending".to_string()
    } else if before.status == "waitlisted" {
        "waitlisted".to_string()
    } else {
        let others: u64 = regs
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, r)| r.places())
            .sum();
        if hi::capacity(&e).is_none_or(|c| others + 1 + guests <= c) {
            "going".to_string()
        } else if settings["waitlist"].as_bool() == Some(true) {
            "waitlisted".to_string()
        } else {
            if was_created {
                regs.pop();
            }
            return reject_declared(&doc, t::error_codes::FULL, "the event is full");
        }
    };
    {
        let r = &mut regs[i];
        if new_status == "waitlisted" && r.status != "waitlisted" {
            r.waitlisted_at = Some(now);
        } else if new_status != "waitlisted" {
            r.waitlisted_at = None;
        }
        r.status = new_status;
        r.guests = guests;
        r.answers = answers;
        r.code_of_conduct_acknowledged = coc;
        if display_name.is_some() {
            r.display_name = display_name;
        }
        r.roster = e.roster.clone();
        r.event_sequence = e.sequence;
    }
    let unchanged = !was_created && {
        let mut a = regs[i].clone();
        a.updated_at = before.updated_at;
        a == before
    };
    if !unchanged {
        regs[i].updated_at = now;
        let mut changed = vec![regs[i].registration_id.clone()];
        changed.extend(hi::promote(&e, &mut regs, now));
        for r in regs.iter().filter(|r| changed.contains(&r.registration_id)) {
            if let Err(err) = hi::put_registration(&state.calendar_ks, r).await {
                return app_error_to_reject(&doc, err);
            }
        }
        audit(
            state,
            "events.register",
            ACTOR_INVITEE,
            &e,
            &format!("registration {}", regs[i].registration_id),
        )
        .await;
    }
    let reg = &regs[i];
    respond::<t::Response>(
        &doc,
        json!({
            "registration": reg.to_wire(hi::position(&regs, reg)),
            "event": hi::event_ref(&e),
            "wasCreated": was_created,
        }),
    )
}

/// An invitee's own operations are audited without their identifier as actor: it is often
/// pairwise with the host (VTI-PEV-024), and the record names the registration.
const ACTOR_INVITEE: &str = "invitee";

#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) async fn handle_invitee_withdraw(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::withdraw::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let now = clock::now();
    let _g = ev::lock().await;
    // VTI-PEV-023: the registrant, whatever became of the invitation or the event.
    let e = match invitee_event(state, call, &doc).await {
        Ok(Some((e, _))) => e,
        Ok(None) => return not_found(&doc, t::error_codes::NOT_FOUND),
        Err(err) => return app_error_to_reject(&doc, err),
    };
    let mut regs = match hi::registrations(&state.calendar_ks, &e).await {
        Ok(r) => r,
        Err(err) => return app_error_to_reject(&doc, err),
    };
    let Some(i) = regs
        .iter()
        .position(|r| identity(&r.registrant_did) == identity(call.sender))
    else {
        return not_found(&doc, t::error_codes::NOT_FOUND);
    };
    if !matches!(
        regs[i].status.as_str(),
        "going" | "maybe" | "pending" | "waitlisted"
    ) {
        return reject_declared(
            &doc,
            t::error_codes::NOT_REGISTERED,
            "there is no registration to withdraw",
        );
    }
    regs[i].status = "withdrawn".into();
    regs[i].waitlisted_at = None;
    regs[i].updated_at = now;
    regs[i].event_sequence = e.sequence;
    let mut changed = vec![regs[i].registration_id.clone()];
    if e.status != "cancelled" {
        changed.extend(hi::promote(&e, &mut regs, now));
    }
    for r in regs.iter().filter(|r| changed.contains(&r.registration_id)) {
        if let Err(err) = hi::put_registration(&state.calendar_ks, r).await {
            return app_error_to_reject(&doc, err);
        }
    }
    audit(
        state,
        "events.withdraw",
        ACTOR_INVITEE,
        &e,
        &format!("registration {}", regs[i].registration_id),
    )
    .await;
    respond::<t::Response>(
        &doc,
        json!({ "registration": regs[i].to_wire(None), "event": hi::event_ref(&e) }),
    )
}

#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) async fn handle_invitee_access_show(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::access::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let e = match invited(state, call, &doc, t::error_codes::NOT_FOUND).await {
        Ok(e) => e,
        Err(r) => return r,
    };
    if e.status == "cancelled" {
        return reject_declared(
            &doc,
            t::error_codes::EVENT_CANCELLED,
            "the event is cancelled",
        );
    }
    let mine = match hi::registration_for(&state.calendar_ks, &e, call.sender).await {
        Ok(r) => r,
        Err(err) => return app_error_to_reject(&doc, err),
    };
    if mine.as_ref().is_none_or(|r| r.status != "going") {
        return reject_declared(
            &doc,
            t::error_codes::NOT_GOING,
            "access details are released to a registrant who is going",
        );
    }
    let access = e.access.clone().unwrap_or_else(|| json!({}));
    if let Some(at) = instant(&access["revealAt"])
        && clock::now() < at
    {
        return reject_declared(
            &doc,
            t::error_codes::NOT_YET_RELEASED,
            "the access details are not released yet",
        );
    }
    respond::<t::Response>(&doc, json!({ "access": access, "sequence": e.sequence }))
}

#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) async fn handle_invitee_mine_list(
    state: &AppState,
    call: &InviteeCall<'_>,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::invitee::mine::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    // VTI-PEV-031: only the signer's registrations, for the host addressed — events still
    // running at or after `from` (now) and starting before `to` (sixty days later).
    let p = &doc.payload;
    let from = instant(&p["from"]).unwrap_or_else(clock::now);
    let to = instant(&p["to"]).unwrap_or_else(|| clock::add(from, clock::days(60)));
    if to <= from || clock::since(to, from) > clock::days(400) {
        return reject_declared(
            &doc,
            t::error_codes::RANGE_INVALID,
            "`to` comes after `from`, at most 400 days later",
        );
    }
    let events = match ev::in_context(&state.calendar_ks, call.context_id).await {
        Ok(v) => v,
        Err(err) => return app_error_to_reject(&doc, err),
    };
    // Item 2: a signer no invitation of this host names, and who holds no registration
    // here, is answered as for nothing that exists.
    let mut known = false;
    for e in events
        .iter()
        .filter(|e| identity(&e.host) == identity(call.host) && e.status != "draft")
    {
        let invited = matches!(
            hi::invitation_for(&state.calendar_ks, e, call.sender).await,
            Ok(Some(i)) if i.active()
        );
        let registered = matches!(
            hi::registration_for(&state.calendar_ks, e, call.sender).await,
            Ok(Some(_))
        );
        if invited || registered {
            known = true;
            break;
        }
    }
    if !known {
        return not_found(&doc, t::error_codes::NOT_FOUND);
    }
    let mut items = Vec::new();
    for e in events
        .iter()
        .filter(|e| identity(&e.host) == identity(call.host) && e.status != "draft")
        .filter(|e| {
            e.period()
                .is_some_and(|(start, end)| end > from && start < to)
        })
    {
        let regs = match hi::registrations(&state.calendar_ks, e).await {
            Ok(r) => r,
            Err(err) => return app_error_to_reject(&doc, err),
        };
        if let Some(r) = regs
            .iter()
            .find(|r| identity(&r.registrant_did) == identity(call.sender))
        {
            items.push((
                e.period().map(|(s, _)| s),
                json!({
                    "event": hi::event_ref(e),
                    "registration": r.to_wire(hi::position(&regs, r)),
                }),
            ));
        }
    }
    items.sort_by_key(|a| a.0);
    // chrono's `Debug` for a UTC instant, which earlier cursors were bound to.
    let binding = format!(
        "mine|{}|{}|{}",
        call.host,
        clock::rfc3339(from),
        clock::rfc3339(to)
    );
    let Some(offset) =
        super::hosted_events::cursor_offset(call.sender, &binding, str_of(p, "cursor"))
    else {
        return app_error_to_reject(
            &doc,
            vti_common::error::AppError::Validation(
                "this cursor is not this caller's for these filters".into(),
            ),
        );
    };
    let limit = p["limit"]
        .as_u64()
        .map_or(50, |n| usize::try_from(n).unwrap_or(usize::MAX))
        .clamp(1, 200);
    let start = offset.min(items.len());
    let stop = (start + limit).min(items.len());
    let mut body = json!({
        "items": items[start..stop].iter().map(|(_, v)| v.clone()).collect::<Vec<_>>(),
    });
    if stop < items.len() {
        body["nextCursor"] = json!(super::hosted_events::cursor_token(
            call.sender,
            &binding,
            stop
        ));
    }
    respond::<t::Response>(&doc, body)
}

#[cfg(test)]
#[path = "hosted_invitations_tests.rs"]
mod tests;
