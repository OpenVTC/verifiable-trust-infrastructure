//! Scheduling polls and public pages (`vtc/events/polls/*`, `vtc/events/publication/set`,
//! VTI-EVT-270 – 273, 280 – 282; [`crate::community_events::polls`],
//! [`crate::community_events::publication`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `polls/create/0.1` | authority over the calendar (VTI-EVT-013) — never a portal key |
//! | `polls/show/0.2` | its creator, authority over its calendar, or a member its audience admits; a portal key may sign it |
//! | `polls/answer/0.2` | a member its audience admits — or their VTA, as their agent, signing as their membership identifier; a portal key may sign it |
//! | `polls/close/0.1` | its creator, or authority over its calendar — never a portal key |
//! | `publication/set/0.1` | authority over the calendar, or hosting the event (VTI-EVT-013, 070) — never a portal key |
//!
//! A poll or calendar the caller may not see is `notFound`, as one that does not exist.
//!
//! An answer may be the member's or their agent's (VTI-EVT-275 – 276): which is held beside the
//! answers and told to that member alone, and once the member answers themselves the agent's
//! answers are refused with `memberAnswered`. Opening and closing a poll wakes the sender of the
//! `schedulingPoll` notification (VTI-EVT-274, [`crate::community_events::poll_notices`]).

use std::collections::BTreeMap;
use std::time::SystemTime;

use serde_json::{Value, json};
use vtc_audit::EventChangedData;
use vti_specs::vtc::events::{
    polls::{
        answer::v0_2 as poll_answer, close::v0_1 as poll_close, create::v0_1 as poll_create,
        show::v0_2 as poll_show,
    },
    publication::set::v0_1 as pub_set,
};

use super::super::helpers::app_error_to_reject;
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, TrustTaskOutcome, audit, calendar_visible, change, check_audience, check_when, declared,
    declared_with, denied, event_change, events_on, host_signer, make_draft, member, not_found,
    own_entry, partner_problem, schema, str_of, success_response, visible_event,
};
use crate::community_events::polls::{self, AnsweredBy, Poll, PollAnswers, Replace, Voters};
use crate::community_events::{self as ce, Calendar, CalendarState, Viewer, When};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    POLL_CREATE_ERR_EVENTS_OFF = poll_create::EVENTS_OFF;
    POLL_CREATE_ERR_CALENDAR_ARCHIVED = poll_create::CALENDAR_ARCHIVED;
    POLL_CREATE_ERR_SLOTS_INVALID = poll_create::SLOTS_INVALID;
    POLL_CREATE_ERR_AUDIENCE_INVALID = poll_create::AUDIENCE_INVALID;
    POLL_ANSWER_ERR_POLL_CLOSED = poll_answer::POLL_CLOSED;
    POLL_ANSWER_ERR_SLOT_UNKNOWN = poll_answer::SLOT_UNKNOWN;
    POLL_ANSWER_ERR_MEMBER_ANSWERED = poll_answer::MEMBER_ANSWERED;
    POLL_CLOSE_ERR_POLL_CLOSED = poll_close::POLL_CLOSED;
    POLL_CLOSE_ERR_SLOT_UNKNOWN = poll_close::SLOT_UNKNOWN;
    POLL_CLOSE_ERR_NO_SLOT_CHOSEN = poll_close::NO_SLOT_CHOSEN;
    PUB_SET_ERR_EVENTS_OFF = pub_set::EVENTS_OFF;
    PUB_SET_ERR_TARGET_INVALID = pub_set::TARGET_INVALID;
}

/// Register the poll and publication tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, poll_create::Payload => |state, ctx, doc| handle_create(state, ctx, doc));
    let routes = on!(routes, poll_show::Payload => |state, ctx, doc| handle_show(state, ctx, doc));
    let routes =
        on!(routes, poll_answer::Payload => |state, ctx, doc| handle_answer(state, ctx, doc));
    let routes =
        on!(routes, poll_close::Payload => |state, ctx, doc| handle_close(state, ctx, doc));
    on!(routes, pub_set::Payload => |state, ctx, doc| handle_publication(state, ctx, doc))
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return super::event_reject($doc, &e),
        }
    };
}

/// What the caller is to a poll (VTI-EVT-270).
struct Standing {
    poll: Poll,
    cal: Option<Calendar>,
    /// They opened it.
    creator: bool,
    /// They hold authority over its calendar (VTI-EVT-013).
    runs: bool,
    /// Its audience admits them, now.
    admitted: bool,
}

impl Standing {
    /// Sees who answered what (VTI-EVT-271).
    fn sees_voters(&self) -> bool {
        match self.poll.voters {
            Voters::Visible => true,
            Voters::HostsOnly => self.creator || self.runs,
            Voters::Hidden => false,
        }
    }
}

/// The poll `pollId` as `who` may see it — its creator, authority over its calendar, or a member
/// its audience admits — refused `notFound` alike for one that does not exist and one they may
/// not see (VTI-EVT-270), and while events are turned off (VTI-EVT-007).
async fn poll_for(state: &AppState, who: &Viewer, doc: &Doc) -> Result<Standing, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "pollId").unwrap_or_default();
    if !events_on(state).await {
        return Err(not_found(doc, "poll"));
    }
    let ks = &state.events_ks;
    let poll = match polls::get(ks, id).await {
        Ok(Some(p)) => p,
        Ok(None) => return Err(not_found(doc, "poll")),
        Err(e) => return Err(app_error_to_reject(doc, &e)),
    };
    let cal = ce::get_calendar(ks, &poll.calendar_id)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let schema = schema(state)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let creator = who.did == poll.created_by;
    let runs = cal.as_ref().is_some_and(|c| who.runs_calendar(c));
    let admitted = who.in_audience(&poll.audience, &schema);
    if !(creator || runs || admitted) {
        return Err(not_found(doc, "poll"));
    }
    Ok(Standing {
        poll,
        cal,
        creator,
        runs,
        admitted,
    })
}

/// A poll's change, audited by reference (VTI-EVT-091): the poll by identifier, never a title.
fn poll_change(poll: &Poll, what: &str) -> EventChangedData {
    EventChangedData {
        calendar_id: Some(poll.calendar_id.clone()),
        event_id: poll.event_id.clone(),
        fields: vec![format!("poll:{}", poll.poll_id)],
        ..change(what)
    }
}

fn answers_wire(a: &BTreeMap<String, String>) -> Value {
    json!(a)
}

// ─── create ──────────────────────────────────────────────────────────────

/// `polls/create/0.1` (items 1 – 4).
async fn handle_create(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<poll_create::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            POLL_CREATE_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let p = &doc.payload;
    let ks = &state.events_ks;
    let cal_id = str_of(p, "calendarId").unwrap_or_default();
    // Item 1: `notFound` for a calendar the caller may not see; `permissionDenied` for one they
    // see but do not run (VTI-EVT-013).
    let cal = match tri!(&doc, ce::get_calendar(ks, cal_id).await) {
        Some(c) if tri!(&doc, calendar_visible(state, &who, &c).await) => c,
        _ => return not_found(&doc, "calendar"),
    };
    if !who.runs_calendar(&cal) {
        return denied(&doc, "a poll is opened by those who run its calendar");
    }
    // Item 2.
    if cal.state == CalendarState::Archived {
        return declared(
            &doc,
            POLL_CREATE_ERR_CALENDAR_ARCHIVED,
            "This calendar is archived.",
        );
    }
    let slots = p["slots"].as_array().cloned().unwrap_or_default();
    let mut seen = std::collections::BTreeSet::new();
    for slot in &slots {
        let id = str_of(slot, "slotId").unwrap_or_default();
        let refuse = |reason: String| {
            declared_with(
                &doc,
                POLL_CREATE_ERR_SLOTS_INVALID,
                format!("A candidate time is not usable: {reason}."),
                json!({ "slotId": id, "reason": reason }),
            )
        };
        if !seen.insert(id.to_string()) {
            return refuse("it is named twice".into());
        }
        let when: When = match serde_json::from_value(slot["when"].clone()) {
            Ok(w) => w,
            Err(e) => return refuse(format!("its time does not read: {e}")),
        };
        if check_when(&when).is_err() {
            return refuse(
                "its time is malformed or in a zone this community does not know".into(),
            );
        }
    }
    // Absent: as an event in the calendar would be for.
    let audience = p
        .get("audience")
        .cloned()
        .unwrap_or_else(|| match &cal.group_id {
            Some(g) => json!({ "scope": "groups", "groups": [g] }),
            None => json!({ "scope": "members" }),
        });
    let schema = tri!(&doc, schema(state).await);
    let audience_problem = match tri!(&doc, check_audience(state, &audience, &schema).await) {
        Err(super::Invalid::Audience(m)) => Some(m),
        Err(_) => Some("it does not read".into()),
        Ok(()) => tri!(&doc, partner_problem(state, &audience).await)
            .map(|bad| format!("{bad} is not a partner this community may name")),
    };
    if let Some(reason) = audience_problem {
        return declared_with(
            &doc,
            POLL_CREATE_ERR_AUDIENCE_INVALID,
            format!("The audience is not usable: {reason}."),
            json!({ "reason": reason }),
        );
    }
    let closes_at = str_of(p, "closesAt").and_then(|t| affinidi_time::parse_rfc3339(t).ok());
    let Some(voters) = str_of(p, "voters").and_then(Voters::parse) else {
        return super::malformed(&doc, "`voters` does not read");
    };
    let now = SystemTime::now();
    let poll = Poll {
        poll_id: polls::new_poll_id(),
        calendar_id: cal.calendar_id.clone(),
        kind: str_of(p, "kind").map(str::to_string),
        title: str_of(p, "title").unwrap_or_default().to_string(),
        description: str_of(p, "description").map(str::to_string),
        slots,
        audience,
        // Item 3: fixed for the poll's life (VTI-EVT-271).
        voters,
        closes_at,
        closed: false,
        chosen_slot_id: None,
        event_id: None,
        created_at: now,
        created_by: who.did.clone(),
        closed_at: None,
        kept_counts: None,
    };
    tri!(&doc, polls::put(ks, &poll).await);
    // Its audience is told, by the one sender (VTI-EVT-274).
    ce::kick();
    // Item 4.
    tri!(
        &doc,
        audit(state, &who.did, poll_change(&poll, "pollCreated")).await
    );
    success_response(&doc, json!({ "poll": poll.wire(now) }))
}

// ─── show ────────────────────────────────────────────────────────────────

/// `polls/show/0.2` (items 1 – 4).
async fn handle_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<poll_show::Payload>(&doc) {
        return r;
    }
    let st = match poll_for(state, &who, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ks = &state.events_ks;
    let answers = tri!(&doc, polls::answers_of(ks, &st.poll.poll_id).await);
    // Item 2: the counts to every reader; who answered what only as `voters` admits.
    let tallies = polls::tallies(&st.poll, &answers, st.sees_voters());
    let mut out = json!({ "poll": st.poll.wire(SystemTime::now()), "tallies": tallies });
    // Items 3 – 4: the caller's own answers, whatever the setting, and who gave them — told to
    // the caller alone (VTI-EVT-275).
    if let Some(entry) = &who.entry_id
        && let Some(mine) = answers.iter().find(|a| &a.entry_id == entry)
    {
        out["myAnswers"] = answers_wire(&mine.answers);
        out["myAnswersBy"] = json!(mine.answered_by.as_str());
    }
    success_response(&doc, out)
}

// ─── answer ──────────────────────────────────────────────────────────────

/// `polls/answer/0.2` (items 1 – 5).
async fn handle_answer(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<poll_answer::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match poll_for(state, &who, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 1: only a member the audience admits answers (VTI-EVT-270).
    if !st.admitted {
        return denied(
            &doc,
            "a poll is answered by the members its audience admits",
        );
    }
    // Item 2.
    if !st.poll.takes_answers(SystemTime::now()) {
        return declared(
            &doc,
            POLL_ANSWER_ERR_POLL_CLOSED,
            "This poll takes no more answers.",
        );
    }
    let mut answers = BTreeMap::new();
    if let Some(sent) = doc.payload["answers"].as_object() {
        for (slot, choice) in sent {
            if st.poll.slot(slot).is_none() {
                return declared_with(
                    &doc,
                    POLL_ANSWER_ERR_SLOT_UNKNOWN,
                    "An answer names a time this poll does not hold.",
                    json!({ "slotId": slot }),
                );
            }
            answers.insert(
                slot.clone(),
                choice.as_str().unwrap_or_default().to_string(),
            );
        }
    }
    let Some(by) =
        str_of(&doc.payload, "answeredBy").map_or(Some(AnsweredBy::Member), AnsweredBy::parse)
    else {
        return super::malformed(&doc, "`answeredBy` does not read");
    };
    let entry = tri!(&doc, own_entry(state, &who).await);
    let ks = &state.events_ks;
    // Items 3 – 4: a member's answer replaces every earlier one; an agent's only the agent's,
    // and never once the member has answered themselves (VTI-EVT-276).
    let prior = tri!(&doc, polls::answers_by(ks, &st.poll.poll_id, &entry).await);
    if polls::may_replace(prior.as_ref(), by) == Replace::MemberAnswered {
        return declared(
            &doc,
            POLL_ANSWER_ERR_MEMBER_ANSWERED,
            "The member has answered this poll themselves; their agent's answers are not taken.",
        );
    }
    // Item 5: who gave them is held beside them and told only to the member.
    let held = PollAnswers {
        poll_id: st.poll.poll_id.clone(),
        entry_id: entry,
        answers,
        updated_at: SystemTime::now(),
        answered_by: by,
    };
    tri!(&doc, polls::put_answers(ks, &held).await);
    success_response(
        &doc,
        json!({
            "pollId": held.poll_id,
            "myAnswers": answers_wire(&held.answers),
            "answeredBy": held.answered_by.as_str(),
        }),
    )
}

// ─── close ───────────────────────────────────────────────────────────────

/// `polls/close/0.1` (items 1 – 5).
async fn handle_close(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<poll_close::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match poll_for(state, &who, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 1.
    if !(st.creator || st.runs) {
        return denied(
            &doc,
            "a poll is closed by its creator or by those who run its calendar",
        );
    }
    // Item 2.
    if st.poll.closed {
        return declared(
            &doc,
            POLL_CLOSE_ERR_POLL_CLOSED,
            "This poll is already closed.",
        );
    }
    let p = &doc.payload;
    let chosen = str_of(p, "chosenSlotId");
    let slot = match chosen {
        Some(id) => match st.poll.slot(id) {
            Some(s) => Some(s.clone()),
            None => {
                return declared(
                    &doc,
                    POLL_CLOSE_ERR_SLOT_UNKNOWN,
                    "The chosen time is not one this poll holds.",
                );
            }
        },
        None => None,
    };
    let create_event = p
        .get("createEvent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut poll = st.poll;
    if create_event {
        let Some(slot) = slot else {
            return declared(
                &doc,
                POLL_CLOSE_ERR_NO_SLOT_CHOSEN,
                "A draft event is made at a chosen time; name one.",
            );
        };
        // Item 3: the draft exactly as `vtc/events/create` makes it, with every check it makes
        // (VTI-EVT-272). Create's own refusals have no code here, so they are answered as the
        // task failing, in words.
        let Some(cal) = st.cal else {
            return not_found(&doc, "calendar");
        };
        if !who.runs_calendar(&cal) {
            return denied(
                &doc,
                "the draft is made in the poll's calendar, by one who runs it",
            );
        }
        if cal.state == CalendarState::Archived {
            return app_error_to_reject(
                &doc,
                &vti_common::error::AppError::Conflict(
                    "the poll's calendar is archived, so no event can be made in it".into(),
                ),
            );
        }
        let mut draft = json!({
            "calendarId": poll.calendar_id,
            "title": poll.title,
            "when": slot["when"],
            "audience": poll.audience,
        });
        if let Some(k) = &poll.kind {
            draft["kind"] = json!(k);
        }
        if let Some(d) = &poll.description {
            draft["description"] = json!(d);
        }
        let made = match make_draft(state, &who, cal, &draft).await {
            Ok(seen) => seen,
            Err(refusal) => {
                return app_error_to_reject(
                    &doc,
                    &vti_common::error::AppError::Conflict(format!(
                        "the draft event could not be made: {}",
                        refusal.message()
                    )),
                );
            }
        };
        poll.event_id = Some(made.ev.event_id);
    }
    let now = SystemTime::now();
    poll.closed = true;
    poll.closed_at = Some(now);
    poll.chosen_slot_id = chosen.map(str::to_string);
    tri!(&doc, polls::put(&state.events_ks, &poll).await);
    drop(_guard);
    // Its `schedulingPoll` notifications are withdrawn, by the one sender (VTI-EVT-274).
    ce::kick();
    // Item 5.
    tri!(
        &doc,
        audit(state, &who.did, poll_change(&poll, "pollClosed")).await
    );
    success_response(&doc, json!({ "poll": poll.wire(now) }))
}

// ─── publication ─────────────────────────────────────────────────────────

/// `publication/set/0.1` (items 1 – 4).
async fn handle_publication(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<pub_set::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            PUB_SET_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let p = &doc.payload;
    let public = p.get("public").and_then(Value::as_bool).unwrap_or(false);
    let ks = &state.events_ks;
    // Item 1.
    let (data, body) = match (str_of(p, "calendarId"), str_of(p, "eventId")) {
        (Some(cal_id), None) => {
            // Item 2: authority over the calendar (VTI-EVT-013).
            let cal = match tri!(&doc, ce::get_calendar(ks, cal_id).await) {
                Some(c) if tri!(&doc, calendar_visible(state, &who, &c).await) => c,
                _ => return not_found(&doc, "calendar"),
            };
            if !who.runs_calendar(&cal) {
                return denied(&doc, "a calendar is made public by those who run it");
            }
            tri!(
                &doc,
                ce::publication::set_calendar(ks, &cal.calendar_id, public).await
            );
            (
                EventChangedData {
                    calendar_id: Some(cal.calendar_id.clone()),
                    fields: vec![format!("public:{public}")],
                    ..change("publicationSet")
                },
                json!({ "calendarId": cal.calendar_id, "public": public }),
            )
        }
        (None, Some(event_id)) => {
            // Item 2: hosting the event (VTI-EVT-070).
            let seen = match tri!(&doc, visible_event(state, &who, event_id).await) {
                Some(s) => s,
                None => return not_found(&doc, "event"),
            };
            if !seen.host {
                return denied(&doc, "an event is made public by its hosts");
            }
            tri!(
                &doc,
                ce::publication::set_event(ks, &seen.ev.event_id, public).await
            );
            (
                EventChangedData {
                    fields: vec![format!("public:{public}")],
                    ..event_change(&seen.ev.event_id, "publicationSet")
                },
                json!({ "eventId": seen.ev.event_id, "public": public }),
            )
        }
        _ => {
            return declared(
                &doc,
                PUB_SET_ERR_TARGET_INVALID,
                "Name exactly one of a calendar and an event.",
            );
        }
    };
    // Item 4.
    tri!(&doc, audit(state, &who.did, data).await);
    success_response(&doc, body)
}
