//! A meeting's governance (`vtc/events/meeting/*`, VTI-EVT-255 – 268;
//! [`crate::community_events::meetings`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `meeting/show/0.1` | anyone who may see the meeting; the quorum counts only to its hosts and registrants going (VTI-EVT-261) |
//! | `meeting/agenda/update/0.1` | its chair, its secretary or a host — never a portal key (VTI-EVT-256) |
//! | `meeting/roles/appoint/0.1` | a host — never a portal key (VTI-EVT-257) |
//! | `meeting/roles/remove/0.1` | a host, or the holder ending their own appointment (VTI-EVT-257) |
//! | `meeting/quorum/set/0.1` | a host, before the meeting starts (VTI-EVT-260) |
//! | `meeting/quorum/show/0.1` | a host, or a registrant going (VTI-EVT-261) |
//! | `meeting/motions/open/0.1` | its chair or a host, holding `vtc.elections.manage` as the registrar asks of whoever states a template (VTI-EVT-262) |
//! | `meeting/minutes/record/0.1` | its secretary or its chair (VTI-EVT-265) |
//! | `meeting/minutes/approve/0.1` | its chair (VTI-EVT-265) |
//! | `meeting/actions/add/0.1` | its chair, its secretary or a host (VTI-EVT-266) |
//! | `meeting/actions/update/0.1` | the assignee for `status` (a portal key may sign it); the chair, secretary or a host for anything (VTI-EVT-266) |
//! | `meeting/actions/list/0.1` | standing to see the meeting, or the caller's own items (VTI-EVT-266, 267) |
//!
//! A meeting's chair and secretary see the meeting they were appointed to whether or not its
//! audience admits them: they could not run it otherwise.

use serde_json::{Value, json};
use std::time::SystemTime;
use vtc_audit::EventChangedData;
use vti_specs::vtc::events::meeting::{
    actions::add::v0_1 as act_add, actions::list::v0_1 as act_list,
    actions::update::v0_1 as act_update, agenda::update::v0_1 as agenda_update,
    minutes::approve::v0_1 as minutes_approve, minutes::record::v0_1 as minutes_record,
    motions::open::v0_1 as motions_open, quorum::set::v0_1 as quorum_set,
    quorum::show::v0_1 as quorum_show, roles::appoint::v0_1 as roles_appoint,
    roles::remove::v0_1 as roles_remove, show::v0_1 as meeting_show,
};

use super::super::helpers::app_error_to_reject;
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, Seen, TrustTaskOutcome, audit, declared, declared_with, denied, event_change, events_on,
    host_signer, malformed, member, member_partner_or_guest, not_found, own_entry, page, stamp,
    str_of, success_response, visible_event,
};
use crate::acl::Capability;
use crate::community_events::meetings::{self as mtg, Meeting, Role};
use crate::community_events::{self as ce, Lifecycle, RegStatus, Roster, Viewer};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    SHOW_ERR_NOT_A_MEETING = meeting_show::NOT_A_MEETING;
    AGENDA_ERR_NOT_A_MEETING = agenda_update::NOT_A_MEETING;
    AGENDA_ERR_EVENTS_OFF = agenda_update::EVENTS_OFF;
    AGENDA_ERR_EVENT_CANCELLED = agenda_update::EVENT_CANCELLED;
    AGENDA_ERR_AGENDA_INVALID = agenda_update::AGENDA_INVALID;
    APPOINT_ERR_NOT_A_MEETING = roles_appoint::NOT_A_MEETING;
    APPOINT_ERR_NOT_ELIGIBLE = roles_appoint::NOT_ELIGIBLE;
    APPOINT_ERR_ROLE_HELD = roles_appoint::ROLE_HELD;
    APPOINT_ERR_EVENT_CANCELLED = roles_appoint::EVENT_CANCELLED;
    ROLES_REMOVE_ERR_NOT_A_MEETING = roles_remove::NOT_A_MEETING;
    ROLES_REMOVE_ERR_ROLE_NOT_HELD = roles_remove::ROLE_NOT_HELD;
    QUORUM_SET_ERR_NOT_A_MEETING = quorum_set::NOT_A_MEETING;
    QUORUM_SET_ERR_EVENTS_OFF = quorum_set::EVENTS_OFF;
    QUORUM_SET_ERR_MEETING_STARTED = quorum_set::MEETING_STARTED;
    QUORUM_SET_ERR_QUORUM_INVALID = quorum_set::QUORUM_INVALID;
    QUORUM_SHOW_ERR_NOT_A_MEETING = quorum_show::NOT_A_MEETING;
    MOTION_ERR_NOT_A_MEETING = motions_open::NOT_A_MEETING;
    MOTION_ERR_EVENT_CANCELLED = motions_open::EVENT_CANCELLED;
    MOTION_ERR_NOT_DURING_MEETING = motions_open::NOT_DURING_MEETING;
    MOTION_ERR_QUORUM_NOT_MET = motions_open::QUORUM_NOT_MET;
    MOTION_ERR_TEMPLATE_INVALID = motions_open::TEMPLATE_INVALID;
    MOTION_ERR_ELECTION_REFUSED = motions_open::ELECTION_REFUSED;
    MINUTES_RECORD_ERR_NOT_A_MEETING = minutes_record::NOT_A_MEETING;
    MINUTES_RECORD_ERR_MINUTES_APPROVED = minutes_record::MINUTES_APPROVED;
    MINUTES_RECORD_ERR_MINUTES_INVALID = minutes_record::MINUTES_INVALID;
    MINUTES_APPROVE_ERR_NOT_A_MEETING = minutes_approve::NOT_A_MEETING;
    MINUTES_APPROVE_ERR_NO_MINUTES = minutes_approve::NO_MINUTES;
    MINUTES_APPROVE_ERR_MINUTES_APPROVED = minutes_approve::MINUTES_APPROVED;
    ACTION_ADD_ERR_NOT_A_MEETING = act_add::NOT_A_MEETING;
    ACTION_ADD_ERR_ASSIGNEE_NOT_ELIGIBLE = act_add::ASSIGNEE_NOT_ELIGIBLE;
    ACTION_UPDATE_ERR_ACTION_NOT_FOUND = act_update::ACTION_NOT_FOUND;
    ACTION_UPDATE_ERR_ASSIGNEE_NOT_ELIGIBLE = act_update::ASSIGNEE_NOT_ELIGIBLE;
    ACTION_LIST_ERR_FILTER_INVALID = act_list::FILTER_INVALID;
}

/// Register the meeting tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, meeting_show::Payload => |state, ctx, doc| handle_show(state, ctx, doc));
    let routes =
        on!(routes, agenda_update::Payload => |state, ctx, doc| handle_agenda(state, ctx, doc));
    let routes =
        on!(routes, roles_appoint::Payload => |state, ctx, doc| handle_appoint(state, ctx, doc));
    let routes =
        on!(routes, roles_remove::Payload => |state, ctx, doc| handle_role_remove(state, ctx, doc));
    let routes =
        on!(routes, quorum_set::Payload => |state, ctx, doc| handle_quorum_set(state, ctx, doc));
    let routes =
        on!(routes, quorum_show::Payload => |state, ctx, doc| handle_quorum_show(state, ctx, doc));
    let routes =
        on!(routes, motions_open::Payload => |state, ctx, doc| handle_motion(state, ctx, doc));
    let routes = on!(routes, minutes_record::Payload => |state, ctx, doc| handle_minutes_record(state, ctx, doc));
    let routes = on!(routes, minutes_approve::Payload => |state, ctx, doc| handle_minutes_approve(state, ctx, doc));
    let routes =
        on!(routes, act_add::Payload => |state, ctx, doc| handle_action_add(state, ctx, doc));
    let routes =
        on!(routes, act_update::Payload => |state, ctx, doc| handle_action_update(state, ctx, doc));
    on!(routes, act_list::Payload => |state, ctx, doc| handle_action_list(state, ctx, doc))
}

macro_rules! tri {
    ($doc:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(e) => return super::event_reject($doc, &e),
        }
    };
}

/// What the caller is to a meeting: the event as they may see it, and the roles they hold.
struct Standing {
    seen: Seen,
    chair: bool,
    secretary: bool,
}

impl Standing {
    fn host(&self) -> bool {
        self.seen.host
    }
    /// Its chair, its secretary or a host (VTI-EVT-256, 266).
    fn runs(&self) -> bool {
        self.host() || self.chair || self.secretary
    }
    fn going(&self) -> bool {
        self.seen
            .own
            .as_ref()
            .is_some_and(|r| r.status == RegStatus::Going)
    }
}

/// The meeting `eventId` as `who` may see it — the audience's view, or, for its chair and
/// secretary, the event they were appointed to — refused `notFound` alike for one that does not
/// exist and one they may not see (VTI-EVT-023), and `notAMeeting` for an event of another kind
/// (VTI-EVT-255).
async fn meeting_for(
    state: &AppState,
    who: &Viewer,
    doc: &Doc,
    not_a_meeting: &str,
) -> Result<Standing, TrustTaskOutcome> {
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    let seen = match visible_event(state, who, id).await {
        Ok(Some(s)) => Some(s),
        Ok(None) => None,
        Err(e) => return Err(app_error_to_reject(doc, &e)),
    };
    let seen = match seen {
        Some(s) => s,
        None => {
            // The chair and the secretary run the meeting whether or not its audience admits
            // them.
            let ks = &state.events_ks;
            let ev = match ce::get_event(ks, id).await {
                Ok(Some(ev)) if events_on(state).await => ev,
                Ok(_) => return Err(not_found(doc, "event")),
                Err(e) => return Err(app_error_to_reject(doc, &e)),
            };
            if !(who.holds_meeting_role(&ev, Role::Chair)
                || who.holds_meeting_role(&ev, Role::Secretary))
            {
                return Err(not_found(doc, "event"));
            }
            let cal = match ce::get_calendar(ks, &ev.calendar_id).await {
                Ok(c) => c,
                Err(e) => return Err(app_error_to_reject(doc, &e)),
            };
            Seen {
                ev,
                cal,
                host: false,
                own: None,
            }
        }
    };
    if !mtg::is_meeting(&seen.ev) {
        return Err(declared(
            doc,
            not_a_meeting,
            "This event is not a meeting; meeting operations apply to meetings only.",
        ));
    }
    let chair = who.holds_meeting_role(&seen.ev, Role::Chair);
    let secretary = who.holds_meeting_role(&seen.ev, Role::Secretary);
    Ok(Standing {
        seen,
        chair,
        secretary,
    })
}

/// The meeting's change, audited by reference (VTI-EVT-268): never the minutes' text, nor an
/// item's title.
fn meeting_change(event: &str, what: &str, fields: Vec<String>) -> EventChangedData {
    EventChangedData {
        fields,
        ..event_change(event, what)
    }
}

/// Whether `entry` names an active member (VTI-EVT-257, 266).
async fn active_entry(
    state: &AppState,
    entry: &str,
) -> Result<Option<String>, vti_common::error::AppError> {
    Ok(crate::directory::read::subject_by_entry(state, entry)
        .await?
        .filter(|s| s.active)
        .map(|s| s.card.did))
}

/// The quorum where `m` has a rule, as `show` and `quorum/*` answer it.
async fn quorum_of(
    state: &AppState,
    st: &Standing,
    m: &Meeting,
    now: SystemTime,
) -> Result<Option<mtg::Quorum>, vti_common::error::AppError> {
    match &m.quorum_rule {
        Some(rule) => Ok(Some(mtg::quorum(state, &st.seen.ev, rule, now).await?)),
        None => Ok(None),
    }
}

// ─── show ────────────────────────────────────────────────────────────────

/// `meeting/show/0.1` (items 1 – 3).
async fn handle_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<meeting_show::Payload>(&doc) {
        return r;
    }
    let st = match meeting_for(state, &who, &doc, SHOW_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let ev_id = st.seen.ev.event_id.clone();
    let m = tri!(&doc, mtg::get(&state.events_ks, &ev_id).await);
    let mut out = tri!(&doc, mtg::roles_wire(state, &ev_id).await);
    out["agenda"] = json!(m.agenda);
    out["motions"] = json!(m.motions);
    if let Some(rule) = &m.quorum_rule {
        out["quorumRule"] = rule.clone();
        // Item 2: the counts only to its hosts and its registrants going (VTI-EVT-261).
        if (st.host() || st.going())
            && let Some(q) = tri!(&doc, quorum_of(state, &st, &m, SystemTime::now()).await)
        {
            out["quorum"] = q.wire();
        }
    }
    if let Some(minutes) = &m.minutes {
        out["minutes"] = minutes.clone();
    }
    success_response(&doc, out)
}

// ─── agenda ──────────────────────────────────────────────────────────────

/// `meeting/agenda/update/0.1` (items 1 – 5).
async fn handle_agenda(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<agenda_update::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            AGENDA_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match meeting_for(state, &who, &doc, AGENDA_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !st.runs() {
        return denied(
            &doc,
            "a meeting's agenda is changed by its chair, its secretary or its hosts",
        );
    }
    // Item 3.
    if st.seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            AGENDA_ERR_EVENT_CANCELLED,
            "A cancelled meeting's agenda is not changed.",
        );
    }
    let ks = &state.events_ks;
    let ev_id = st.seen.ev.event_id.clone();
    let mut m = tri!(&doc, mtg::get(ks, &ev_id).await);
    let held: std::collections::BTreeSet<String> = m
        .agenda
        .iter()
        .filter_map(|i| i["itemId"].as_str().map(str::to_string))
        .collect();
    let sent = doc.payload["agenda"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut named = std::collections::BTreeSet::new();
    let mut agenda = Vec::with_capacity(sent.len());
    for mut item in sent {
        match item["itemId"].as_str() {
            Some(id) if !held.contains(id) => {
                return declared(
                    &doc,
                    AGENDA_ERR_AGENDA_INVALID,
                    "An item names an identifier this agenda does not hold; leave it out to add \
                     a new item.",
                );
            }
            Some(id) if !named.insert(id.to_string()) => {
                return declared(&doc, AGENDA_ERR_AGENDA_INVALID, "An item is named twice.");
            }
            Some(_) => {}
            // Item 4: a new identifier for each item not named.
            None => item["itemId"] = json!(mtg::new_agenda_item_id()),
        }
        if let Some(owner) = item["owner"].as_str()
            && tri!(&doc, active_entry(state, owner).await).is_none()
        {
            return declared(
                &doc,
                AGENDA_ERR_AGENDA_INVALID,
                "An item's owner is not an active member of the community.",
            );
        }
        agenda.push(item);
    }
    m.agenda = agenda;
    tri!(&doc, mtg::put(ks, &m).await);
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            meeting_change(
                &ev_id,
                "meetingAgendaUpdated",
                m.agenda
                    .iter()
                    .filter_map(|i| i["itemId"].as_str().map(|id| format!("item:{id}")))
                    .collect()
            )
        )
        .await
    );
    success_response(&doc, json!({ "eventId": ev_id, "agenda": m.agenda }))
}

// ─── roles ───────────────────────────────────────────────────────────────

/// `meeting/roles/appoint/0.1` (items 1 – 5).
async fn handle_appoint(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<roles_appoint::Payload>(&doc) {
        return r;
    }
    let st = match meeting_for(state, &who, &doc, APPOINT_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !st.host() {
        return denied(
            &doc,
            "a meeting's chair and secretary are appointed by its hosts",
        );
    }
    let Some(role) = str_of(&doc.payload, "role").and_then(Role::parse) else {
        return malformed(&doc, "the role does not read");
    };
    // Item 3.
    if st.seen.ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            APPOINT_ERR_EVENT_CANCELLED,
            "This meeting was cancelled.",
        );
    }
    let entry = str_of(&doc.payload, "entryId").unwrap_or_default();
    let Some(subject) = tri!(&doc, active_entry(state, entry).await) else {
        return declared(
            &doc,
            APPOINT_ERR_NOT_ELIGIBLE,
            "A meeting's chair and secretary are active members.",
        );
    };
    let ev_id = st.seen.ev.event_id.clone();
    if tri!(&doc, mtg::holder(state, &ev_id, role).await).is_some() {
        return declared(
            &doc,
            APPOINT_ERR_ROLE_HELD,
            "Someone holds this role; end their appointment first.",
        );
    }
    // Item 4: a grant on the holder's entry, delegated by this host (VTI-EVT-257).
    tri!(
        &doc,
        crate::acl::appointment::appoint(
            state,
            role.kind(),
            &who.did,
            &subject,
            &ev_id,
            str_of(&doc.payload, "reason").map(str::to_string),
        )
        .await
    );
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            EventChangedData {
                entry_id: Some(entry.to_string()),
                ..meeting_change(
                    &ev_id,
                    "meetingRoleAppointed",
                    vec![format!("role:{}", role.as_str())]
                )
            }
        )
        .await
    );
    match mtg::roles_wire(state, &ev_id).await {
        Ok(w) => success_response(&doc, w),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// `meeting/roles/remove/0.1` (items 1 – 5).
async fn handle_role_remove(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<roles_remove::Payload>(&doc) {
        return r;
    }
    let st = match meeting_for(state, &who, &doc, ROLES_REMOVE_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(role) = str_of(&doc.payload, "role").and_then(Role::parse) else {
        return malformed(&doc, "the role does not read");
    };
    let own = match role {
        Role::Chair => st.chair,
        Role::Secretary => st.secretary,
    };
    // Item 2: a host, or the holder ending their own appointment.
    if !(st.host() || own) {
        return denied(
            &doc,
            "an appointment is ended by the meeting's hosts, or by its holder",
        );
    }
    let ev_id = st.seen.ev.event_id.clone();
    // Item 3.
    let Some((entry, holder)) = tri!(&doc, mtg::holder(state, &ev_id, role).await) else {
        return declared(
            &doc,
            ROLES_REMOVE_ERR_ROLE_NOT_HELD,
            "Nobody holds this role.",
        );
    };
    tri!(
        &doc,
        crate::acl::appointment::withdraw(state, role.kind(), &holder, &ev_id).await
    );
    // Item 5.
    let mut fields = vec![format!("role:{}", role.as_str())];
    if let Some(r) = str_of(&doc.payload, "reason") {
        fields.push(format!("reason:{r}"));
    }
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            EventChangedData {
                entry_id: Some(entry),
                ..meeting_change(&ev_id, "meetingRoleRemoved", fields)
            }
        )
        .await
    );
    match mtg::roles_wire(state, &ev_id).await {
        Ok(w) => success_response(&doc, w),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── quorum ──────────────────────────────────────────────────────────────

fn quorum_answer(event: &str, m: &Meeting, q: Option<&mtg::Quorum>) -> Value {
    let mut out = json!({ "eventId": event });
    if let Some(rule) = &m.quorum_rule {
        out["quorumRule"] = rule.clone();
    }
    if let Some(q) = q {
        out["quorum"] = q.wire();
    }
    out
}

/// `meeting/quorum/set/0.1` (items 1 – 4).
async fn handle_quorum_set(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<quorum_set::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            QUORUM_SET_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match meeting_for(state, &who, &doc, QUORUM_SET_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !st.host() {
        return denied(&doc, "a meeting's quorum is set by its hosts");
    }
    let now = SystemTime::now();
    if mtg::started(&st.seen.ev, now) {
        return declared(
            &doc,
            QUORUM_SET_ERR_MEETING_STARTED,
            "The meeting has started; its quorum is fixed.",
        );
    }
    // Item 3.
    let rule = match &doc.payload["quorumRule"] {
        Value::Null => None,
        rule => {
            if let Some(why) = mtg::rule_problem(rule) {
                return declared(&doc, QUORUM_SET_ERR_QUORUM_INVALID, why);
            }
            Some(rule.clone())
        }
    };
    let ks = &state.events_ks;
    let ev_id = st.seen.ev.event_id.clone();
    let mut m = tri!(&doc, mtg::get(ks, &ev_id).await);
    m.quorum_rule = rule;
    tri!(&doc, mtg::put(ks, &m).await);
    drop(_guard);
    // Item 4.
    let fields = match &m.quorum_rule {
        Some(r) => vec![format!("of:{}", r["of"].as_str().unwrap_or_default())],
        None => vec!["cleared".to_string()],
    };
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            meeting_change(&ev_id, "meetingQuorumSet", fields)
        )
        .await
    );
    let q = tri!(&doc, quorum_of(state, &st, &m, now).await);
    success_response(&doc, quorum_answer(&ev_id, &m, q.as_ref()))
}

/// `meeting/quorum/show/0.1` (items 1 – 3).
async fn handle_quorum_show(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<quorum_show::Payload>(&doc) {
        return r;
    }
    let st = match meeting_for(state, &who, &doc, QUORUM_SHOW_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !(st.host() || st.going()) {
        return denied(
            &doc,
            "where quorum stands is shown to the meeting's hosts and its registrants going",
        );
    }
    let ev_id = st.seen.ev.event_id.clone();
    let m = tri!(&doc, mtg::get(&state.events_ks, &ev_id).await);
    let q = tri!(&doc, quorum_of(state, &st, &m, SystemTime::now()).await);
    success_response(&doc, quorum_answer(&ev_id, &m, q.as_ref()))
}

// ─── motions ─────────────────────────────────────────────────────────────

/// Why a motion's election was not created: a template the registrar does not accept, or a
/// refusal of the election itself, with the registrar's or the ballot box's own code.
#[cfg_attr(not(feature = "voting"), allow(dead_code))]
enum Refusal {
    Template(String),
    Election { code: String, message: String },
    App(vti_common::error::AppError),
}

fn motion_refusal(doc: &Doc, r: Refusal) -> TrustTaskOutcome {
    match r {
        Refusal::Template(reason) => declared_with(
            doc,
            MOTION_ERR_TEMPLATE_INVALID,
            "The election template is not one this community's registrar accepts.",
            json!({ "reason": truncate(&reason, 500) }),
        ),
        Refusal::Election { code, message } => declared_with(
            doc,
            MOTION_ERR_ELECTION_REFUSED,
            "The community's registrar or its ballot box refused the election.",
            json!({ "code": truncate(&code, 128), "message": truncate(&message, 500) }),
        ),
        Refusal::App(e) => app_error_to_reject(doc, &e),
    }
}

/// The registrar, built only with `voting` (`crate::elections::ops`).
#[cfg(feature = "voting")]
mod registrar {
    use serde_json::Value;
    use std::time::SystemTime;
    use vtc_audit::{AuditEvent, ElectionChangedData};

    use super::Refusal;
    use crate::elections::gate::Acting;
    use crate::elections::ops::{self as eops, CheckedManifest, CreateError, CreateUnder};
    use crate::server::AppState;

    impl From<CreateError> for Refusal {
        fn from(e: CreateError) -> Self {
            match e {
                CreateError::InvalidManifest(why) => Refusal::Template(why),
                CreateError::UnsupportedSecrecy => Refusal::Template(
                    "the template's secrecy level is not one this community runs".into(),
                ),
                CreateError::CommunityMismatch => {
                    Refusal::Template("the template names another community".into())
                }
                CreateError::BallotBoxNotTrusted => Refusal::Template(
                    "the template's ballot box is not one this community registers elections \
                     with"
                        .into(),
                ),
                CreateError::RollUntrusted => {
                    Refusal::Template("the roll cannot be put as stated".into())
                }
                CreateError::ElectionExists => Refusal::Election {
                    code: "electionExists".into(),
                    message: "an election with this identifier exists".into(),
                },
                // Asked only of an election under a crowd floor, which a motion's is not.
                CreateError::BelowCrowdFloor { .. } | CreateError::SmallGroupNotAllowed { .. } => {
                    Refusal::Template("the community's crowd floor does not allow it".into())
                }
                CreateError::BallotBoxRefused { code, message } => {
                    Refusal::Election { code, message }
                }
                CreateError::BallotBoxUnanswered(why) => Refusal::Election {
                    code: "ballotBoxUnavailable".into(),
                    message: format!(
                        "the ballot box could not be asked whether it holds this vote: {why}"
                    ),
                },
                CreateError::App(e) => Refusal::App(e),
            }
        }
    }

    pub(super) async fn community(state: &AppState) -> String {
        eops::community_did(state).await
    }

    /// Every check the registrar makes (VTI-EVT-262), before the motion is recorded.
    pub(super) async fn check(
        state: &AppState,
        acting: &Acting<'_>,
        manifest: &Value,
        now: SystemTime,
    ) -> Result<CheckedManifest, Refusal> {
        Ok(eops::check_create(state, acting, manifest, CreateUnder::BoardOrMeeting, now).await?)
    }

    /// Create the checked election, as `vtc/elections/create` would — never parked, since it is
    /// never binding — and write its own audit row (VTI-VOT-100).
    pub(super) async fn create(
        state: &AppState,
        acting: &Acting<'_>,
        requester: &str,
        manifest: &Value,
        checked: CheckedManifest,
        now: SystemTime,
    ) -> Result<(), Refusal> {
        let rec = eops::create(state, acting, requester, manifest, checked, None, now)
            .await?
            .rec;
        if let Some(writer) = state.audit_writer.as_ref() {
            let event = AuditEvent::ElectionChanged(ElectionChangedData {
                election_id: rec.election_id.clone(),
                change: "created".into(),
                manifest_digest: Some(rec.manifest_digest.clone()),
                binding: Some(false),
                ballot_box_answer: Some(
                    if rec.is_registered() {
                        "success"
                    } else {
                        "pending"
                    }
                    .into(),
                ),
                ..ElectionChangedData::default()
            });
            writer
                .write(requester, None, event)
                .await
                .map_err(Refusal::App)?;
        }
        Ok(())
    }
}

/// Without `voting` the community runs no elections, so no motion can be put to one.
#[cfg(not(feature = "voting"))]
mod registrar {
    use serde_json::Value;
    use std::time::SystemTime;

    use super::Refusal;
    use crate::elections::gate::Acting;
    use crate::server::AppState;

    pub(super) struct CheckedManifest;

    pub(super) async fn community(_state: &AppState) -> String {
        String::new()
    }

    pub(super) async fn check(
        _state: &AppState,
        _acting: &Acting<'_>,
        _manifest: &Value,
        _now: SystemTime,
    ) -> Result<CheckedManifest, Refusal> {
        Err(Refusal::Template(
            "this community does not run elections, which a motion is put to".into(),
        ))
    }

    pub(super) async fn create(
        _state: &AppState,
        _acting: &Acting<'_>,
        _requester: &str,
        _manifest: &Value,
        _checked: CheckedManifest,
        _now: SystemTime,
    ) -> Result<(), Refusal> {
        Err(Refusal::Template(
            "this community does not run elections, which a motion is put to".into(),
        ))
    }
}

fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// `meeting/motions/open/0.1` (items 1 – 6).
async fn handle_motion(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<motions_open::Payload>(&doc) {
        return r;
    }
    let guard = ce::WRITE_LOCK.lock().await;
    let st = match meeting_for(state, &who, &doc, MOTION_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2, and the registrar's own authority over a stated template.
    if !(st.host() || st.chair) {
        return denied(
            &doc,
            "a motion is opened by the meeting's chair or its hosts",
        );
    }
    let registrar = tri!(
        &doc,
        crate::acl::get_acl_entry(&state.acl_ks, &who.did).await
    )
    .is_some_and(|e| e.can(Capability::ElectionsManage, None));
    if !registrar {
        return denied(
            &doc,
            "stating an election's template takes the authority the registrar asks for it \
             (vtc.elections.manage)",
        );
    }
    let ev = st.seen.ev.clone();
    // Item 3.
    if ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            MOTION_ERR_EVENT_CANCELLED,
            "This meeting was cancelled.",
        );
    }
    // A motion's roll is `listed`, and a listed roll is shown to every party it lists
    // (VTI-VOT-015): on a `hidden` roster it would show who is present, and an `anonymous`
    // registrant has no identifier to list (VTI-EVT-262, VTI-EVT-250). The task has no code of
    // its own for this, so it is the registrar's refusal, named in `details`.
    if ev.roster != Roster::Visible {
        return declared_with(
            &doc,
            MOTION_ERR_ELECTION_REFUSED,
            "A motion is not opened at a meeting whose roster is not visible: its roll would \
             show those present.",
            json!({
                "code": ce::attachments::ROSTER_NOT_LISTABLE,
                "message": format!(
                    "the meeting's roster is {}; a listed roll would expose it (VTI-EVT-262)",
                    ev.roster.as_str()
                ),
            }),
        );
    }
    let now = SystemTime::now();
    if ev.status != Lifecycle::Published || !mtg::running(&ev, now) {
        return declared(
            &doc,
            MOTION_ERR_NOT_DURING_MEETING,
            "A motion is opened while the meeting is running.",
        );
    }
    let ks = &state.events_ks;
    let mut m = tri!(&doc, mtg::get(ks, &ev.event_id).await);
    let quorum = match &m.quorum_rule {
        Some(rule) => Some(tri!(&doc, mtg::quorum(state, &ev, rule, now).await)),
        None => None,
    };
    match &quorum {
        Some(q) if q.met => {}
        Some(q) => {
            return declared_with(
                &doc,
                MOTION_ERR_QUORUM_NOT_MET,
                "Quorum is not met now.",
                json!({ "present": q.present, "required": q.required }),
            );
        }
        None => {
            return declared_with(
                &doc,
                MOTION_ERR_QUORUM_NOT_MET,
                "The meeting has no quorum rule, so it cannot decide.",
                json!({ "present": 0, "required": 0 }),
            );
        }
    }
    let present = quorum.map_or(0, |q| q.present);
    let Some((_, end)) = mtg::window(&ev, now) else {
        return malformed(&doc, "the meeting's time does not read");
    };
    let closes = match str_of(&doc.payload, "votingClosesAt") {
        None => end,
        Some(t) => match affinidi_time::parse_rfc3339(t) {
            Ok(t) => t,
            Err(_) => return malformed(&doc, "votingClosesAt is not a date-time"),
        },
    };
    if closes > end || closes <= now {
        return declared_with(
            &doc,
            MOTION_ERR_TEMPLATE_INVALID,
            "Voting on a motion closes after now and no later than the meeting's end.",
            json!({ "reason": "votingClosesAt is outside the meeting" }),
        );
    }
    // Item 4: the manifest, as the registrar takes it. Before the roll is read: no backup is
    // restored until the motion's election stands.
    let acting = tri!(&doc, state.elections.acting());
    let motion_id = mtg::new_motion_id();
    let election_id = mtg::election_id_for(&ev.event_id, &motion_id);
    let roll = tri!(&doc, mtg::present_members(state, &ev, now).await);
    let title = str_of(&doc.payload, "title")
        .unwrap_or_default()
        .to_string();
    let mut manifest = doc.payload["template"].clone();
    if let Some(obj) = manifest.as_object_mut() {
        obj.insert("electionId".into(), json!(election_id));
        obj.insert("community".into(), json!(registrar::community(state).await));
        obj.insert("title".into(), json!(title));
        obj.insert("roll".into(), json!({ "rule": "listed", "listed": roll }));
        obj.insert("registrationOpensAt".into(), json!(stamp(now)));
        obj.insert("votingOpensAt".into(), json!(stamp(now)));
        obj.insert("votingClosesAt".into(), json!(stamp(closes)));
        // A motion is the meeting's decision, never the community's (VTI-VOT-081).
        obj.insert("binding".into(), json!(false));
    }
    let checked = match registrar::check(state, &acting, &manifest, now).await {
        Ok(c) => c,
        Err(e) => return motion_refusal(&doc, e),
    };
    // Item 5: the motion names its election before the election exists.
    let mut motion = json!({
        "motionId": motion_id,
        "title": title,
        "electionId": election_id,
        "openedAt": stamp(now),
        "presentAtOpening": present,
    });
    if let Some(item) = str_of(&doc.payload, "agendaItemId") {
        motion["agendaItemId"] = json!(item);
    }
    m.motions.push(motion.clone());
    tri!(&doc, mtg::put(ks, &m).await);
    drop(guard);
    if let Err(e) = registrar::create(state, &acting, &who.did, &manifest, checked, now).await {
        // Nothing was created: the motion goes with it.
        let _guard = ce::WRITE_LOCK.lock().await;
        if let Ok(mut m) = mtg::get(ks, &ev.event_id).await {
            m.motions.retain(|x| x["motionId"] != json!(motion_id));
            let _ = mtg::put(ks, &m).await;
        }
        return motion_refusal(&doc, e);
    }
    // Item 6.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            meeting_change(
                &ev.event_id,
                "meetingMotionOpened",
                vec![
                    format!("motion:{motion_id}"),
                    format!("election:{election_id}")
                ]
            )
        )
        .await
    );
    success_response(&doc, json!({ "motion": motion }))
}

// ─── minutes ─────────────────────────────────────────────────────────────

fn approved(m: &Meeting) -> bool {
    m.minutes
        .as_ref()
        .is_some_and(|x| x["state"].as_str() == Some("approved"))
}

/// `meeting/minutes/record/0.1` (items 1 – 5).
async fn handle_minutes_record(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<minutes_record::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match meeting_for(state, &who, &doc, MINUTES_RECORD_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !(st.secretary || st.chair) {
        return denied(
            &doc,
            "a meeting's minutes are recorded by its secretary or chair",
        );
    }
    let ks = &state.events_ks;
    let ev_id = st.seen.ev.event_id.clone();
    let mut m = tri!(&doc, mtg::get(ks, &ev_id).await);
    // Item 3.
    if approved(&m) {
        return declared(
            &doc,
            MINUTES_RECORD_ERR_MINUTES_APPROVED,
            "These minutes are approved and fixed; a correction is a later record.",
        );
    }
    let record = str_of(&doc.payload, "roomRecordId");
    let text = str_of(&doc.payload, "text");
    let room = tri!(&doc, mtg::has_room(ks, &ev_id).await);
    // Item 4 (VTI-EVT-265): kept in the meeting's room where it has one, as text otherwise.
    let minutes = match (record, text) {
        (Some(r), None) if room => json!({ "state": "draft", "roomRecordId": r }),
        (None, Some(t)) if !room => json!({ "state": "draft", "text": t }),
        (Some(_), None) => {
            return declared(
                &doc,
                MINUTES_RECORD_ERR_MINUTES_INVALID,
                "This meeting has no room; record the minutes as text.",
            );
        }
        (None, Some(_)) => {
            return declared(
                &doc,
                MINUTES_RECORD_ERR_MINUTES_INVALID,
                "This meeting's minutes are kept in its room; name the record there.",
            );
        }
        _ => {
            return declared(
                &doc,
                MINUTES_RECORD_ERR_MINUTES_INVALID,
                "Minutes are either a record in the meeting's room or text, not both or neither.",
            );
        }
    };
    let mut minutes = minutes;
    minutes["recordedAt"] = json!(stamp(SystemTime::now()));
    m.minutes = Some(minutes.clone());
    tri!(&doc, mtg::put(ks, &m).await);
    drop(_guard);
    // Item 5: by reference, never the text.
    let fields = match record {
        Some(r) => vec![format!("record:{r}")],
        None => vec!["text".to_string()],
    };
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            meeting_change(&ev_id, "meetingMinutesRecorded", fields)
        )
        .await
    );
    success_response(&doc, json!({ "eventId": ev_id, "minutes": minutes }))
}

/// `meeting/minutes/approve/0.1` (items 1 – 5).
async fn handle_minutes_approve(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<minutes_approve::Payload>(&doc) {
        return r;
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    let st = match meeting_for(state, &who, &doc, MINUTES_APPROVE_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !st.chair {
        return denied(&doc, "a meeting's minutes are approved by its chair");
    }
    let ks = &state.events_ks;
    let ev_id = st.seen.ev.event_id.clone();
    let mut m = tri!(&doc, mtg::get(ks, &ev_id).await);
    // Item 3.
    if approved(&m) {
        return declared(
            &doc,
            MINUTES_APPROVE_ERR_MINUTES_APPROVED,
            "These minutes are approved already.",
        );
    }
    let Some(mut minutes) = m.minutes.clone() else {
        return declared(
            &doc,
            MINUTES_APPROVE_ERR_NO_MINUTES,
            "This meeting has no minutes to approve.",
        );
    };
    // Item 4.
    minutes["state"] = json!("approved");
    minutes["approvedAt"] = json!(stamp(SystemTime::now()));
    m.minutes = Some(minutes.clone());
    tri!(&doc, mtg::put(ks, &m).await);
    drop(_guard);
    // Item 5.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            meeting_change(&ev_id, "meetingMinutesApproved", Vec::new())
        )
        .await
    );
    success_response(&doc, json!({ "eventId": ev_id, "minutes": minutes }))
}

// ─── action items ────────────────────────────────────────────────────────

fn action_change(
    event: &str,
    action: &str,
    what: &str,
    assignee: Option<&str>,
) -> EventChangedData {
    EventChangedData {
        entry_id: assignee.map(str::to_string),
        ..meeting_change(event, what, vec![format!("action:{action}")])
    }
}

/// `meeting/actions/add/0.1` (items 1 – 4).
async fn handle_action_add(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<act_add::Payload>(&doc) {
        return r;
    }
    let st = match meeting_for(state, &who, &doc, ACTION_ADD_ERR_NOT_A_MEETING).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    // Item 2.
    if !st.runs() {
        return denied(
            &doc,
            "a meeting's action items are recorded by its chair, its secretary or its hosts",
        );
    }
    let p = &doc.payload;
    let assignee = str_of(p, "assignee").unwrap_or_default();
    if tri!(&doc, active_entry(state, assignee).await).is_none() {
        return declared(
            &doc,
            ACTION_ADD_ERR_ASSIGNEE_NOT_ELIGIBLE,
            "An action item is assigned to an active member.",
        );
    }
    // Item 3.
    let now = stamp(SystemTime::now());
    let ev_id = st.seen.ev.event_id.clone();
    let id = mtg::new_action_id();
    let mut action = json!({
        "actionId": id,
        "eventId": ev_id,
        "title": p["title"],
        "assignee": assignee,
        "status": "open",
        "createdAt": now,
        "updatedAt": now,
    });
    for k in ["dueAt", "links"] {
        if let Some(v) = p.get(k) {
            action[k] = v.clone();
        }
    }
    tri!(&doc, mtg::put_action(&state.events_ks, &action).await);
    // Item 4.
    tri!(
        &doc,
        audit(
            state,
            &who.did,
            action_change(&ev_id, &id, "meetingActionAdded", Some(assignee))
        )
        .await
    );
    success_response(&doc, json!({ "action": action }))
}

/// What `who` may do with an action item of `ev_id`: see it, and change it whole.
async fn action_standing(
    state: &AppState,
    who: &Viewer,
    action: &Value,
) -> Result<(bool, bool), vti_common::error::AppError> {
    let ev_id = action["eventId"].as_str().unwrap_or_default();
    let assignee = action["assignee"].as_str();
    let own = who.entry_id.as_deref().is_some_and(|e| Some(e) == assignee);
    let Some(ev) = ce::get_event(&state.events_ks, ev_id).await? else {
        return Ok((own, false));
    };
    let seen = visible_event(state, who, ev_id).await?;
    let host = seen.as_ref().is_some_and(|s| s.host);
    let runs = host
        || who.holds_meeting_role(&ev, Role::Chair)
        || who.holds_meeting_role(&ev, Role::Secretary);
    let going_visible = ev.roster == Roster::Visible
        && seen
            .as_ref()
            .and_then(|s| s.own.as_ref())
            .is_some_and(|r| r.status == RegStatus::Going);
    Ok((own || runs || going_visible, runs))
}

/// `meeting/actions/update/0.1` (items 1 – 4).
async fn handle_action_update(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<act_update::Payload>(&doc) {
        return r;
    }
    // A portal's delegated key signs only the assignee's own status change (VTI-EVT-095).
    let via_portal = ctx.verified_signer.as_deref() != Some(who.did.as_str());
    let _guard = ce::WRITE_LOCK.lock().await;
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "actionId").unwrap_or_default();
    let gone = || {
        declared(
            &doc,
            ACTION_UPDATE_ERR_ACTION_NOT_FOUND,
            "No action item you may see has this identifier.",
        )
    };
    let Some(mut action) = tri!(&doc, mtg::get_action(ks, id).await) else {
        return gone();
    };
    // Item 1.
    let (sees, runs) = tri!(&doc, action_standing(state, &who, &action).await);
    if !sees {
        return gone();
    }
    let p = &doc.payload;
    let whole = ["title", "assignee", "dueAt"]
        .iter()
        .any(|k| p.get(*k).is_some());
    let own = who.entry_id.as_deref() == action["assignee"].as_str();
    // Item 2.
    if !(runs || own) || (whole && !runs) {
        return denied(
            &doc,
            "the assignee changes only an action item's status; its chair, secretary and hosts \
             change any of it",
        );
    }
    if via_portal && (whole || !own) {
        return denied(
            &doc,
            "only the assignee's own status change may be signed by the portal",
        );
    }
    // Item 3.
    if let Some(a) = str_of(p, "assignee")
        && tri!(&doc, active_entry(state, a).await).is_none()
    {
        return declared(
            &doc,
            ACTION_UPDATE_ERR_ASSIGNEE_NOT_ELIGIBLE,
            "An action item is assigned to an active member.",
        );
    }
    let mut changed = Vec::new();
    for k in ["title", "assignee", "dueAt", "status"] {
        if let Some(v) = p.get(k) {
            action[k] = v.clone();
            changed.push(format!("field:{k}"));
        }
    }
    action["updatedAt"] = json!(stamp(SystemTime::now()));
    tri!(&doc, mtg::put_action(ks, &action).await);
    drop(_guard);
    // Item 4.
    let ev_id = action["eventId"].as_str().unwrap_or_default().to_string();
    let mut row = action_change(
        &ev_id,
        id,
        "meetingActionUpdated",
        action["assignee"].as_str(),
    );
    row.fields.extend(changed);
    tri!(&doc, audit(state, &who.did, row).await);
    success_response(&doc, json!({ "action": action }))
}

/// `meeting/actions/list/0.1` (items 1 – 3).
async fn handle_action_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<act_list::Payload>(&doc) {
        return r;
    }
    let p = &doc.payload;
    let event = str_of(p, "eventId");
    let mine = p["assignedToMe"].as_bool() == Some(true);
    // Item 1.
    if event.is_some() == mine {
        return declared(
            &doc,
            ACTION_LIST_ERR_FILTER_INVALID,
            "Name exactly one of a meeting and your own items (`assignedToMe: true`).",
        );
    }
    let entry = tri!(&doc, own_entry(state, &who).await);
    let ks = &state.events_ks;
    let mut items = match event {
        // Item 3.
        None => tri!(&doc, mtg::actions_assigned(ks, &entry).await),
        // Item 2.
        Some(id) => {
            // An event of another kind holds no action items; this task declares no refusal for
            // one, so it is answered as one with none.
            if let Some(seen) = tri!(&doc, visible_event(state, &who, id).await)
                && !mtg::is_meeting(&seen.ev)
            {
                return success_response(&doc, json!({ "items": [] }));
            }
            let st = match meeting_for(state, &who, &doc, SHOW_ERR_NOT_A_MEETING).await {
                Ok(s) => s,
                Err(r) => return r,
            };
            let all = tri!(&doc, mtg::actions_of(ks, id).await);
            let whole = st.runs() || (st.seen.ev.roster == Roster::Visible && st.going());
            if whole {
                all
            } else {
                all.into_iter()
                    .filter(|a| a["assignee"].as_str() == Some(entry.as_str()))
                    .collect()
            }
        }
    };
    if let Some(statuses) = p["statuses"].as_array() {
        items.retain(|a| statuses.contains(&a["status"]));
    }
    let binding = format!(
        "meeting-actions:{}:{}:{}",
        who.did,
        event.unwrap_or("mine"),
        p["statuses"]
    );
    let (page_items, next) = match page(state, &doc, &binding, &items, 100).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut out = json!({ "items": page_items });
    if let Some(n) = next {
        out["nextCursor"] = json!(n);
    }
    success_response(&doc, out)
}
