//! A meeting's governance (`vtc/events/meeting/*`, VTI-EVT-255 – 268): an event of kind
//! `meeting` with an agenda, a chair and a secretary, a roll call taken from its check-ins, a
//! quorum that gates motions, motions decided by the community's own elections, minutes and
//! action items.
//!
//! Nothing here confers authority (VTI-EVT-002). The chair and the secretary are held by
//! appointment — `vtc.events.chair` / `vtc.events.secretary` qualified by the event, a grant on
//! the holder's access-control entry ([`crate::acl::appointment`], VTI-EVT-257) — never as a
//! field of the meeting. The roll call is the meeting's check-ins, never a list kept beside them
//! (VTI-EVT-258). A motion names its election and never copies the election's state
//! (VTI-EVT-262).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value |
//! |---|---|
//! | `mtg:<eventId>` | [`Meeting`]: the agenda, the quorum rule, the motions, the minutes |
//! | `mact:<eventId>:<actionId>` | one action item (`MeetingActionItem`), as answered |
//! | `macti:<actionId>` | the event an action item belongs to |

use std::collections::BTreeSet;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::series::Occurrence;
use super::{EventRecord, RegStatus, Registration};
use crate::acl::appointment::{self, Kind};
use crate::server::AppState;

/// The kind an event must be for a meeting operation (VTI-EVT-255).
pub const MEETING_KIND: &str = "meeting";

/// The most agenda items a meeting holds (`agenda/update/0.1`, `maxItems`).
pub const MAX_AGENDA_ITEMS: usize = 100;

/// What a meeting holds beyond its event. The agenda, the rule, the motions and the minutes are
/// kept in their wire shape (`vtc/events/meeting/_shared/0.1`), checked when written.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meeting {
    pub event_id: String,
    /// `MeetingAgendaItem`s, in order (VTI-EVT-256).
    #[serde(default)]
    pub agenda: Vec<Value>,
    /// `MeetingQuorumRule` (VTI-EVT-260).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum_rule: Option<Value>,
    /// `MeetingMotion`s, oldest first (VTI-EVT-262).
    #[serde(default)]
    pub motions: Vec<Value>,
    /// `MeetingMinutes` (VTI-EVT-265).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<Value>,
}

/// Whether `ev` is a meeting (VTI-EVT-255).
#[must_use]
pub fn is_meeting(ev: &EventRecord) -> bool {
    ev.kind == MEETING_KIND
}

fn meeting_key(event: &str) -> String {
    format!("mtg:{event}")
}
fn action_key(event: &str, id: &str) -> String {
    format!("mact:{event}:{id}")
}
fn action_index_key(id: &str) -> String {
    format!("macti:{id}")
}

#[must_use]
pub fn new_agenda_item_id() -> String {
    super::new_id_with("agi")
}
#[must_use]
pub fn new_motion_id() -> String {
    super::new_id_with("mot")
}
#[must_use]
pub fn new_action_id() -> String {
    super::new_id_with("act")
}

/// The election a motion is put to: inside the election identifier's closed alphabet, and
/// unique within the community since the motion's identifier is.
#[must_use]
pub fn election_id_for(event_id: &str, motion_id: &str) -> String {
    format!("meeting.{event_id}.{motion_id}")
}

/// The meeting held for `event`: empty where nothing has been recorded yet.
///
/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, event: &str) -> Result<Meeting, AppError> {
    Ok(ks
        .get::<Meeting>(meeting_key(event))
        .await?
        .unwrap_or_else(|| Meeting {
            event_id: event.to_string(),
            ..Meeting::default()
        }))
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, m: &Meeting) -> Result<(), AppError> {
    ks.insert(meeting_key(&m.event_id), m).await
}

/// One action item, by its identifier.
///
/// # Errors
/// A store failure.
pub async fn get_action(ks: &KeyspaceHandle, id: &str) -> Result<Option<Value>, AppError> {
    let Some(raw) = ks.get_raw(action_index_key(id)).await? else {
        return Ok(None);
    };
    let event = String::from_utf8_lossy(&raw).to_string();
    ks.get(action_key(&event, id)).await
}

/// # Errors
/// A store failure.
pub async fn put_action(ks: &KeyspaceHandle, action: &Value) -> Result<(), AppError> {
    let (Some(event), Some(id)) = (action["eventId"].as_str(), action["actionId"].as_str()) else {
        return Err(AppError::Internal(
            "an action item needs its event and identifier".into(),
        ));
    };
    ks.insert_raw(action_index_key(id), event.as_bytes().to_vec())
        .await?;
    ks.insert(action_key(event, id), action).await
}

fn by_created(mut items: Vec<Value>) -> Vec<Value> {
    items.sort_by(|a, b| {
        let at = |v: &Value| v["createdAt"].as_str().unwrap_or_default().to_string();
        at(a)
            .cmp(&at(b))
            .then_with(|| a["actionId"].as_str().cmp(&b["actionId"].as_str()))
    });
    items
}

/// Every action item of `event`, oldest first.
///
/// # Errors
/// A store failure.
pub async fn actions_of(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Value>, AppError> {
    Ok(by_created(
        super::values(ks, &format!("mact:{event}:")).await?,
    ))
}

/// Every action item assigned to `entry`, across every meeting, oldest first (VTI-EVT-267).
///
/// # Errors
/// A store failure.
pub async fn actions_assigned(ks: &KeyspaceHandle, entry: &str) -> Result<Vec<Value>, AppError> {
    let all: Vec<Value> = super::values(ks, "mact:").await?;
    Ok(by_created(
        all.into_iter()
            .filter(|a| a["assignee"].as_str() == Some(entry))
            .collect(),
    ))
}

/// Forget everything a deleted meeting held: its record, its action items and its chair's
/// and secretary's appointments. A draft is the only event deleted, and it decided nothing.
///
/// # Errors
/// A store failure.
pub async fn on_event_deleted(state: &AppState, event: &str) -> Result<(), AppError> {
    let ks = &state.events_ks;
    ks.remove(meeting_key(event)).await?;
    for a in actions_of(ks, event).await? {
        if let Some(id) = a["actionId"].as_str() {
            ks.remove(action_key(event, id)).await?;
            ks.remove(action_index_key(id)).await?;
        }
    }
    appointment::withdraw_all(state, Kind::MeetingChair, event).await?;
    appointment::withdraw_all(state, Kind::MeetingSecretary, event).await?;
    Ok(())
}

// ─── roles ───────────────────────────────────────────────────────────────

/// A meeting's two roles (VTI-EVT-257).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Chair,
    Secretary,
}

impl Role {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "chair" => Some(Self::Chair),
            "secretary" => Some(Self::Secretary),
            _ => None,
        }
    }
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chair => "chair",
            Self::Secretary => "secretary",
        }
    }
    #[must_use]
    pub fn kind(self) -> Kind {
        match self {
            Self::Chair => Kind::MeetingChair,
            Self::Secretary => Kind::MeetingSecretary,
        }
    }
}

/// The holder of `role` at `event`, by directory entry and DID: the earliest live appointment.
///
/// # Errors
/// A store failure.
pub async fn holder(
    state: &AppState,
    event: &str,
    role: Role,
) -> Result<Option<(String, String)>, AppError> {
    for a in appointment::holders(state, role.kind(), event).await? {
        if let Some(e) = crate::directory::cards::entry_of(state.directory.ks(), &a.subject).await?
        {
            return Ok(Some((e, a.subject)));
        }
    }
    Ok(None)
}

/// The entries holding the chair and the secretary, as the role tasks answer them.
///
/// # Errors
/// A store failure.
pub async fn roles_wire(state: &AppState, event: &str) -> Result<Value, AppError> {
    let mut out = json!({ "eventId": event });
    for role in [Role::Chair, Role::Secretary] {
        if let Some((entry, _)) = holder(state, event, role).await? {
            out[role.as_str()] = json!(entry);
        }
    }
    Ok(out)
}

// ─── time ────────────────────────────────────────────────────────────────

/// What the meeting is about now: on a series, the occurrence running at `now`, else the next
/// one not yet ended; `None` on an event that is no series, or a series with nothing left.
#[must_use]
pub fn current_occurrence(ev: &EventRecord, now: SystemTime) -> Option<Occurrence> {
    ev.recurrence.as_ref()?;
    super::series::all(ev)
        .ok()?
        .into_iter()
        .filter(|o| o.end > now && !o.cancelled)
        .min_by_key(|o| o.start)
}

/// The start and end of the meeting as it stands now: the occurrence [`current_occurrence`]
/// names on a series, else the event's own time.
#[must_use]
pub fn window(ev: &EventRecord, now: SystemTime) -> Option<(SystemTime, SystemTime)> {
    if ev.recurrence.is_some() {
        return current_occurrence(ev, now).map(|o| (o.start, o.end));
    }
    ev.interval().ok()
}

/// Whether the meeting is running at `now` (VTI-EVT-262).
#[must_use]
pub fn running(ev: &EventRecord, now: SystemTime) -> bool {
    window(ev, now).is_some_and(|(start, end)| start <= now && now < end)
}

/// Whether the meeting has started at `now` (VTI-EVT-260): its first start is past.
#[must_use]
pub fn started(ev: &EventRecord, now: SystemTime) -> bool {
    if ev.recurrence.is_some() {
        return super::series::all(ev)
            .ok()
            .and_then(|all| all.iter().map(|o| o.start).min())
            .is_some_and(|first| first <= now);
    }
    ev.interval().is_ok_and(|(start, _)| start <= now)
}

// ─── quorum ──────────────────────────────────────────────────────────────

/// Why a quorum rule does not read (`quorum/set` item 3).
#[must_use]
pub fn rule_problem(rule: &Value) -> Option<&'static str> {
    let of = rule["of"].as_str();
    let count = rule.get("count").is_some();
    let fraction = rule.get("fractionPercent").is_some();
    if count == fraction {
        return Some("a quorum rule is exactly one of a count and a percentage");
    }
    match (of, rule.get("role").is_some()) {
        (Some("role"), true) | (Some("roster"), false) => None,
        (Some("role"), false) => Some("a rule counted over a role names the role"),
        _ => Some("only a rule counted over a role names one"),
    }
}

/// Where a meeting's quorum stands (`MeetingQuorumStatus`), and who is present toward it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quorum {
    pub present: u64,
    /// Those the rule counts against, where it is a fraction.
    pub eligible: Option<u64>,
    pub required: u64,
    pub met: bool,
}

impl Quorum {
    #[must_use]
    pub fn wire(&self) -> Value {
        let mut out = json!({
            "present": self.present,
            "required": self.required,
            "met": self.met,
        });
        if let Some(e) = self.eligible {
            out["eligible"] = json!(e);
        }
        out
    }
}

/// The occurrence a registration's check-in is read for: on a series, the occurrence the
/// meeting is about now (VTI-EVT-195).
fn occurrence_now(ev: &EventRecord, now: SystemTime) -> Option<String> {
    current_occurrence(ev, now).map(|o| o.original)
}

/// The registrations going to the meeting as it stands now, and of those, the ones checked in
/// — the roll call (VTI-EVT-258).
fn going_and_present(
    ev: &EventRecord,
    regs: &[Registration],
    now: SystemTime,
) -> (Vec<Registration>, Vec<Registration>) {
    let occ = occurrence_now(ev, now);
    let going: Vec<Registration> = super::regs_for(regs, occ.as_deref())
        .into_iter()
        .filter(|r| r.status == RegStatus::Going)
        .collect();
    let present = going
        .iter()
        .filter(|r| r.check_in_for(occ.as_deref()).is_some())
        .cloned()
        .collect();
    (going, present)
}

/// Whether `reg` is a member registered by their membership: no persona, no anonymous tag, no
/// guest and no partner's member (VTI-EVT-259).
fn identified_member(reg: &Registration) -> bool {
    !reg.guest && !reg.persona && reg.registrant_did.is_none() && !anonymous(reg)
}

#[cfg(feature = "vetting-pcs")]
fn anonymous(reg: &Registration) -> bool {
    super::anonymity::is_anonymous_key(&reg.entry_id)
}

/// Without `vetting-pcs` no anonymous registration is ever made (VTI-EVT-213).
#[cfg(not(feature = "vetting-pcs"))]
fn anonymous(_reg: &Registration) -> bool {
    false
}

/// The DIDs of the active members present at the meeting now, by membership: the roll of a
/// motion opened now (VTI-EVT-262).
///
/// # Errors
/// A store failure.
pub async fn present_members(
    state: &AppState,
    ev: &EventRecord,
    now: SystemTime,
) -> Result<Vec<String>, AppError> {
    let regs = super::registrations_of(&state.events_ks, &ev.event_id).await?;
    let (_, present) = going_and_present(ev, &regs, now);
    let mut out = BTreeSet::new();
    for r in present.iter().filter(|r| identified_member(r)) {
        if let Some(did) = active_member_did(state, &r.entry_id).await? {
            out.insert(did);
        }
    }
    Ok(out.into_iter().collect())
}

async fn active_member_did(state: &AppState, entry: &str) -> Result<Option<String>, AppError> {
    let Some(card) = crate::directory::cards::get(state.directory.ks(), entry).await? else {
        return Ok(None);
    };
    Ok(
        crate::member_portal::active::active_member(state, &card.did)
            .await?
            .map(|_| card.did),
    )
}

async fn holds_role(state: &AppState, did: &str, role: &str) -> Result<bool, AppError> {
    Ok(crate::acl::get_acl_entry(&state.acl_ks, did)
        .await?
        .is_some_and(|e| e.role.to_string() == role))
}

/// Where `rule` stands for `ev` at `now`, read from the roll call (VTI-EVT-258, VTI-EVT-261). A
/// rule over the roster counts every registration going; a rule over a role counts only members
/// registered by their membership who are active and hold it — never a persona or an anonymous
/// registration (VTI-EVT-259).
///
/// # Errors
/// A store failure.
pub async fn quorum(
    state: &AppState,
    ev: &EventRecord,
    rule: &Value,
    now: SystemTime,
) -> Result<Quorum, AppError> {
    let regs = super::registrations_of(&state.events_ks, &ev.event_id).await?;
    let (going, present) = going_and_present(ev, &regs, now);
    let (present, eligible) = match rule["of"].as_str() {
        Some("role") => {
            let role = rule["role"].as_str().unwrap_or_default();
            let mut counted = 0u64;
            for r in present.iter().filter(|r| identified_member(r)) {
                if let Some(did) = active_member_did(state, &r.entry_id).await?
                    && holds_role(state, &did, role).await?
                {
                    counted += 1;
                }
            }
            let mut eligible = 0u64;
            for e in crate::acl::list_acl_entries(&state.acl_ks).await? {
                if e.role.to_string() == role
                    && crate::member_portal::active::active_member(state, &e.did)
                        .await?
                        .is_some()
                {
                    eligible += 1;
                }
            }
            (counted, eligible)
        }
        _ => (present.len() as u64, going.len() as u64),
    };
    let (required, eligible) = match (rule["count"].as_u64(), rule["fractionPercent"].as_u64()) {
        (Some(c), _) => (c, None),
        (None, Some(pct)) => ((eligible * pct).div_ceil(100), Some(eligible)),
        (None, None) => (0, None),
    };
    Ok(Quorum {
        present,
        eligible,
        required,
        met: present >= required,
    })
}

// ─── rooms ───────────────────────────────────────────────────────────────

/// Whether the meeting has a room attached (VTI-EVT-240, 244), where its minutes are kept
/// (VTI-EVT-265).
///
/// # Errors
/// A store failure.
pub async fn has_room(ks: &KeyspaceHandle, event: &str) -> Result<bool, AppError> {
    Ok(super::attachments::live_of_event(ks, event)
        .await?
        .iter()
        .any(|a| {
            matches!(
                a.kind,
                super::attachments::Kind::Room | super::attachments::Kind::OptInRoom
            )
        }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_evt_260_a_rule_is_exactly_one_measure_and_names_a_role_only_over_one() {
        assert_eq!(rule_problem(&json!({ "of": "roster", "count": 3 })), None);
        assert_eq!(
            rule_problem(&json!({ "of": "role", "role": "member", "fractionPercent": 50 })),
            None
        );
        assert!(rule_problem(&json!({ "of": "roster" })).is_some());
        assert!(
            rule_problem(&json!({ "of": "roster", "count": 3, "fractionPercent": 5 })).is_some()
        );
        assert!(rule_problem(&json!({ "of": "role", "count": 3 })).is_some());
        assert!(rule_problem(&json!({ "of": "roster", "role": "member", "count": 3 })).is_some());
    }

    fn reg(id: &str, status: RegStatus) -> Registration {
        let t = SystemTime::now();
        Registration {
            registration_id: format!("reg_{id}"),
            event_id: "evt_x".into(),
            entry_id: format!("dir_{id}"),
            registrant_did: None,
            status,
            guests: 0,
            answers: None,
            code_of_conduct_acknowledged: None,
            waitlisted_at: None,
            roster: super::super::Roster::Visible,
            event_sequence: 0,
            note: None,
            guest: false,
            persona: false,
            checked_in: None,
            ticket: None,
            ticket_slot: None,
            occurrence: None,
            occurrence_check_ins: Default::default(),
            created_at: t,
            updated_at: t,
        }
    }

    /// VTI-EVT-259: a persona, a guest or a partner's member never counts toward a quorum over
    /// a role — only a member registered by their membership does.
    #[test]
    fn vti_evt_259_only_members_by_membership_count_over_a_role() {
        assert!(identified_member(&reg("m", RegStatus::Going)));
        let mut persona = reg("p", RegStatus::Going);
        persona.persona = true;
        persona.registrant_did = Some("did:key:z6MkPersona".into());
        assert!(!identified_member(&persona));
        let mut guest = reg("g", RegStatus::Going);
        guest.guest = true;
        assert!(!identified_member(&guest));
        let mut partner = reg("x", RegStatus::Going);
        partner.registrant_did = Some("did:key:z6MkPartner".into());
        assert!(!identified_member(&partner));
    }

    #[test]
    fn identifiers_match_their_patterns() {
        for (id, prefix) in [
            (new_agenda_item_id(), "agi_"),
            (new_motion_id(), "mot_"),
            (new_action_id(), "act_"),
        ] {
            let rest = id.strip_prefix(prefix).unwrap();
            assert!((16..=64).contains(&rest.len()), "{id}");
        }
        let e = election_id_for("evt_AAAAAAAAAAAAAAAAAAAAAA", &new_motion_id());
        assert!(e.len() <= 128);
        assert!(
            e.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        );
    }
}
