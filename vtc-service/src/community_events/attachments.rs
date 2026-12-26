//! What an event's hosts attach to it (`vtc/events/attachments/*`, VTI-EVT-240 – 245, 250):
//! a community room bound to its roster, an opt-in room on a hidden roster, a board whose
//! audience is the event, a community election, or a material released to each registrant
//! who is going.
//!
//! # A bound room
//!
//! A `room` attachment is a source of room admissions exactly as a group's room binding is
//! (VTI-EVT-240, VTI-DIR-090 – 093): [`crate::groups::bindings`]'s reconciler reads each live
//! one as a binding whose group is `event:<eventId>` ([`room_bindings`]) and whose members are
//! the event's registrants the attachment admits ([`room_members`]) — offering each admission
//! through the room, recording the attachment as a source of it, and owing its removal once no
//! source is left. An attachment being removed, or whose event ended longer ago than
//! `[events] room_retention_days`, covers nobody, and is forgotten once nothing names it
//! (VTI-EVT-241, 242).
//!
//! A room is bound only on a `visible` roster (VTI-EVT-243); a draft whose roster is later set
//! otherwise covers nobody, so a binding never shows a hidden roster's registrants to each
//! other.
//!
//! # An opt-in room
//!
//! Kept and listed with its disclosure (VTI-EVT-244). The community admits nobody to it of its
//! own accord: a registrant's own signed request (`attachments/enter`), naming the digest of the
//! disclosure they were shown, is the only path in (VTI-EVT-246). Each request is kept as an
//! [`Entry`] — the identifier they registered by, the one they are a member by or a persona's —
//! and the reconciler reads a live opt-in room as a binding exactly as it reads a bound room,
//! whose members are the entries that still stand ([`room_members`]): the entry is the
//! admission's source (VTI-DIR-092). An entry stops standing when its registrant leaves
//! (`attachments/leave`), when the registration it rests on is withdrawn or removed or stops
//! being `going`, or when the room is detached — and once it stops it is ended for good, so a
//! registrant who registers again is not readmitted without asking again. Nothing about an
//! entry is answered to anyone: the room shows its members to each other, and that is all.

use crate::clock;
use std::collections::BTreeSet;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{EventRecord, RegStatus, Registration, Roster};
use crate::groups::bindings::Binding;
use crate::server::AppState;

/// The most attachments one event has (`attachments/list` answers at most 64).
pub const MAX_ATTACHMENTS: usize = 64;

/// The group a bound room's synthetic binding names: `event:<eventId>` (VTI-EVT-240).
pub const EVENT_SOURCE_PREFIX: &str = "event:";

/// What a bound room grants an attendee.
pub const ROOM_ACTIONS: [&str; 2] = ["read", "write"];

/// How long a bound room's admission is valid before the reconciler renews it.
pub const ROOM_VALID_FOR: &str = "P30D";

/// `EventAttachmentKind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Kind {
    Room,
    OptInRoom,
    Board,
    Election,
    Material,
}

impl Kind {
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "room" => Self::Room,
            "optInRoom" => Self::OptInRoom,
            "board" => Self::Board,
            "election" => Self::Election,
            "material" => Self::Material,
            _ => return None,
        })
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Room => "room",
            Self::OptInRoom => "optInRoom",
            Self::Board => "board",
            Self::Election => "election",
            Self::Material => "material",
        }
    }
}

/// `EventRoomAdmits` (VTI-EVT-241).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Admits {
    #[default]
    Going,
    GoingAndMaybe,
}

/// One attachment as this community keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Attachment {
    pub attachment_id: String,
    pub event_id: String,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admits: Option<Admits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election_id: Option<String>,
    /// `EventMaterial`, as received and checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub material: Option<Value>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub attached_at: SystemTime,
    /// The host who attached it, by DID: audited, never answered.
    pub attached_by: String,
    /// A bound room being removed: it covers nobody, and is forgotten once no admission names
    /// it (VTI-EVT-242). Never answered — a removed attachment is gone from every list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removing: bool,
}

impl Attachment {
    /// Whether it names the same room, board or election as `other` (`alreadyAttached`).
    #[must_use]
    pub fn same_target(&self, other: &Self) -> bool {
        match self.kind {
            Kind::Room | Kind::OptInRoom => {
                matches!(other.kind, Kind::Room | Kind::OptInRoom) && self.room_id == other.room_id
            }
            Kind::Board => other.kind == Kind::Board && self.board_id == other.board_id,
            Kind::Election => other.kind == Kind::Election && self.election_id == other.election_id,
            Kind::Material => false,
        }
    }

    /// `EventAttachment`.
    #[must_use]
    pub fn wire(&self) -> Value {
        let mut out = json!({
            "attachmentId": self.attachment_id,
            "eventId": self.event_id,
            "kind": self.kind.as_str(),
            "attachedAt": clock::secs(self.attached_at),
        });
        if let Some(r) = &self.room_id {
            out["roomId"] = json!(r);
        }
        if self.kind == Kind::Room {
            out["admits"] = json!(self.admits.unwrap_or_default());
        }
        if let Some(d) = &self.disclosure {
            out["disclosure"] = json!(d);
        }
        if let Some(b) = &self.board_id {
            out["boardId"] = json!(b);
        }
        if let Some(e) = &self.election_id {
            out["electionId"] = json!(e);
        }
        if let Some(m) = &self.material {
            out["material"] = m.clone();
        }
        out
    }

    /// The group binding a bound room is read as by the reconciler: group `event:<eventId>`,
    /// its own identifier, active unless it is being removed.
    #[must_use]
    pub fn as_binding(&self) -> Option<Binding> {
        if !settles_admissions(self.kind) {
            return None;
        }
        Some(Binding {
            binding_id: self.attachment_id.clone(),
            group_id: format!("{EVENT_SOURCE_PREFIX}{}", self.event_id),
            binding: json!({
                "kind": "room",
                "roomId": self.room_id.clone()?,
                "actions": ROOM_ACTIONS,
                "validFor": ROOM_VALID_FOR,
            }),
            state: if self.removing {
                Binding::REMOVING
            } else {
                Binding::ACTIVE
            }
            .into(),
            created_at: self.attached_at,
            created_by: self.attached_by.clone(),
            reason: if self.kind == Kind::OptInRoom {
                format!("Opt-in room of {}.", self.event_id)
            } else {
                format!("Event room binding for {}.", self.event_id)
            },
            delegated_by: None,
        })
    }
}

/// A fresh attachment identifier: `att_` and 22 characters of randomness.
#[must_use]
pub fn new_attachment_id() -> String {
    super::new_id_with("att")
}

fn att_key(event: &str, id: &str) -> String {
    format!("eatt:{event}:{id}")
}
fn atti_key(id: &str) -> String {
    format!("eatti:{id}")
}

/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, a: &Attachment) -> Result<(), AppError> {
    ks.insert_raw(atti_key(&a.attachment_id), a.event_id.as_bytes().to_vec())
        .await?;
    ks.insert(att_key(&a.event_id, &a.attachment_id), a).await?;
    crate::groups::bindings::kick();
    Ok(())
}

/// # Errors
/// A store failure.
pub async fn get(ks: &KeyspaceHandle, id: &str) -> Result<Option<Attachment>, AppError> {
    let Some(raw) = ks.get_raw(atti_key(id)).await? else {
        return Ok(None);
    };
    let event = String::from_utf8_lossy(&raw).to_string();
    ks.get(att_key(&event, id)).await
}

/// Forget an attachment, its index and every entry to it.
///
/// # Errors
/// A store failure.
pub async fn forget(ks: &KeyspaceHandle, a: &Attachment) -> Result<(), AppError> {
    for e in entries_of(ks, &a.attachment_id).await? {
        end_entry(ks, &e).await?;
    }
    ks.remove(att_key(&a.event_id, &a.attachment_id)).await?;
    ks.remove(atti_key(&a.attachment_id)).await
}

/// Whether an attachment goes into removal rather than being forgotten at once: a room of
/// either kind, whose admissions the reconciler settles first (VTI-DIR-092, 093).
#[must_use]
pub fn settles_admissions(kind: Kind) -> bool {
    matches!(kind, Kind::Room | Kind::OptInRoom)
}

// ─── entries to an opt-in room ───────────────────────────────────────────

/// One registrant's entry to an opt-in room (VTI-EVT-246): kept only as the source of their
/// admission, and never answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    pub attachment_id: String,
    pub event_id: String,
    /// The identifier that entered and is offered admission: the one they are a member by, or
    /// a persona's (VTI-EVT-230).
    pub identifier: String,
    /// The registration it rests on is a persona's, kept by that identifier.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub persona: bool,
    /// The digest of the disclosure they were shown.
    pub disclosure_digest: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub entered_at: SystemTime,
}

fn entry_key(attachment: &str, identifier: &str) -> String {
    format!("eopt:{attachment}:{identifier}")
}

/// The SHA-256 digest of a disclosure's UTF-8 text, base64url without padding (VTI-EVT-246).
#[must_use]
pub fn disclosure_digest(disclosure: &str) -> String {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(disclosure.as_bytes()))
}

/// # Errors
/// A store failure.
pub async fn get_entry(
    ks: &KeyspaceHandle,
    attachment: &str,
    identifier: &str,
) -> Result<Option<Entry>, AppError> {
    ks.get(entry_key(attachment, identifier)).await
}

/// # Errors
/// A store failure.
pub async fn put_entry(ks: &KeyspaceHandle, e: &Entry) -> Result<(), AppError> {
    ks.insert(entry_key(&e.attachment_id, &e.identifier), e)
        .await?;
    crate::groups::bindings::kick();
    Ok(())
}

/// End an entry: it no longer stands, and the reconciler owes the removal of the admission it
/// was the source of, where nothing else admits them.
///
/// # Errors
/// A store failure.
pub async fn end_entry(ks: &KeyspaceHandle, e: &Entry) -> Result<(), AppError> {
    ks.remove(entry_key(&e.attachment_id, &e.identifier))
        .await?;
    crate::groups::bindings::kick();
    Ok(())
}

/// Every entry to `attachment`.
///
/// # Errors
/// A store failure.
pub async fn entries_of(ks: &KeyspaceHandle, attachment: &str) -> Result<Vec<Entry>, AppError> {
    super::values(ks, &format!("eopt:{attachment}:")).await
}

/// Whether `reg` is one `identifier` registered by and `going` — as the member whose directory
/// entry is `member_entry`, or with no entry as a persona — and, on a series registered by
/// occurrence, for an occurrence that has not ended at `now` (VTI-EVT-246).
#[must_use]
pub fn going_by(
    ev: &EventRecord,
    reg: &Registration,
    identifier: &str,
    member_entry: Option<&str>,
    now: SystemTime,
) -> bool {
    if reg.status != RegStatus::Going || reg.guest {
        return false;
    }
    let by = match member_entry {
        Some(entry) => !reg.persona && reg.registrant_did.is_none() && reg.entry_id == entry,
        None => reg.persona && reg.registrant_did.as_deref() == Some(identifier),
    };
    if !by {
        return false;
    }
    match &reg.occurrence {
        Some(o) => super::series::all(ev)
            .unwrap_or_default()
            .iter()
            .any(|occ| &occ.original == o && occ.end > now),
        None => true,
    }
}

/// Whether `e` still stands at `now`: its event's roster is `hidden`, and a registration
/// `going` that its identifier made holds — by an active member of the community, for a
/// member's (VTI-EVT-246).
async fn entry_stands(
    state: &AppState,
    ev: &EventRecord,
    regs: &[Registration],
    e: &Entry,
    now: SystemTime,
) -> Result<bool, AppError> {
    if ev.roster != Roster::Hidden {
        return Ok(false);
    }
    let member_entry = if e.persona {
        None
    } else {
        if crate::member_portal::active::active_member(state, &e.identifier)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        match crate::directory::cards::entry_of(state.directory.ks(), &e.identifier).await? {
            Some(entry) => Some(entry),
            None => return Ok(false),
        }
    };
    Ok(regs
        .iter()
        .any(|r| going_by(ev, r, &e.identifier, member_entry.as_deref(), now)))
}

/// Whether `did` holds an entry, as a persona, to an opt-in room that still stands. Such a
/// persona lists and accepts the admission offered to it as the member it is a persona of
/// (VTI-EVT-244, 246; `vtc/rooms/offers/*`).
///
/// # Errors
/// A store failure.
pub async fn persona_entered(state: &AppState, did: &str) -> Result<bool, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    for a in all(ks).await? {
        if a.kind != Kind::OptInRoom || a.removing {
            continue;
        }
        let Some(e) = get_entry(ks, &a.attachment_id, did).await? else {
            continue;
        };
        if !e.persona {
            continue;
        }
        let Some(ev) = super::get_event(ks, &a.event_id).await? else {
            continue;
        };
        let regs = super::registrations_of(ks, &ev.event_id).await?;
        if entry_stands(state, &ev, &regs, &e, now).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Every attachment of `event`, removed ones included, oldest first.
///
/// # Errors
/// A store failure.
pub async fn of_event(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Attachment>, AppError> {
    let mut out: Vec<Attachment> = super::values(ks, &format!("eatt:{event}:")).await?;
    out.sort_by(|a, b| {
        a.attached_at
            .cmp(&b.attached_at)
            .then(a.attachment_id.cmp(&b.attachment_id))
    });
    Ok(out)
}

/// Every attachment, unordered.
///
/// # Errors
/// A store failure.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<Attachment>, AppError> {
    super::values(ks, "eatt:").await
}

/// The live attachments of `event` (those not being removed).
///
/// # Errors
/// A store failure.
pub async fn live_of_event(ks: &KeyspaceHandle, event: &str) -> Result<Vec<Attachment>, AppError> {
    Ok(of_event(ks, event)
        .await?
        .into_iter()
        .filter(|a| !a.removing)
        .collect())
}

/// Remove every attachment of a deleted draft. A draft is never registered for, so no
/// admission rests on one.
///
/// # Errors
/// A store failure.
pub async fn on_event_deleted(ks: &KeyspaceHandle, event: &str) -> Result<(), AppError> {
    for a in of_event(ks, event).await? {
        forget(ks, &a).await?;
    }
    Ok(())
}

/// Whether a bound room's binding still stands at `now`: the event has not ended longer ago
/// than `retention_days` (VTI-EVT-241).
#[must_use]
pub fn within_retention(ev: &EventRecord, now: SystemTime, retention_days: u32) -> bool {
    !ev.ended(now - clock::days(i64::from(retention_days)))
}

/// Every bound room as the reconciler reads it ([`Attachment::as_binding`]). A binding whose
/// event ended longer ago than the retention period is put into removal here, once
/// (VTI-EVT-241); one whose event is gone is put into removal too.
///
/// # Errors
/// A store failure.
pub async fn room_bindings(state: &AppState, now: SystemTime) -> Result<Vec<Binding>, AppError> {
    let ks = &state.events_ks;
    let retention = state.config.read().await.events.room_retention_days;
    let mut out = Vec::new();
    for mut a in all(ks).await? {
        if !settles_admissions(a.kind) {
            continue;
        }
        if !a.removing {
            // An opt-in room's entries end on their own (VTI-EVT-246); only a bound room ends
            // with the retention period (VTI-EVT-241).
            let stands = match super::get_event(ks, &a.event_id).await? {
                Some(ev) => a.kind == Kind::OptInRoom || within_retention(&ev, now, retention),
                None => false,
            };
            if !stands {
                a.removing = true;
                ks.insert(att_key(&a.event_id, &a.attachment_id), &a)
                    .await?;
            }
        }
        if let Some(b) = a.as_binding() {
            out.push(b);
        }
    }
    Ok(out)
}

/// The DIDs a bound room of `event_id` admits now: its registrants who are members of the
/// community, active, and `going` — or `maybe` too where the attachment admits them — on a
/// `visible` roster (VTI-EVT-241, 243). Who did not check in is never removed for it.
///
/// # Errors
/// A store failure.
pub async fn room_members(
    state: &AppState,
    attachment_id: &str,
) -> Result<BTreeSet<String>, AppError> {
    let ks = &state.events_ks;
    let mut out = BTreeSet::new();
    let Some(a) = get(ks, attachment_id).await? else {
        return Ok(out);
    };
    if a.removing {
        return Ok(out);
    }
    let Some(ev) = super::get_event(ks, &a.event_id).await? else {
        return Ok(out);
    };
    if a.kind == Kind::OptInRoom {
        return entered(state, &ev, &a).await;
    }
    if ev.roster != Roster::Visible {
        return Ok(out);
    }
    let maybe = a.admits == Some(Admits::GoingAndMaybe);
    let dir = state.directory.ks();
    for reg in super::registrations_of(ks, &ev.event_id).await? {
        let admitted = reg.status == RegStatus::Going || (maybe && reg.status == RegStatus::Maybe);
        // A guest, a partner's member or a persona holds no admission to a community room.
        if !admitted || reg.guest || reg.registrant_did.is_some() {
            continue;
        }
        let Some(card) = crate::directory::cards::get(dir, &reg.entry_id).await? else {
            continue;
        };
        if crate::member_portal::active::active_member(state, &card.did)
            .await?
            .is_some()
        {
            out.insert(card.did);
        }
    }
    Ok(out)
}

/// The identifiers an opt-in room admits now: its entries that still stand. One that no longer
/// stands is ended here, for good (VTI-EVT-246): a registrant who withdrew and registered again
/// is not readmitted without asking again.
async fn entered(
    state: &AppState,
    ev: &EventRecord,
    a: &Attachment,
) -> Result<BTreeSet<String>, AppError> {
    let ks = &state.events_ks;
    let now = SystemTime::now();
    let regs = super::registrations_of(ks, &ev.event_id).await?;
    let mut out = BTreeSet::new();
    for e in entries_of(ks, &a.attachment_id).await? {
        if entry_stands(state, ev, &regs, &e, now).await? {
            out.insert(e.identifier);
        } else {
            end_entry(ks, &e).await?;
        }
    }
    Ok(out)
}

/// Forget a bound room being removed once no admission names it (VTI-EVT-242).
///
/// # Errors
/// A store failure.
pub async fn forget_removed(state: &AppState, attachment_id: &str) -> Result<(), AppError> {
    let ks = &state.events_ks;
    if let Some(a) = get(ks, attachment_id).await?
        && a.removing
    {
        forget(ks, &a).await?;
    }
    Ok(())
}

/// Where `did` (by directory entry `entry_id`) stands toward `ev`, for a board whose audience
/// is the event (VTI-EVT-250): `(hosts it, holds a registration by their membership that is
/// going)`, as the records stand now.
///
/// # Errors
/// A store failure.
pub async fn standing(
    state: &AppState,
    ev: &EventRecord,
    did: &str,
    entry_id: Option<&str>,
) -> Result<(bool, bool), AppError> {
    let ks = &state.events_ks;
    let cal = super::get_calendar(ks, &ev.calendar_id).await?;
    let host = super::Viewer::read(state, did)
        .await?
        .hosts(ev, cal.as_ref());
    let going = match entry_id {
        Some(entry) => super::registrations_of(ks, &ev.event_id)
            .await?
            .iter()
            .any(|r| r.entry_id == entry && !r.guest && r.status == RegStatus::Going),
        None => false,
    };
    Ok((host, going))
}

/// The local code a `listed` roll is refused by on an event whose roster is `hidden` or
/// `anonymous` (VTI-EVT-250, VTI-EVT-262): the roll would show the registrants to every party
/// it lists (VTI-VOT-015), and an anonymous registrant has no identifier to list. Carried as the
/// registrar's own code in an `electionRefused` refusal, which no task version names otherwise.
pub const ROSTER_NOT_LISTABLE: &str = "rosterNotListable";

/// The DIDs of `ev`'s hosts as the records stand now (VTI-EVT-250): for a booking, the
/// directory entries it is hosted by (VTI-BKG-050); otherwise every holder of authority who
/// runs its calendar or holds `vtc.events.manage` at it — exactly whom
/// [`super::Viewer::hosts`] answers for.
///
/// # Errors
/// A store failure.
pub async fn host_dids(state: &AppState, ev: &EventRecord) -> Result<BTreeSet<String>, AppError> {
    use crate::acl::{Capability, ResourceQualifier};
    let dir = state.directory.ks();
    let mut out = BTreeSet::new();
    if ev.is_booking() {
        let entries = std::iter::once(&ev.created_by).chain(ev.booking_hosts.iter());
        for entry in entries {
            let Some(card) = crate::directory::cards::get(dir, entry).await? else {
                continue;
            };
            if crate::member_portal::active::active_member(state, &card.did)
                .await?
                .is_some()
            {
                out.insert(card.did);
            }
        }
        return Ok(out);
    }
    let cal = super::get_calendar(&state.events_ks, &ev.calendar_id).await?;
    let group = cal
        .as_ref()
        .and_then(|c| c.group_id.clone())
        .map(ResourceQualifier::Group);
    let at_event = ResourceQualifier::Event(ev.event_id.clone());
    for e in crate::acl::list_authority_entries(&state.acl_ks).await? {
        let runs_calendar = e.can(Capability::EventsManage, None)
            || group.as_ref().is_some_and(|g| {
                e.can(Capability::EventsManage, Some(g)) || e.can(Capability::GroupsManage, Some(g))
            });
        if runs_calendar || e.can(Capability::EventsManage, Some(&at_event)) {
            out.insert(e.did.clone());
        }
    }
    Ok(out)
}

/// The DIDs of `event_id`'s registrants who are going, members of the community and active,
/// and of its hosts, for the roll of an election its board starts for an idea (VTI-EVT-250:
/// roll rule `listed`, "naming the registrants going, and the hosts").
///
/// # Errors
/// A store failure.
pub async fn going_dids(state: &AppState, event_id: &str) -> Result<Vec<String>, AppError> {
    let ks = &state.events_ks;
    let dir = state.directory.ks();
    let mut out = BTreeSet::new();
    if let Some(ev) = super::get_event(ks, event_id).await? {
        out.extend(host_dids(state, &ev).await?);
    }
    for reg in super::registrations_of(ks, event_id).await? {
        if reg.status != RegStatus::Going || reg.guest || reg.registrant_did.is_some() {
            continue;
        }
        let Some(card) = crate::directory::cards::get(dir, &reg.entry_id).await? else {
            continue;
        };
        if crate::member_portal::active::active_member(state, &card.did)
            .await?
            .is_some()
        {
            out.insert(card.did);
        }
    }
    Ok(out.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn att(kind: Kind) -> Attachment {
        Attachment {
            attachment_id: "att_AAAAAAAAAAAAAAAAAAAAAA".into(),
            event_id: "evt_x".into(),
            kind,
            room_id: Some("did:webvh:Qm:rooms.example:x".into()),
            admits: None,
            disclosure: None,
            board_id: None,
            election_id: None,
            material: None,
            attached_at: SystemTime::now(),
            attached_by: "did:key:z6Mk".into(),
            removing: false,
        }
    }

    #[test]
    fn vti_evt_240_a_bound_room_reads_as_a_binding_of_the_event() {
        let a = att(Kind::Room);
        let b = a.as_binding().unwrap();
        assert_eq!(b.group_id, "event:evt_x");
        assert_eq!(b.state, Binding::ACTIVE);
        let rb = b.room().unwrap();
        assert_eq!(rb.room_id, "did:webvh:Qm:rooms.example:x");
        // VTI-EVT-246: an opt-in room is read as a binding too, whose members are its entries.
        assert_eq!(
            att(Kind::OptInRoom).as_binding().unwrap().group_id,
            "event:evt_x"
        );
        assert!(att(Kind::Board).as_binding().is_none());
        let mut removing = a;
        removing.removing = true;
        assert_eq!(removing.as_binding().unwrap().state, Binding::REMOVING);
    }

    #[test]
    fn a_room_and_an_opt_in_room_name_the_same_target() {
        assert!(att(Kind::Room).same_target(&att(Kind::OptInRoom)));
        assert!(!att(Kind::Material).same_target(&att(Kind::Material)));
    }

    #[test]
    fn attachment_ids_match_their_pattern() {
        let id = new_attachment_id();
        let re = regex_lite_check(&id);
        assert!(re, "{id}");
    }

    fn regex_lite_check(id: &str) -> bool {
        id.strip_prefix("att_").is_some_and(|rest| {
            (16..=64).contains(&rest.len())
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    }
}
