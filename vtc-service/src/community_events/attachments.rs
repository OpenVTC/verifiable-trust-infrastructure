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
//! own accord: a registrant's own request to enter is the only path in, and no Trust Task for
//! that request is pinned yet, so nobody is admitted.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::{EventRecord, RegStatus, Roster};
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
    pub attached_at: DateTime<Utc>,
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
            "attachedAt": self.attached_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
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
        if self.kind != Kind::Room {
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
            reason: format!("Event room binding for {}.", self.event_id),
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

/// Forget an attachment and its index.
///
/// # Errors
/// A store failure.
pub async fn forget(ks: &KeyspaceHandle, a: &Attachment) -> Result<(), AppError> {
    ks.remove(att_key(&a.event_id, &a.attachment_id)).await?;
    ks.remove(atti_key(&a.attachment_id)).await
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
pub fn within_retention(ev: &EventRecord, now: DateTime<Utc>, retention_days: u32) -> bool {
    !ev.ended(now - Duration::days(i64::from(retention_days)))
}

/// Every bound room as the reconciler reads it ([`Attachment::as_binding`]). A binding whose
/// event ended longer ago than the retention period is put into removal here, once
/// (VTI-EVT-241); one whose event is gone is put into removal too.
///
/// # Errors
/// A store failure.
pub async fn room_bindings(state: &AppState, now: DateTime<Utc>) -> Result<Vec<Binding>, AppError> {
    let ks = &state.events_ks;
    let retention = state.config.read().await.events.room_retention_days;
    let mut out = Vec::new();
    for mut a in all(ks).await? {
        if a.kind != Kind::Room {
            continue;
        }
        if !a.removing {
            let stands = match super::get_event(ks, &a.event_id).await? {
                Some(ev) => within_retention(&ev, now, retention),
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

/// The DIDs of `event_id`'s registrants who are going, members of the community and active,
/// for the roll of an election its board starts for an idea (VTI-EVT-250: roll rule `listed`).
///
/// # Errors
/// A store failure.
pub async fn going_dids(state: &AppState, event_id: &str) -> Result<Vec<String>, AppError> {
    let ks = &state.events_ks;
    let dir = state.directory.ks();
    let mut out = BTreeSet::new();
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
            attached_at: Utc::now(),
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
        assert!(att(Kind::OptInRoom).as_binding().is_none());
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
