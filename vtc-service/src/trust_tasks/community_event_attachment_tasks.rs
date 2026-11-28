//! What an event's hosts attach to it (`vtc/events/attachments/*`, VTI-EVT-240 – 245, 250;
//! [`crate::community_events::attachments`]).
//!
//! | task | authority (read now) |
//! |---|---|
//! | `attachments/add/0.1` | the event's hosts — never a portal key (VTI-EVT-095); for a room also `vtc.rooms.manage` (VTI-EVT-240) |
//! | `attachments/remove/0.1` | the event's hosts — never a portal key |
//! | `attachments/list/0.1` | anyone who may see the event; a `material` only its hosts and its registrants going (VTI-EVT-243) |

use chrono::Utc;
use serde_json::{Value, json};
use vtc_audit::EventChangedData;
use vti_specs::vtc::events::attachments::{
    add::v0_1 as att_add, list::v0_1 as att_list, remove::v0_1 as att_remove,
};

use super::super::helpers::app_error_to_reject;
use super::super::routing::{Routes, on};
use super::super::{JoinAuthCtx, parse_spec_payload};
use super::{
    Doc, Seen, TrustTaskOutcome, audit, declared, events_on, host_signer, hosted, malformed,
    member_partner_or_guest, not_found, str_of, success_response, visible_event,
};
use crate::acl::Capability;
use crate::boards::BoardAudience;
use crate::community_events::attachments::{self as att, Admits, Attachment, Kind};
use crate::community_events::{self as ce, Lifecycle, RegStatus, Roster};
use crate::server::AppState;

macro_rules! codes {
    ($($name:ident = $module:ident :: $code:ident;)*) => {
        $(pub(crate) const $name: &str = $module::error_codes::$code.code;)*
    };
}

codes! {
    ATT_ADD_ERR_EVENTS_OFF = att_add::EVENTS_OFF;
    ATT_ADD_ERR_EVENT_CANCELLED = att_add::EVENT_CANCELLED;
    ATT_ADD_ERR_ROSTER_NOT_VISIBLE = att_add::ROSTER_NOT_VISIBLE;
    ATT_ADD_ERR_OPT_IN_NOT_ALLOWED = att_add::OPT_IN_NOT_ALLOWED;
    ATT_ADD_ERR_MAYBE_NOT_ADMITTED = att_add::MAYBE_NOT_ADMITTED;
    ATT_ADD_ERR_ROOM_NOT_MANAGED = att_add::ROOM_NOT_MANAGED;
    ATT_ADD_ERR_BOARD_AUDIENCE_MISMATCH = att_add::BOARD_AUDIENCE_MISMATCH;
    ATT_ADD_ERR_ELECTION_NOT_FOUND = att_add::ELECTION_NOT_FOUND;
    ATT_ADD_ERR_ALREADY_ATTACHED = att_add::ALREADY_ATTACHED;
    ATT_REMOVE_ERR_ATTACHMENT_NOT_FOUND = att_remove::ATTACHMENT_NOT_FOUND;
}

/// Register the attachment tasks.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, att_add::Payload => |state, ctx, doc| handle_add(state, ctx, doc));
    let routes =
        on!(routes, att_remove::Payload => |state, ctx, doc| handle_remove(state, ctx, doc));
    on!(routes, att_list::Payload => |state, ctx, doc| handle_list(state, ctx, doc))
}

fn att_change(a: &Attachment, what: &str) -> EventChangedData {
    EventChangedData {
        event_id: Some(a.event_id.clone()),
        calendar_id: None,
        registration_id: None,
        entry_id: None,
        change: what.to_string(),
        // By reference only (VTI-EVT-091): the kind and what it names, never a material's text.
        fields: [
            Some(format!("attachment:{}", a.attachment_id)),
            Some(format!("kind:{}", a.kind.as_str())),
            a.room_id.as_ref().map(|r| format!("room:{r}")),
            a.board_id.as_ref().map(|b| format!("board:{b}")),
            a.election_id.as_ref().map(|e| format!("election:{e}")),
        ]
        .into_iter()
        .flatten()
        .collect(),
    }
}

/// Item 2: exactly the members `kind` names — `admits` only with a room of either kind, where
/// item 3 then judges it against the roster.
fn members_fit(kind: Kind, p: &Value) -> bool {
    let has = |k: &str| p.get(k).is_some();
    let room = matches!(kind, Kind::Room | Kind::OptInRoom);
    has("roomId") == room
        && has("admits") <= room
        && has("disclosure") == (kind == Kind::OptInRoom)
        && has("boardId") == (kind == Kind::Board)
        && has("electionId") == (kind == Kind::Election)
        && has("material") == (kind == Kind::Material)
}

/// `attachments/add/0.1` (items 1 – 7).
async fn handle_add(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<att_add::Payload>(&doc) {
        return r;
    }
    if !events_on(state).await {
        return declared(
            &doc,
            ATT_ADD_ERR_EVENTS_OFF,
            "Events are turned off in this community.",
        );
    }
    let _guard = ce::WRITE_LOCK.lock().await;
    // Item 1.
    let Seen { ev, .. } = match hosted(state, &who, &doc).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let p = &doc.payload;
    let Some(kind) = str_of(p, "kind").and_then(Kind::parse) else {
        return malformed(&doc, "the attachment's kind does not read");
    };
    // Item 2.
    if !members_fit(kind, p) {
        return malformed(
            &doc,
            "an attachment carries exactly the member its kind names (and `disclosure` only for \
             an optInRoom, `admits` only for a room)",
        );
    }
    if ev.status == Lifecycle::Cancelled {
        return declared(
            &doc,
            ATT_ADD_ERR_EVENT_CANCELLED,
            "A cancelled event takes no new attachment.",
        );
    }
    let admits = match str_of(p, "admits") {
        Some("goingAndMaybe") => Some(Admits::GoingAndMaybe),
        Some(_) => Some(Admits::Going),
        None if kind == Kind::Room => Some(Admits::Going),
        None => None,
    };
    // Item 3 (VTI-EVT-241, 243, 244).
    if kind == Kind::Room && ev.roster != Roster::Visible {
        return declared(
            &doc,
            ATT_ADD_ERR_ROSTER_NOT_VISIBLE,
            "A shared room would show this event's registrants to each other, which its roster \
             promised not to: release materials instead, or offer an opt-in room on a hidden \
             roster.",
        );
    }
    if kind == Kind::OptInRoom && ev.roster != Roster::Hidden {
        return declared(
            &doc,
            ATT_ADD_ERR_OPT_IN_NOT_ALLOWED,
            "An opt-in room is offered only on an event whose roster is hidden.",
        );
    }
    if admits == Some(Admits::GoingAndMaybe) && ev.roster != Roster::Visible {
        return declared(
            &doc,
            ATT_ADD_ERR_MAYBE_NOT_ADMITTED,
            "Those who said maybe are admitted only on an event whose roster is visible.",
        );
    }
    let room_id = str_of(p, "roomId").map(str::to_string);
    // Item 4 (VTI-EVT-240): the room is the community's, and the signer may manage it.
    if let Some(room) = &room_id {
        let manages = match crate::acl::get_acl_entry(&state.acl_ks, &who.did).await {
            Ok(e) => e.is_some_and(|e| e.can(Capability::RoomsManage, None)),
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        let owned = match state.community_rooms.room(room).await {
            Ok(r) => r.is_some(),
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        if !(manages && owned) {
            return declared(
                &doc,
                ATT_ADD_ERR_ROOM_NOT_MANAGED,
                "The community owns no room with this identifier that you may manage.",
            );
        }
    }
    let board_id = str_of(p, "boardId").map(str::to_string);
    // Item 5 (VTI-EVT-250).
    if let Some(b) = &board_id {
        let fits = match crate::boards::get_board(&state.boards_ks, b).await {
            Ok(board) => board.is_some_and(|board| {
                board.audience
                    == BoardAudience::Event {
                        event_id: ev.event_id.clone(),
                    }
            }),
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        if !fits {
            return declared(
                &doc,
                ATT_ADD_ERR_BOARD_AUDIENCE_MISMATCH,
                "That board's audience is not this event.",
            );
        }
    }
    let election_id = str_of(p, "electionId").map(str::to_string);
    if let Some(e) = &election_id {
        match crate::elections::store::get(state.elections.ks(), e).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return declared(
                    &doc,
                    ATT_ADD_ERR_ELECTION_NOT_FOUND,
                    "No community election has this identifier.",
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        }
    }
    let ks = &state.events_ks;
    let a = Attachment {
        attachment_id: att::new_attachment_id(),
        event_id: ev.event_id.clone(),
        kind,
        room_id,
        admits: if kind == Kind::Room { admits } else { None },
        disclosure: str_of(p, "disclosure").map(str::to_string),
        board_id,
        election_id,
        material: p.get("material").cloned(),
        attached_at: Utc::now(),
        attached_by: who.did.clone(),
        removing: false,
    };
    let existing = match att::live_of_event(ks, &ev.event_id).await {
        Ok(x) => x,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // Item 6.
    if existing.iter().any(|x| x.same_target(&a)) {
        return declared(
            &doc,
            ATT_ADD_ERR_ALREADY_ATTACHED,
            "This is already attached to the event.",
        );
    }
    if existing.len() >= att::MAX_ATTACHMENTS {
        return malformed(
            &doc,
            "an event has at most 64 attachments: remove one first",
        );
    }
    if let Err(e) = att::put(ks, &a).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);
    // Item 7.
    if let Err(e) = audit(state, &who.did, att_change(&a, "attachmentAdded")).await {
        return app_error_to_reject(&doc, &e);
    }
    success_response(&doc, json!({ "attachment": a.wire() }))
}

/// `attachments/remove/0.1` (items 1 – 3).
async fn handle_remove(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match host_signer(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<att_remove::Payload>(&doc) {
        return r;
    }
    let ks = &state.events_ks;
    let id = str_of(&doc.payload, "attachmentId").unwrap_or_default();
    let _guard = ce::WRITE_LOCK.lock().await;
    let gone = || {
        declared(
            &doc,
            ATT_REMOVE_ERR_ATTACHMENT_NOT_FOUND,
            "No attachment of an event you host has this identifier.",
        )
    };
    // Item 1: one that does not exist and one on an event the caller does not host, alike.
    let mut a = match att::get(ks, id).await {
        Ok(Some(a)) if !a.removing => a,
        Ok(_) => return gone(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    match visible_event(state, &who, &a.event_id).await {
        Ok(Some(s)) if s.host => {}
        Ok(_) => return gone(),
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Item 2: a bound room goes into removal — the reconciler drops it as a source of each
    // admission, owes the removal of each nothing else covers, and forgets it once nothing names
    // it (VTI-DIR-092, 093). Anything else is gone at once.
    let stored = if a.kind == Kind::Room {
        a.removing = true;
        att::put(ks, &a).await
    } else {
        att::forget(ks, &a).await
    };
    if let Err(e) = stored {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);
    // Item 3.
    let mut row = att_change(&a, "attachmentRemoved");
    if let Some(r) = str_of(&doc.payload, "reason") {
        row.fields.push(format!("reason:{r}"));
    }
    if let Err(e) = audit(state, &who.did, row).await {
        return app_error_to_reject(&doc, &e);
    }
    success_response(
        &doc,
        json!({ "attachmentId": a.attachment_id, "eventId": a.event_id }),
    )
}

/// `attachments/list/0.1` (items 1 – 3).
async fn handle_list(state: &AppState, ctx: &JoinAuthCtx, doc: Doc) -> TrustTaskOutcome {
    let who = match member_partner_or_guest(state, ctx, &doc).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    if let Err(r) = parse_spec_payload::<att_list::Payload>(&doc) {
        return r;
    }
    let id = str_of(&doc.payload, "eventId").unwrap_or_default();
    // Item 1.
    let seen = match visible_event(state, &who, id).await {
        Ok(Some(s)) => s,
        Ok(None) => return not_found(&doc, "event"),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // Item 2 (VTI-EVT-243): a material only to the hosts and to a registrant going.
    let materials = seen.host
        || seen
            .own
            .as_ref()
            .is_some_and(|r| r.status == RegStatus::Going);
    let all = match att::live_of_event(&state.events_ks, id).await {
        Ok(a) => a,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let items: Vec<Value> = all
        .iter()
        .filter(|a| a.kind != Kind::Material || materials)
        .map(Attachment::wire)
        .collect();
    success_response(&doc, json!({ "eventId": id, "items": items }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_evt_240_each_kind_carries_exactly_its_member() {
        assert!(members_fit(Kind::Room, &json!({ "roomId": "did:x" })));
        assert!(members_fit(
            Kind::Room,
            &json!({ "roomId": "did:x", "admits": "goingAndMaybe" })
        ));
        assert!(members_fit(
            Kind::OptInRoom,
            &json!({ "roomId": "did:x", "admits": "going", "disclosure": "x" })
        ));
        assert!(!members_fit(
            Kind::Material,
            &json!({ "material": { "name": "Kit" }, "admits": "going" })
        ));
        assert!(!members_fit(Kind::OptInRoom, &json!({ "roomId": "did:x" })));
        assert!(members_fit(
            Kind::OptInRoom,
            &json!({ "roomId": "did:x", "disclosure": "Those here see each other." })
        ));
        assert!(!members_fit(
            Kind::Board,
            &json!({ "boardId": "brd_x", "roomId": "did:x" })
        ));
        assert!(members_fit(
            Kind::Material,
            &json!({ "material": { "name": "Kit" } })
        ));
        assert!(!members_fit(Kind::Election, &json!({})));
    }
}
