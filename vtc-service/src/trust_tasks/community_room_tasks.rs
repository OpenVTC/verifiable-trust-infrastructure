//! Rooms the community itself owns — `vtc/rooms/community/create/0.4`,
//! `vtc/rooms/community/{list,get,update}/0.3`, `vtc/rooms/community/members/{add,list}/0.1`
//! and `vtc/rooms/community/members/remove/0.2` for its administrators, and `vtc/rooms/offers/list/{0.1,0.2}`,
//! `vtc/rooms/offers/accept/0.1` and `vtc/rooms/memberships/list/0.1` for its members
//! (`docs/05-design-notes/data-rooms-files.md` §8.4; [`crate::rooms::community`]).
//!
//! # Authority
//!
//! | task | signed by | authority (read at execution time) |
//! |---|---|---|
//! | `community/*`, `community/members/*` | an administrator | `vtc.rooms.manage` on the signer's live entry (or a console key's administrator's) |
//! | `offers/list`, `offers/accept`, `memberships/list` | a member | being the member the offer names, and an **active** member now |
//!
//! `vtc.rooms.manage` is the owner's authority, distinct from hosting's `vtc.rooms.admin`.
//! No room-issued credential is required or accepted from an administrator: the community
//! acts on its rooms through its own VTA, which presents the community's own authority.
//!
//! # Step-up, and no parking
//!
//! `create`, `members/add` and `members/remove` take the requester's gesture bound to the
//! one document ([`crate::acl::bound_step_up`]), and are audited with their reason. They
//! are not parked for a second administrator: a room the community owns is its own, its
//! membership is reversible by removal, and nothing here confers authority in the
//! community (the specifications' *model this task is designed for*). This community has
//! no approvals rule list to ask for more; the day it has one, these are its candidates.
//! `update` takes no gesture at all: it reaches no key holder, confers nothing and is
//! undone by itself.
//!
//! # Remote first
//!
//! Every step the VTA takes comes before the one local write, so a failure leaves nothing
//! behind here: a create stores the room only after the VTA minted, founded and issued; an
//! admission is recorded only after the VTA answered with the Welcome; a removal only after
//! the VTA advanced the room. An unknown outcome is said to be one (`keyHolderUnavailable`,
//! `admissionPending`), and the VTA settles its own pending advance on the next request.

// The versions before `vtc/_shared/0.5/community-room` — `get`/`list` 0.3, `members/list`
// and `memberships/list` 0.1 — are superseded and still served on purpose, for surfaces
// not yet moved; their generated types are marked deprecated.
#![allow(deprecated)]

use super::routing::{Routes, on};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::{Payload, RejectReason, TrustTask};
use vtc_audit::{AuditEvent, CommunityRoomChangedData, FieldChange};
use vti_common::error::AppError;
use vti_rooms::signal_delay::SignalDelay;
use vti_specs::rooms::owner::{
    group::{add::v0_3 as owner_add, create::v0_1 as owner_group_create},
    invite::v0_1 as owner_invite,
    issue_authority::v0_2 as owner_authority,
    issue_membership::v0_1 as owner_membership,
};
use vti_specs::vault::credentials::receive::v0_1 as vault_receive;
use vti_specs::vtc::rooms::community::{
    archive::v0_1 as archive, create::v0_4 as create, create::v0_5 as create_v5,
    create::v0_6 as create_v6, get::v0_3 as get, get::v0_4 as get_v4, get::v0_5 as get_v5,
    get::v0_6 as get_v6, list::v0_3 as list, list::v0_4 as list_v4, members::add::v0_2 as add,
    members::list::v0_1 as members_list, members::list::v0_2 as members_list_v2,
    members::remove::v0_2 as remove, removal::cancel::v0_1 as removal_cancel,
    remove::v0_1 as remove_room, unarchive::v0_1 as unarchive, update::v0_3 as update,
    update::v0_4 as update_v4, update::v0_5 as update_v5,
};
use vti_specs::vtc::rooms::community::{
    get::v0_7 as get_v7, list::v0_5 as list_v5, removal::cancel::v0_2 as removal_cancel_v2,
    removal::settings::show::v0_1 as settings_show,
    removal::settings::update::v0_1 as settings_update, remove::v0_2 as remove_room_v2,
};
use vti_specs::vtc::rooms::memberships::list::v0_1 as memberships_list;
use vti_specs::vtc::rooms::memberships::list::v0_2 as memberships_list_v2;
use vti_specs::vtc::rooms::offers::{accept::v0_1 as accept, list::v0_4 as offers_list};

use super::helpers::{TrustTaskOutcome, app_error_to_reject, reject_with, task_error_to_reject};
use super::storage_tasks::{malformed, refuse, respond};
use super::{JoinAuthCtx, capable_signer, parse_spec_payload};
use crate::acl::Capability;
use crate::error::TaskError;
use crate::rooms::community::{
    ADVANCE_TIMEOUT, HolderError, KeptWelcome, KeyHolder, MemberRecord, OfferCredentials,
    OwnedRoom, ROOM_DID_PATH, SIGN_TIMEOUT, key_package_digest,
};
use crate::rooms::vta_access;
use crate::server::AppState;

/// 0.4 / 0.2: each room's state in its owner's lifecycle, and the `suspended` member state
/// (`vtc/_shared/0.5/community-room`).
#[cfg(test)]
pub(crate) const LIST_V4_TYPE: &str = <list_v4::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const LIST_TYPE: &str = <list::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const GET_V4_TYPE: &str = <get_v4::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const GET_V5_TYPE: &str = <get_v5::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const GET_V6_TYPE: &str = <get_v6::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const GET_V7_TYPE: &str = <get_v7::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const LIST_V5_TYPE: &str = <list_v5::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const SETTINGS_SHOW_TYPE: &str = <settings_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const GET_TYPE: &str = <get::Payload as Payload>::TYPE_URI;

/// The VTA's refusal when an earlier removal it was settling did not take effect
/// (`rooms/owner/group/remove/0.4` item 8.2).
const EARLIER_REMOVAL_REFUSED: &str =
    vti_specs::rooms::owner::group::remove::v0_3::error_codes::EARLIER_REMOVAL_REFUSED.code;
/// The same refusal at an admission (`rooms/owner/group/add/0.3` item 6.1): an earlier
/// removal from the room did not take effect, and nothing of the admission was done.
const ADD_EARLIER_REMOVAL_REFUSED: &str = owner_add::error_codes::EARLIER_REMOVAL_REFUSED.code;

const OWNER_GROUP_CREATE: &str = <owner_group_create::Payload as Payload>::TYPE_URI;
/// `rooms/owner/group/add/0.3`: an earlier removal the VTA settles first is reported as
/// `earlierRemovalRefused`, never as a refusal of this admission (trust-tasks-tf #824).
const OWNER_GROUP_ADD: &str = <owner_add::Payload as Payload>::TYPE_URI;
const OWNER_INVITE: &str = <owner_invite::Payload as Payload>::TYPE_URI;
const OWNER_MEMBERSHIP: &str = <owner_membership::Payload as Payload>::TYPE_URI;
const OWNER_AUTHORITY: &str = <owner_authority::Payload as Payload>::TYPE_URI;
const VAULT_RECEIVE: &str = <vault_receive::Payload as Payload>::TYPE_URI;

/// A page when the caller names no `limit` (the specifications' reference value).
const DEFAULT_PAGE: usize = 50;
/// Cursor prefixes: each names the last item of the page it continues.
const ROOMS_CURSOR: &str = "community-rooms:";
const MEMBERS_CURSOR: &str = "community-room-members:";
const OFFERS_CURSOR: &str = "community-room-offers:";
const MEMBERSHIPS_CURSOR: &str = "community-room-memberships:";

/// Register every task this family serves (#2579).
pub(super) fn register(routes: Routes) -> Routes {
    let routes =
        on!(routes, create::Payload => |state, ctx, doc| handle_create(state, ctx, doc, 4));
    let routes =
        on!(routes, create_v5::Payload => |state, ctx, doc| handle_create(state, ctx, doc, 5));
    let routes =
        on!(routes, create_v6::Payload => |state, ctx, doc| handle_create(state, ctx, doc, 6));
    let routes = on!(routes, list::Payload => |state, ctx, doc| handle_list(state, ctx, doc, 3));
    let routes = on!(routes, list_v4::Payload => |state, ctx, doc| handle_list(state, ctx, doc, 4));
    let routes = on!(routes, list_v5::Payload => |state, ctx, doc| handle_list(state, ctx, doc, 5));
    let routes = on!(routes, get::Payload => |state, ctx, doc| handle_get(state, ctx, doc, 3));
    let routes = on!(routes, get_v4::Payload => |state, ctx, doc| handle_get(state, ctx, doc, 4));
    let routes = on!(routes, get_v5::Payload => |state, ctx, doc| handle_get(state, ctx, doc, 5));
    let routes = on!(routes, get_v6::Payload => |state, ctx, doc| handle_get(state, ctx, doc, 6));
    let routes = on!(routes, get_v7::Payload => |state, ctx, doc| handle_get(state, ctx, doc, 7));
    let routes =
        on!(routes, update::Payload => |state, ctx, doc| handle_update(state, ctx, doc, 3));
    let routes =
        on!(routes, update_v4::Payload => |state, ctx, doc| handle_update(state, ctx, doc, 4));
    let routes =
        on!(routes, update_v5::Payload => |state, ctx, doc| handle_update(state, ctx, doc, 5));
    let routes = on!(routes, add::Payload => |state, ctx, doc| handle_members_add(state, ctx, doc));
    let routes =
        on!(routes, remove::Payload => |state, ctx, doc| handle_members_remove(state, ctx, doc));
    let routes = on!(routes, members_list::Payload => |state, ctx, doc| handle_members_list(state, ctx, doc, false));
    let routes = on!(routes, members_list_v2::Payload => |state, ctx, doc| handle_members_list(state, ctx, doc, true));
    let routes =
        on!(routes, offers_list::Payload => |state, ctx, doc| handle_offers_list(state, ctx, doc));
    let routes =
        on!(routes, accept::Payload => |state, ctx, doc| handle_offers_accept(state, ctx, doc));
    let routes = on!(routes, memberships_list::Payload => |state, ctx, doc| handle_memberships_list(state, ctx, doc, false));
    let routes = on!(routes, memberships_list_v2::Payload => |state, ctx, doc| handle_memberships_list(state, ctx, doc, true));
    let routes = on!(routes, archive::Payload => |state, ctx, doc| handle_archive(state, ctx, doc));
    let routes =
        on!(routes, unarchive::Payload => |state, ctx, doc| handle_unarchive(state, ctx, doc));
    let routes = on!(routes, remove_room::Payload => |state, ctx, doc| handle_remove_room(state, ctx, doc, 1));
    let routes = on!(routes, remove_room_v2::Payload => |state, ctx, doc| handle_remove_room(state, ctx, doc, 2));
    let routes = on!(routes, removal_cancel::Payload => |state, ctx, doc| handle_removal_cancel(state, ctx, doc, 1));
    let routes = on!(routes, removal_cancel_v2::Payload => |state, ctx, doc| handle_removal_cancel(state, ctx, doc, 2));
    let routes = on!(routes, settings_show::Payload => |state, ctx, doc| handle_settings_show(state, ctx, doc));
    on!(routes, settings_update::Payload => |state, ctx, doc| handle_settings_update(state, ctx, doc))
}

// ─── shared ──────────────────────────────────────────────────────────────

fn now() -> SystemTime {
    vti_rooms::clock::now()
}

fn rfc3339(t: SystemTime) -> String {
    vti_rooms::clock::rfc3339_secs(t)
}

/// `payload`, read as the generated request type and written back: what the VTA is sent
/// is exactly what its specification defines, whatever this file assembled.
fn typed<P: Serialize + DeserializeOwned>(payload: Value) -> Result<Value, AppError> {
    let p: P = serde_json::from_value(payload)
        .map_err(|e| AppError::Internal(format!("a request to the community's VTA: {e}")))?;
    serde_json::to_value(p).map_err(AppError::from)
}

/// `answer`, read as the generated response type.
fn read<R: DeserializeOwned>(task: &str, answer: Value) -> Result<R, HolderError> {
    serde_json::from_value(answer).map_err(|e| {
        HolderError::Unavailable(format!(
            "the community's VTA answered {task} in a shape its specification does not define: {e}"
        ))
    })
}

/// Ask the VTA, as the key holder of the community's rooms.
async fn ask(
    holder: &KeyHolder,
    type_uri: &str,
    payload: Value,
    timeout: std::time::Duration,
) -> Result<Value, HolderError> {
    holder.ask(type_uri, payload, timeout).await
}

/// The requester's gesture bound to this document: `Ok(())` once spent, the refusal
/// asking for it otherwise.
pub(crate) async fn bound_step_up(
    state: &AppState,
    actor: &str,
    doc: &TrustTask<Value>,
    reason: &str,
) -> Result<(), TrustTaskOutcome> {
    use crate::acl::bound_step_up::{self, Gate};
    match bound_step_up::redeem_or_request(
        state,
        actor,
        &doc.type_uri.to_string(),
        &doc.payload,
        reason,
    )
    .await
    {
        Ok(Gate::Satisfied) => Ok(()),
        Ok(Gate::Required(request)) => Err(task_error_to_reject(doc, &TaskError::step_up(request))),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// A refusal the community's entry at its VTA may explain. The operator's log gets the
/// `pnm` commands that fix it ([`vta_access`]): the log is where the VTA's contexts may be
/// said, and the refusal's `message` is not.
async fn refuse_logged(
    state: &AppState,
    doc: &TrustTask<Value>,
    code: &str,
    message: String,
    details: Option<Value>,
) -> TrustTaskOutcome {
    if let Some(facts) = vta_access::Facts::read(state).await
        && let Some(fix) = vta_access::fix_for(&facts, code, &message)
    {
        tracing::warn!(
            code,
            fix = fix.id,
            "a community room operation was refused; the community's entry at its VTA \
             needs a change:\n{}",
            fix.to_text()
        );
    }
    refuse(doc, code, message, details)
}

pub(crate) async fn audit(state: &AppState, actor: &str, data: CommunityRoomChangedData) {
    let Some(writer) = state.audit_writer.as_ref() else {
        return;
    };
    let event = data.event.clone();
    if let Err(e) = writer
        .write(actor, None, AuditEvent::CommunityRoomChanged(data))
        .await
    {
        tracing::warn!(error = %e, %event, "could not audit a community room change");
    }
}

pub(crate) fn change(event: &str, room: &OwnedRoom) -> CommunityRoomChangedData {
    CommunityRoomChangedData {
        event: event.to_string(),
        room_id: room.room_id.clone(),
        visibility: room.visibility.clone(),
        member: None,
        actions: Vec::new(),
        epoch: None,
        note: None,
        reason: None,
        details: Vec::new(),
    }
}

/// A room's tags as a set: sorted, each once. `tags` compares as a set (update item 4).
/// A generated `SignalDelay` (`rooms/_shared/0.2`, re-emitted in each task's module) as the
/// one the room's host record keeps. The schema admits only the two values both name.
fn signal_delay_of<T: Serialize>(wire: &T) -> Result<SignalDelay, String> {
    let v = serde_json::to_value(wire).map_err(|e| e.to_string())?;
    SignalDelay::from_wire(&v)
}

/// The signal delay a community room's host record holds now — `randomised` for a room that
/// never set one, and for one purged, whose host record is gone and to which nothing applies
/// (`vtc/rooms/community/get/0.5` item 5).
async fn room_signal_delay(state: &AppState, room: &OwnedRoom) -> Result<SignalDelay, AppError> {
    if room.status.state.purged_or_purging() {
        return Ok(SignalDelay::default());
    }
    Ok(vti_rooms::storage::get_room(&state.rooms_ks, &room.room_id)
        .await?
        .signal_delay)
}

/// Record members as a set: sorted, each once (`update/0.5` item 4).
fn member_set(members: Vec<String>) -> Vec<String> {
    let mut v = members;
    v.sort();
    v.dedup();
    v
}

fn tag_set(tags: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = tags.into_iter().collect();
    v.sort();
    v.dedup();
    v
}

/// One detail's audit entry: `old` / `new` absent where it had or has none.
fn detail_change(field: &str, old: Option<Value>, new: Option<Value>) -> FieldChange {
    FieldChange {
        field: field.to_string(),
        old,
        new,
    }
}

fn tags_value(tags: &[String]) -> Option<Value> {
    (!tags.is_empty()).then(|| json!(tags))
}

fn sealed(room: &OwnedRoom) -> bool {
    room.visibility != "open"
}

/// A room the community owns, or the task's `notFound` — which a room it only hosts
/// answers too: its owner is somebody else.
async fn owned(
    state: &AppState,
    doc: &TrustTask<Value>,
    room_id: &str,
    not_found: &str,
) -> Result<OwnedRoom, TrustTaskOutcome> {
    match state.community_rooms.room(room_id).await {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(refuse(
            doc,
            not_found,
            format!("this community owns no room `{room_id}`"),
            None,
        )),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

/// The task's `wrongState` refusal for a room that is not `active`, with `details.state`.
fn not_active(doc: &TrustTask<Value>, room: &OwnedRoom, code: &str) -> Option<TrustTaskOutcome> {
    use crate::rooms::community_lifecycle::RoomState;
    let state = room.status.state;
    (state != RoomState::Active).then(|| {
        refuse(
            doc,
            code,
            format!(
                "room `{}` is {}: it admits no one{}",
                room.room_id,
                match state {
                    RoomState::Archived => "archived",
                    RoomState::RemovalScheduled => "scheduled for removal",
                    RoomState::Purging => "being purged",
                    _ => "removed",
                },
                if state == RoomState::Archived {
                    " until it is unarchived (`vtc/rooms/community/unarchive`)"
                } else {
                    ""
                }
            ),
            Some(json!({ "state": state.as_str() })),
        )
    })
}

/// The `CommunityRoomV2` of `vtc/_shared/0.3/community-room`: the room as its host
/// records it (instants as RFC 3339 strings), its label, description and tags, and who
/// last changed them.
async fn community_room(state: &AppState, room: &OwnedRoom) -> Result<Value, AppError> {
    community_room_shaped(state, room, 0).await
}

/// The room at `level`: `0` the `CommunityRoomV2` of `vtc/_shared/0.3/community-room`;
/// `1` the `CommunityRoomV3` of `vtc/_shared/0.5/community-room` — the room's `status` in
/// its owner's lifecycle, and its `suspended` admissions counted apart (a purged room's host
/// record is the snapshot taken as its purge began); `2` the `CommunityRoomV4` of
/// `vtc/_shared/0.9`, whose `status` is a `RoomStatusV2`: the removal it is under and its
/// retirement.
async fn community_room_shaped(
    state: &AppState,
    room: &OwnedRoom,
    level: u8,
) -> Result<Value, AppError> {
    let v3 = level >= 1;
    let hosted = match &room.hosted_snapshot {
        Some(snapshot) if room.status.state.purged_or_purging() => snapshot.clone(),
        _ => serde_json::to_value(crate::routes::rooms::hosted_room(state, &room.room_id).await?)?,
    };
    let (admitted, offered, suspended) = state.community_rooms.counts_v2(&room.room_id).await?;
    // The shapes before 0.5 have no `suspended`: a suspended admission is still one.
    let admitted = if v3 { admitted } else { admitted + suspended };
    let config = match state.room_storage.assignment(&room.room_id).await? {
        Some(a) => Some(a.config_id),
        None if room.status.state.purged_or_purging() => None,
        None => state.room_storage.default_id().await?,
    };
    let mut v = json!({
        "room": hosted,
        "label": room.label,
        "admitted": admitted,
        "offered": offered,
        "ownerAuthorityValidUntil": room.owner_authority_valid_until,
        "createdBy": room.created_by,
    });
    if let Some(c) = config.filter(|c| !c.is_empty()) {
        v["storageConfig"] = json!(c);
    }
    if let Some(d) = &room.description {
        v["description"] = json!(d);
    }
    if !room.tags.is_empty() {
        v["tags"] = json!(room.tags);
    }
    // Present together or not at all (`CommunityRoomV2`).
    if let (Some(at), Some(by)) = (&room.details_updated_at, &room.details_updated_by) {
        v["detailsUpdatedAt"] = json!(at);
        v["detailsUpdatedBy"] = json!(by);
    }
    if level >= 2 {
        v["status"] = room.status.wire_v2(suspended);
        if suspended > 0 {
            v["suspended"] = json!(suspended);
        }
    } else if v3 {
        v["status"] = room.status.wire(suspended);
        if suspended > 0 {
            v["suspended"] = json!(suspended);
        }
    }
    Ok(v)
}

/// A page of `items` after `cursor` (each item's key read by `key`), and the cursor of
/// the next page when there is one. A cursor this community did not issue is refused.
fn page<T>(
    doc: &TrustTask<Value>,
    items: Vec<T>,
    key: impl Fn(&T) -> String,
    prefix: &str,
    cursor: Option<&str>,
    limit: Option<std::num::NonZeroU64>,
) -> Result<(Vec<T>, Option<String>), TrustTaskOutcome> {
    let after = match cursor {
        None => None,
        Some(c) => match c.strip_prefix(prefix) {
            Some(k) if !k.is_empty() => Some(k.to_string()),
            _ => {
                return Err(malformed(
                    doc,
                    "that cursor was not issued by this community",
                ));
            }
        },
    };
    let limit = limit.map(|l| l.get() as usize).unwrap_or(DEFAULT_PAGE);
    let mut rest: Vec<T> = items
        .into_iter()
        .filter(|i| after.as_deref().is_none_or(|a| key(i).as_str() > a))
        .collect();
    let more = rest.len() > limit;
    rest.truncate(limit);
    let next = more
        .then(|| rest.last().map(|l| format!("{prefix}{}", key(l))))
        .flatten();
    Ok((rest, next))
}

// ─── what the community needs to own a room ─────────────────────────────

/// Where a room's identity is published.
enum Publish {
    /// By the VTA, on this hosting server.
    Server(String),
    /// By this service, under its public URL.
    Served { public_url: String },
}

/// Everything a create needs from configuration, or why the community cannot own a room
/// now — a `noKeyHolder`, saying what to add.
struct Setup {
    holder: KeyHolder,
    community_did: String,
    context: String,
    publish: Publish,
    mediator_did: String,
    authority_days: u32,
    /// How the room's identity is presented, as the community states it to its
    /// VTA (VTI-VTC-004).
    presentation: crate::did_hosting::Presentation,
}

async fn setup(state: &AppState) -> Result<Setup, String> {
    let (hosting, presentation) = {
        let config = state.config.read().await.clone();
        let db = crate::config_store::ConfigStore::new(state.config_ks.clone());
        let hosting = crate::did_hosting::live(&config, &db)
            .await
            .map_err(|e| format!("where room identities are published could not be read: {e}"))?;
        let presentation = crate::did_hosting::live_presentation(&config, &db)
            .await
            .map_err(|e| format!("how room identities are presented could not be read: {e}"))?;
        (hosting, presentation)
    };
    let config = state.config.read().await;
    let Some(community) = config.rooms.community.clone() else {
        return Err(
            "this community owns no rooms until its operator turns them on: add a \
                    `[rooms.community]` section naming the context at the community's VTA the \
                    rooms' keys are minted in (`context = \"<context id>\"`), and restart"
                .into(),
        );
    };
    let Some(holder) = state.community_rooms.key_holder() else {
        return Err(
            "this community has no link to a VTA that can hold the room's keys: set \
                    `vta_did`, the community's signing key and `[messaging]`, and restart"
                .into(),
        );
    };
    let Some(community_did) = config.vtc_did.clone() else {
        return Err("this community has no DID yet".into());
    };
    let mediator_did = community
        .mediator_did
        .clone()
        .or_else(|| config.messaging.as_ref().map(|m| m.mediator_did.clone()))
        .filter(|m| !m.is_empty())
        .ok_or_else(|| {
            "a room's DID names a mediator: set `[rooms.community] mediator_did`, or \
             `[messaging] mediator_did`"
                .to_string()
        })?;
    let server =
        crate::did_hosting::server_for(hosting.as_deref(), community.webvh_server.as_deref());
    let publish = match (&server, &config.public_url) {
        (Some(server), _) => Publish::Server(server.clone()),
        (None, Some(url)) => Publish::Served {
            public_url: url.trim_end_matches('/').to_string(),
        },
        (None, None) => {
            return Err(
                "a room's identity is served from this community's public URL unless \
                        `dids.webvh_server` (or `[rooms.community] webvh_server`) names a \
                        hosting server at the VTA: set `public_url`, or `dids.webvh_server`"
                    .into(),
            );
        }
    };
    Ok(Setup {
        holder,
        community_did,
        context: community.context.clone(),
        publish,
        mediator_did,
        authority_days: community.authority_valid_days(),
        presentation,
    })
}

/// The `rooms` policy's answer for a room the community would own, at `visibility`.
async fn govern(
    state: &AppState,
    actor: &str,
    community_did: &str,
    visibility: vti_rooms::Visibility,
    retention_days: Option<u32>,
) -> Result<(), AppError> {
    use crate::rooms::policy as room_policy;
    let member = crate::members::storage::get_member(&state.members_ks, actor)
        .await
        .unwrap_or(None);
    let role = crate::ceremony::assemble::load_actor_role(state, actor)
        .await
        .unwrap_or(None);
    let verified = room_policy::VerifiedRoomCreation::assemble(room_policy::RoomCreationFacts {
        now: vti_rooms::clock::now(),
        actor: room_policy::Actor {
            did: actor.to_string(),
            role,
            member: member.is_some(),
        },
        room: room_policy::RoomRequest {
            room_id: String::new(),
            visibility,
            owner_did: community_did.to_string(),
            retention_days,
            community_owned: true,
        },
    })?;
    let policy = crate::policy::load_active_compiled(
        &state.active_policies_ks,
        &state.policies_ks,
        crate::policy::model::PolicyPurpose::Rooms,
    )
    .await
    .map_err(|_| {
        AppError::Forbidden(
            "room creation denied (no-policy): this community has no active `rooms` policy".into(),
        )
    })?;
    room_policy::decide_room_creation(&verified, &policy)
}

// ─── vtc/rooms/community/create ──────────────────────────────────────────

/// How a create failed after the VTA was first asked: its refusal, or an unknown outcome
/// naming the DID it may have minted.
enum CreateFailure {
    Holder(HolderError, Option<String>),
    Local(AppError),
}

/// A create, read from its payload.
struct CreateRequest {
    label: String,
    description: Option<String>,
    tags: Vec<String>,
    visibility: String,
    from_join: bool,
    retention_days: Option<std::num::NonZeroU64>,
    storage_config: Option<String>,
    /// `create/0.5` on; absent is `randomised`.
    signal_delay: Option<SignalDelay>,
    /// `create/0.6` on: the record members the room's profile is to list (item 12).
    record_members: Option<Vec<String>>,
    reason: String,
}

impl From<create::Payload> for CreateRequest {
    fn from(p: create::Payload) -> Self {
        Self {
            label: p.label.to_string(),
            description: p.description.map(|d| d.to_string()),
            tags: tag_set(p.tags.into_iter().flat_map(|t| t.0).map(|t| t.to_string())),
            visibility: p.visibility.to_string(),
            from_join: matches!(p.retention_policy, Some(create::RetentionPolicy::FromJoin)),
            retention_days: p.retention_days,
            storage_config: p.storage_config.map(|s| s.to_string()),
            signal_delay: None,
            record_members: None,
            reason: p.reason.to_string(),
        }
    }
}

impl CreateRequest {
    /// `create/0.5`: `create/0.4`'s members and the room's signal delay.
    fn from_v5(p: create_v5::Payload) -> Result<Self, String> {
        let signal_delay = p.signal_delay.as_ref().map(signal_delay_of).transpose()?;
        Ok(Self {
            label: p.label.to_string(),
            description: p.description.map(|d| d.to_string()),
            tags: tag_set(p.tags.into_iter().flat_map(|t| t.0).map(|t| t.to_string())),
            visibility: p.visibility.to_string(),
            from_join: matches!(
                p.retention_policy,
                Some(create_v5::RetentionPolicy::FromJoin)
            ),
            retention_days: p.retention_days,
            storage_config: p.storage_config.map(|s| s.to_string()),
            signal_delay,
            record_members: None,
            reason: p.reason.to_string(),
        })
    }

    /// `create/0.6`: `create/0.5`'s members and the record members the room's profile is
    /// to list. An empty list is outside the schema; a value the community does not know is
    /// kept, never refused (item 12).
    fn from_v6(p: create_v6::Payload) -> Result<Self, String> {
        let signal_delay = p.signal_delay.as_ref().map(signal_delay_of).transpose()?;
        Ok(Self {
            label: p.label.to_string(),
            description: p.description.map(|d| d.to_string()),
            tags: tag_set(p.tags.into_iter().flat_map(|t| t.0).map(|t| t.to_string())),
            visibility: p.visibility.to_string(),
            from_join: matches!(
                p.retention_policy,
                Some(create_v6::RetentionPolicy::FromJoin)
            ),
            retention_days: p.retention_days,
            storage_config: p.storage_config.map(|s| s.to_string()),
            signal_delay,
            record_members: p
                .record_members
                .map(|m| m.0.into_iter().map(|i| i.to_string()).collect()),
            reason: p.reason.to_string(),
        })
    }
}

/// `vtc/rooms/community/create` — `0.4`; `0.5`, which also takes the room's signal delay;
/// and `0.6`, which also takes the record members its profile lists (`ver`).
async fn handle_create(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked = match ver {
        6 => match parse_spec_payload::<create_v6::Payload>(&doc) {
            Ok(p) => match CreateRequest::from_v6(p) {
                Ok(r) => r,
                Err(why) => return malformed(&doc, format!("`signalDelay`: {why}")),
            },
            Err(reject) => return reject,
        },
        5 => match parse_spec_payload::<create_v5::Payload>(&doc) {
            Ok(p) => match CreateRequest::from_v5(p) {
                Ok(r) => r,
                Err(why) => return malformed(&doc, format!("`signalDelay`: {why}")),
            },
            Err(reject) => return reject,
        },
        _ => match parse_spec_payload::<create::Payload>(&doc).map(CreateRequest::from) {
            Ok(p) => p,
            Err(reject) => return reject,
        },
    };
    let signal_delay = checked.signal_delay.unwrap_or_default();
    // 0.5 item 10: a delay the community will not apply is refused before step 1, so
    // nothing is minted for a room that will not be stored.
    if !crate::rooms::community::SIGNAL_DELAY_POLICY.permits(signal_delay) {
        return refuse(
            &doc,
            if ver == 6 {
                c::CREATE_V6_SIGNAL_DELAY_NOT_PERMITTED
            } else {
                c::CREATE_SIGNAL_DELAY_NOT_PERMITTED
            },
            format!(
                "this community keeps the randomised signal delay for every room; `{signal_delay}` is not applied"
            ),
            None,
        );
    }
    let label = checked.label.clone();
    let visibility: vti_rooms::Visibility = match serde_json::from_value(json!(checked.visibility))
    {
        Ok(v) => v,
        Err(e) => return malformed(&doc, format!("`visibility`: {e}")),
    };
    let retention_policy = if checked.from_join {
        vti_rooms::RetentionPolicy::FromJoin
    } else {
        vti_rooms::RetentionPolicy::Chained
    };
    let retention_days = match checked.retention_days {
        Some(d) => match u32::try_from(d.get()) {
            Ok(d) => Some(d),
            Err(_) => return malformed(&doc, "`retentionDays` is out of range"),
        },
        None => None,
    };

    // Item 5: no key holder, no room — and never a key held here instead.
    let setup = match setup(state).await {
        Ok(s) => s,
        Err(why) => return refuse_logged(state, &doc, c::CREATE_NO_KEY_HOLDER, why, None).await,
    };
    // Item 2.
    if let Err(e) = govern(
        state,
        &actor.did,
        &setup.community_did,
        visibility,
        retention_days,
    )
    .await
    {
        let why = match e {
            AppError::Forbidden(m) => m,
            other => other.to_string(),
        };
        return refuse(&doc, c::CREATE_VISIBILITY_NOT_PERMITTED, why, None);
    }
    // Item 3.
    let storage_config = checked.storage_config.as_ref().map(|s| s.to_string());
    if let Some(id) = &storage_config {
        match state.room_storage.config(id).await {
            Ok(Some(cfg)) if crate::rooms::storage_configs::state_of(&cfg) == "active" => {}
            Ok(_) => {
                return refuse(
                    &doc,
                    c::CREATE_UNKNOWN_STORAGE_CONFIG,
                    format!("no active storage config `{id}`"),
                    None,
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        }
    }

    if let Err(reject) = bound_step_up(
        state,
        &actor.did,
        &doc,
        &format!("Create the community room “{label}”"),
    )
    .await
    {
        return reject;
    }

    let authority_until = vti_rooms::clock::add(
        now(),
        Duration::from_secs(u64::from(setup.authority_days) * 86_400),
    );
    let (room_id, signing_key_id, did_path, vault_ids) =
        match mint_and_equip(&setup, &label, visibility, authority_until, state).await {
            Ok(v) => v,
            Err(CreateFailure::Holder(
                HolderError::Unavailable(why) | HolderError::NoAnswer(why),
                minted,
            )) => {
                let details = minted.map(|d| json!({ "roomId": d }));
                return refuse(&doc, c::CREATE_KEY_HOLDER_UNAVAILABLE, why, details);
            }
            Err(CreateFailure::Holder(HolderError::Refused { code, message }, _)) => {
                return refuse_logged(
                    state,
                    &doc,
                    c::CREATE_KEY_HOLDER_REFUSED,
                    format!("the community's VTA refused: {code} {message}"),
                    Some(HolderError::refused_details(&code, &message)),
                )
                .await;
            }
            Err(CreateFailure::Local(e)) => return app_error_to_reject(&doc, &e),
        };

    // Item 4: only now, the one local write — the room as its host, owned by the
    // community, then the owner's record of it.
    let at = vti_rooms::clock::unix_secs(vti_rooms::clock::now());
    let room = vti_rooms::Room {
        room_id: room_id.clone(),
        owner_did: setup.community_did.clone(),
        visibility,
        retention_policy,
        anchor_cadence: Default::default(),
        epoch: 1,
        next_version: 1,
        retention_days: retention_days.unwrap_or(90),
        epoch_expires_at: Some(
            at + vti_rooms::lifecycle::DEFAULT_EPOCH_LIFETIME_DAYS as u64 * 24 * 60 * 60,
        ),
        created_at: at,
        updated_at: at,
        mirror_of: None,
        record_retention: None,
        last_prune: None,
        signal_delay,
        epoch_floor: None,
        frozen_at: None,
    };
    if let Err(e) = vti_rooms::storage::create_room(&state.rooms_ks, &room).await {
        return app_error_to_reject(&doc, &e);
    }
    let assigned = match &storage_config {
        Some(id) => {
            let _guard = state.room_storage.lock().await;
            state
                .room_storage
                .write_assignment(&room_id, id, &actor.did)
                .await
        }
        None => state.room_storage.assign_new_room(&room_id).await,
    };
    if let Err(e) = assigned {
        tracing::warn!(room = %room_id, error = %e, "community room not yet assigned a storage config");
    }
    // The details are the owner's record only (create 0.2 item 8): nothing above sent the
    // description or tags anywhere.
    let owned = OwnedRoom {
        room_id: room_id.clone(),
        label: label.clone(),
        visibility: checked.visibility.clone(),
        signing_key_id,
        created_by: actor.did.clone(),
        created_at: rfc3339(now()),
        owner_authority_valid_until: rfc3339(authority_until),
        did_path,
        description: checked.description.clone(),
        tags: checked.tags.clone(),
        details_updated_at: None,
        details_updated_by: None,
        status: Default::default(),
        hosted_snapshot: None,
    };
    if let Err(e) = state.community_rooms.put_room(&owned).await {
        return app_error_to_reject(&doc, &e);
    }
    // Where the VTA keeps the community's own credentials, so their renewal replaces them
    // (`rooms::community_renewal`). Without it a renewal finds them in the VTA's vault.
    let (membership_id, authority_id) = vault_ids;
    if let Err(e) = crate::rooms::community_renewal::record_vault_ids(
        &state.community_rooms,
        &room_id,
        membership_id,
        authority_id,
    )
    .await
    {
        tracing::warn!(room = %room_id, error = %e, "could not record where the community's room credentials are kept");
    }

    let mut row = change("created", &owned);
    row.reason = Some(checked.reason.clone());
    // The details it starts with, so the trail holds every value a room was ever known by.
    row.details
        .push(detail_change("label", None, Some(json!(owned.label))));
    if let Some(d) = &owned.description {
        row.details
            .push(detail_change("description", None, Some(json!(d))));
    }
    if let Some(t) = tags_value(&owned.tags) {
        row.details.push(detail_change("tags", None, Some(t)));
    }
    // 0.5 item 11: a room created without the delay is attributable to who chose that.
    if !signal_delay.is_randomised() {
        row.details.push(detail_change(
            "signalDelay",
            None,
            Some(json!(signal_delay.as_str())),
        ));
    }
    // 0.6 item 12: the record members it starts with are in the trail with the create.
    if let Some(m) = &checked.record_members {
        row.details
            .push(detail_change("recordMembers", None, Some(json!(m))));
    }
    audit(state, &actor.did, row).await;
    tracing::info!(room = %room_id, by = %actor.did, "community room created");

    // 0.6 item 12: the profile step 5 writes lists exactly the record members requested.
    if let Some(m) = &checked.record_members
        && let Err(e) = crate::rooms::community_profile::request_record_members(
            state,
            &owned.room_id,
            m.clone(),
        )
        .await
    {
        tracing::warn!(room = %room_id, error = %e,
            "could not record a community room's record members; its profile lists none until an update sets them");
    }

    // Step 5, after the room is stored: the label and description go to the community's
    // own VTA, which seals them into the room as its profile. Never the request's to fail
    // (item 9): `pending` is retried by the profile sweeper.
    let room_profile = crate::rooms::community_profile::write_now(state, &owned, now())
        .await
        .as_str();

    match community_room(state, &owned).await {
        Ok(room) if ver == 6 => {
            let mut body = json!({ "room": room, "roomProfile": room_profile, "signalDelay": signal_delay.as_str() });
            if let Some(m) = &checked.record_members {
                body["recordMembers"] = json!(m);
            }
            respond::<create_v6::Response>(&doc, body)
        }
        Ok(room) if ver == 5 => respond::<create_v5::Response>(
            &doc,
            json!({ "room": room, "roomProfile": room_profile, "signalDelay": signal_delay.as_str() }),
        ),
        Ok(room) => {
            respond::<create::Response>(&doc, json!({ "room": room, "roomProfile": room_profile }))
        }
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// Steps 1–3 of `vtc/rooms/community/create`, all at the community's VTA: mint the room's
/// DID, found its group on a sealed tier, and issue and store the community's own
/// membership and `admin` authority. Answers the room's DID, its signing key, the path its
/// log is served under when this service serves it, and the VTA vault handles of the
/// membership and the authority.
async fn mint_and_equip(
    setup: &Setup,
    label: &str,
    visibility: vti_rooms::Visibility,
    authority_until: SystemTime,
    state: &AppState,
) -> Result<(String, String, Option<String>, (String, String)), CreateFailure> {
    let holder = &setup.holder;
    let local = CreateFailure::Local;

    // Step 1: the room's DID, minted from the `room` template, not the context's own.
    let did_path = match &setup.publish {
        Publish::Served { .. } => Some(uuid::Uuid::new_v4().simple().to_string()),
        Publish::Server(_) => None,
    };
    let webvh_server = match &setup.publish {
        Publish::Served { public_url } => public_url.clone(),
        Publish::Server(id) => id.clone(),
    };
    let mut mint = json!({
        "contextId": setup.context,
        "template": "room",
        "templateVars": {
            "WEBVH_SERVER": webvh_server,
            "MEDIATOR_DID": setup.mediator_did,
            "LABEL": label,
        },
        "setPrimary": false,
        "label": format!("Community room: {label}"),
    });
    match (&setup.publish, &did_path) {
        (Publish::Server(id), _) => mint["serverId"] = json!(id),
        (Publish::Served { public_url }, Some(path)) => {
            mint["url"] = json!(format!("{public_url}/{ROOM_DID_PATH}/{path}/did.jsonl"))
        }
        (Publish::Served { .. }, None) => unreachable!("a served identity always has a path"),
    }
    let create_uri = crate::did_hosting::with_presentation(&mut mint, setup.presentation);
    let mint = typed::<vta_sdk::protocols::did_management::create::CreateDidWebvhBody>(mint)
        .map_err(local)?;
    let minted = ask(holder, create_uri, mint, SIGN_TIMEOUT)
        .await
        .map_err(|e| CreateFailure::Holder(e, None))?;
    let minted: vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody =
        read("webvh/dids/create", minted).map_err(|e| CreateFailure::Holder(e, None))?;
    let room_id = crate::did_hosting::presented_did(&minted);
    let signing_key_id = minted.signing_key_id.clone();

    // Served here: published before anything asks the VTA to verify what the room
    // issued, because storing the community's credentials resolves the room's DID.
    if let Some(path) = &did_path {
        let Some(log) = minted.log_entry.as_deref() else {
            return Err(CreateFailure::Holder(
                HolderError::Unavailable(
                    "the community's VTA minted the room's identity serverless and returned no log"
                        .into(),
                ),
                Some(room_id),
            ));
        };
        state
            .community_rooms
            .put_did_log(path, minted.log_did(), log)
            .await
            .map_err(local)?;
    }

    let rest = equip(
        setup,
        &room_id,
        &signing_key_id,
        visibility,
        authority_until,
    )
    .await;
    let vault_ids = match rest {
        Ok(ids) => ids,
        Err(e) => {
            // Nothing is stored for a room that failed; a log served for it would name an
            // identity nobody uses.
            if let Some(path) = &did_path {
                let _ = state.community_rooms.remove_did_log(path).await;
            }
            return Err(CreateFailure::Holder(e, Some(room_id)));
        }
    };
    Ok((room_id, signing_key_id, did_path, vault_ids))
}

/// Steps 2 and 3. Answers the VTA vault handles of the membership and the authority.
async fn equip(
    setup: &Setup,
    room_id: &str,
    signing_key_id: &str,
    visibility: vti_rooms::Visibility,
    authority_until: SystemTime,
) -> Result<(String, String), HolderError> {
    let holder = &setup.holder;
    let internal = |e: AppError| HolderError::Unavailable(e.to_string());
    // Step 2: the room's group, with the community as its only member.
    if visibility != vti_rooms::Visibility::Open {
        let found = typed::<owner_group_create::Payload>(json!({
            "roomId": room_id,
            "signingKeyId": signing_key_id,
            "member": setup.community_did,
        }))
        .map_err(internal)?;
        let answer = ask(holder, OWNER_GROUP_CREATE, found, SIGN_TIMEOUT).await?;
        read::<owner_group_create::Response>("rooms/owner/group/create", answer)?;
    }
    // Step 3: the community's own membership and `admin` authority, in its VTA's vault.
    let until = rfc3339(authority_until);
    let membership = typed::<owner_membership::Payload>(json!({
        "roomId": room_id,
        "signingKeyId": signing_key_id,
        "subject": setup.community_did,
        "validUntil": until,
    }))
    .map_err(internal)?;
    let authority = typed::<owner_authority::Payload>(json!({
        "roomId": room_id,
        "signingKeyId": signing_key_id,
        "subject": setup.community_did,
        "actions": ["read", "write", "curate", "admin"],
        "validUntil": until,
    }))
    .map_err(internal)?;
    let mut stored = Vec::with_capacity(2);
    for (task, request, name) in [
        (OWNER_MEMBERSHIP, membership, "rooms/owner/issue-membership"),
        (OWNER_AUTHORITY, authority, "rooms/owner/issue-authority"),
    ] {
        let answer = ask(holder, task, request, SIGN_TIMEOUT).await?;
        let credential = read::<owner_membership::Response>(name, answer)?.credential;
        let credential: Value = serde_json::from_str(&credential).map_err(|e| {
            HolderError::Unavailable(format!(
                "{name} answered a credential that is not JSON: {e}"
            ))
        })?;
        let store = typed::<vault_receive::Payload>(json!({
            "credential": credential,
            "contextId": setup.context,
        }))
        .map_err(internal)?;
        let answer = ask(holder, VAULT_RECEIVE, store, SIGN_TIMEOUT).await?;
        stored.push(
            read::<vault_receive::Response>("vault/credentials/receive", answer)?
                .id
                .to_string(),
        );
    }
    let authority_id = stored.pop().unwrap_or_default();
    let membership_id = stored.pop().unwrap_or_default();
    Ok((membership_id, authority_id))
}

// ─── vtc/rooms/community/{list,get} ──────────────────────────────────────

/// `vtc/rooms/community/list` — `0.3` (`CommunityRoomV2`) and `0.4` (`CommunityRoomV3`,
/// filtered by `states`). `0.3` has no way to say a room was purged, so it lists none that
/// is being or has been.
async fn handle_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community_lifecycle::RoomState;
    if let Err(reject) = capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        return reject;
    }
    let v4 = ver >= 4;
    macro_rules! with_states {
        ($p:expr) => {{
            let p = $p;
            let states: Option<Vec<String>> = p.states.map(|s| {
                s.iter()
                    .map(|x| {
                        serde_json::to_value(x)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_string))
                            .unwrap_or_default()
                    })
                    .collect()
            });
            (
                p.cursor.map(|c| c.to_string()),
                p.limit,
                p.tag.map(|t| t.to_string()),
                states,
            )
        }};
    }
    let parsed = if ver >= 5 {
        parse_spec_payload::<list_v5::Payload>(&doc).map(|p| with_states!(p))
    } else if v4 {
        parse_spec_payload::<list_v4::Payload>(&doc).map(|p| with_states!(p))
    } else {
        parse_spec_payload::<list::Payload>(&doc).map(|p| {
            (
                p.cursor.map(|c| c.to_string()),
                p.limit,
                p.tag.map(|t| t.to_string()),
                None,
            )
        })
    };
    let (cursor, limit, tag, states) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let shown = |r: &OwnedRoom| -> bool {
        let state = r.status.state;
        match &states {
            Some(wanted) => wanted.iter().any(|w| w == state.as_str()),
            // 0.4 without `states`: every state but `removed`.
            None if v4 => state != RoomState::Removed,
            None => !state.purged_or_purging(),
        }
    };
    let rooms = match state.community_rooms.rooms().await {
        // Item 4: only the rooms carrying `tag`, exact strings, paged within the filter.
        Ok(r) => r
            .into_iter()
            .filter(|r| tag.as_ref().is_none_or(|t| r.tags.contains(t)))
            .filter(|r| shown(r))
            .collect::<Vec<_>>(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let (rooms, next) = match page(
        &doc,
        rooms,
        |r| r.room_id.clone(),
        ROOMS_CURSOR,
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let listed: Vec<String> = rooms.iter().map(|r| r.room_id.clone()).collect();
    let mut items = Vec::with_capacity(rooms.len());
    let mut lifecycle = serde_json::Map::new();
    for room in &rooms {
        match community_room_shaped(state, room, ver.saturating_sub(3).min(2)).await {
            Ok(v) => items.push(v),
            Err(e) => return app_error_to_reject(&doc, &e),
        }
        if let Some(x) = room.status.ext() {
            lifecycle.insert(room.room_id.clone(), x);
        }
    }
    let mut body = json!({ "items": items });
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    // Off until the operator turns it on: the console reads this to say what to add.
    let mut setting = if state.config.read().await.rooms.community.is_none() {
        json!({
            "enabled": false,
            "configure": "[rooms.community]\ncontext = \"<the context at the community's VTA the rooms' keys are minted in>\"",
        })
    } else {
        json!({ "enabled": true })
    };
    // What the community's entry at its VTA must hold, and the `pnm` commands that fix
    // it: here, to a holder of `vtc.rooms.manage`, rather than on a refusal, whose
    // `message` may not carry the VTA's contexts (`rooms::vta_access`).
    if let Some(facts) = vta_access::Facts::read(state).await {
        setting["vtaAccess"] = vta_access::list_ext(&facts);
    }
    body["ext"] = json!({ "org.openvtc": { "communityRooms": setting } });
    // Removals owed on members' departures from the community, in this page's rooms, until
    // the worker completes them (`crate::rooms::departures`).
    let ids: Vec<&str> = rooms.iter().map(|r| r.room_id.as_str()).collect();
    match crate::rooms::departures::ext_for(state, &ids).await {
        Ok(Some(owed)) => body["ext"]["org.openvtc"]["departureRemovals"] = owed,
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // How the renewal of the community's own authority stands, per room
    // (`rooms::community_renewal`): the shared `CommunityRoom` has no member for it.
    match crate::rooms::community_renewal::list_ext(state, &listed).await {
        Ok(Some(renewal)) => body["ext"]["org.openvtc"]["authorityRenewal"] = renewal,
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Whether each room's profile is written into it, pending, or was never written
    // (`rooms::community_profile`).
    match crate::rooms::community_profile::list_ext(state, &listed).await {
        Ok(profiles) => body["ext"]["org.openvtc"]["roomProfile"] = profiles,
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // What a room's lifecycle shows that `RoomStatus` has no member for: a failing restore,
    // a pending change's attempts, what became of a purged room's DID.
    if !lifecycle.is_empty() {
        body["ext"]["org.openvtc"]["lifecycle"] = Value::Object(lifecycle);
    }
    match ver {
        5.. => respond::<list_v5::Response>(&doc, body),
        4 => respond::<list_v4::Response>(&doc, body),
        _ => respond::<list::Response>(&doc, body),
    }
}

/// `vtc/rooms/community/get` — `0.3` to `0.6` (`ver`). `0.3` answers a purged room
/// `notFound`: it has no way to say so. `0.5` adds the room's signal delay, `0.6` the record
/// members its profile listed at the community's last write.
async fn handle_get(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    if let Err(reject) = capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        return reject;
    }
    // 0.4 and 0.5 share the shape of the room; 0.5 adds `signalDelay` beside it.
    let v4 = ver >= 4;
    let room_id = match ver {
        7 => parse_spec_payload::<get_v7::Payload>(&doc).map(|p| p.room_id.to_string()),
        6 => parse_spec_payload::<get_v6::Payload>(&doc).map(|p| p.room_id.to_string()),
        5 => parse_spec_payload::<get_v5::Payload>(&doc).map(|p| p.room_id.to_string()),
        4 => parse_spec_payload::<get_v4::Payload>(&doc).map(|p| p.room_id.to_string()),
        _ => parse_spec_payload::<get::Payload>(&doc).map(|p| p.room_id.to_string()),
    };
    let room_id = match room_id {
        Ok(r) => r,
        Err(reject) => return reject,
    };
    let not_found = match ver {
        6 | 7 => c::GET_V6_NOT_FOUND,
        5 => c::GET_V5_NOT_FOUND,
        4 => c::GET_V4_NOT_FOUND,
        _ => c::GET_NOT_FOUND,
    };
    let room = match owned(state, &doc, &room_id, not_found).await {
        Ok(r) if !v4 && r.status.state.purged_or_purging() => {
            return refuse(
                &doc,
                not_found,
                format!(
                    "room `{room_id}` was removed; `vtc/rooms/community/get/0.4` reads its record"
                ),
                None,
            );
        }
        Ok(r) => r,
        Err(reject) => return reject,
    };
    let level = match ver {
        7 => 2,
        4..=6 => 1,
        _ => 0,
    };
    let mut body = match community_room_shaped(state, &room, level).await {
        Ok(room) => json!({ "room": room }),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    if let Some(x) = room.status.ext() {
        body["ext"]["org.openvtc"]["lifecycle"] = x;
    }
    // How the renewal of the community's own authority stands (`rooms::community_renewal`).
    match crate::rooms::community_renewal::room_ext(state, &room.room_id).await {
        Ok(Some(renewal)) => body["ext"]["org.openvtc"]["authorityRenewal"] = renewal,
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    match crate::rooms::community_profile::room_ext(state, &room.room_id).await {
        Ok(profile) => body["ext"]["org.openvtc"]["roomProfile"] = profile,
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Removals owed on members' departures, while the worker drives them.
    match crate::rooms::departures::ext_for(state, &[room.room_id.as_str()]).await {
        Ok(Some(owed)) => body["ext"]["org.openvtc"]["departureRemovals"] = owed,
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    if ver >= 5 {
        match room_signal_delay(state, &room).await {
            Ok(d) => body["signalDelay"] = json!(d.as_str()),
            Err(e) => return app_error_to_reject(&doc, &e),
        }
    }
    match ver {
        6 | 7 => {
            // Item 6: what the profile listed at the last write, never a pending request's.
            match crate::rooms::community_profile::written_record_members(state, &room.room_id)
                .await
            {
                Ok(Some(m)) => body["recordMembers"] = json!(m),
                Ok(None) => {}
                Err(e) => return app_error_to_reject(&doc, &e),
            }
            if ver == 7 {
                respond::<get_v7::Response>(&doc, body)
            } else {
                respond::<get_v6::Response>(&doc, body)
            }
        }
        5 => respond::<get_v5::Response>(&doc, body),
        4 => respond::<get_v4::Response>(&doc, body),
        _ => respond::<get::Response>(&doc, body),
    }
}

// ─── vtc/rooms/community/update ──────────────────────────────────────────

/// An update, read from its payload: what each version can say.
struct UpdateRequest {
    room_id: String,
    label: Option<String>,
    description: Option<String>,
    remove_description: bool,
    tags: Option<Vec<String>>,
    /// `0.4` on.
    signal_delay: Option<SignalDelay>,
    /// `0.5` on: the record members the profile is to list — empty for
    /// `removeRecordMembers` — or `None` to carry over what it lists.
    record_members: Option<Vec<String>>,
    reason: String,
}

/// `vtc/rooms/community/update` — `0.3`: an administrator renames a room the community owns,
/// or changes its description or tags; `0.4`: or its signal delay; `0.5`: or the record
/// members its profile lists (`ver`).
///
/// No operation-bound step-up and no parking: it reaches no key holder, confers nothing
/// and is undone by the same task (the specification's *model this task is designed
/// for*). Proof and `issuedAt` are required, which the spine enforces from the
/// specification, so a replayed earlier update is refused before it gets here.
///
/// The details are the community's own record as the room's owner: written beside the
/// room in [`crate::rooms::community`], never to its host record, its records or its VTA
/// (item 8). The one exception is `0.4`'s `signalDelay`, a term of the room the community
/// applies as host, which is written to the room's host record (item 13). Its live hint is the `communityRooms` topic's (`vtc/admin/events/0.4`), not
/// `rooms`', which covers the host's view.
async fn handle_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    // Item 1.
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let tags_of = |t: Vec<String>| tag_set(t);
    let parsed: Result<UpdateRequest, TrustTaskOutcome> = match ver {
        5 => match parse_spec_payload::<update_v5::Payload>(&doc) {
            Ok(p) => match p.signal_delay.as_ref().map(signal_delay_of).transpose() {
                Ok(delay) => Ok(UpdateRequest {
                    room_id: p.room_id.to_string(),
                    label: p.label.map(|l| l.to_string()),
                    description: p.description.map(|d| d.to_string()),
                    remove_description: p.remove_description == Some(true),
                    tags: p
                        .tags
                        .map(|t| tags_of(t.0.into_iter().map(|t| t.to_string()).collect())),
                    signal_delay: delay,
                    // The schema makes the two exclusive, and `removeRecordMembers` only `true`.
                    record_members: match (p.record_members, p.remove_record_members) {
                        (Some(m), _) => Some(m.0.into_iter().map(|i| i.to_string()).collect()),
                        (None, Some(true)) => Some(Vec::new()),
                        _ => None,
                    },
                    reason: p.reason.to_string(),
                }),
                Err(why) => return malformed(&doc, format!("`signalDelay`: {why}")),
            },
            Err(reject) => Err(reject),
        },
        4 => match parse_spec_payload::<update_v4::Payload>(&doc) {
            Ok(p) => match p.signal_delay.as_ref().map(signal_delay_of).transpose() {
                Ok(delay) => Ok(UpdateRequest {
                    room_id: p.room_id.to_string(),
                    label: p.label.map(|l| l.to_string()),
                    description: p.description.map(|d| d.to_string()),
                    remove_description: p.remove_description == Some(true),
                    tags: p
                        .tags
                        .map(|t| tags_of(t.0.into_iter().map(|t| t.to_string()).collect())),
                    signal_delay: delay,
                    record_members: None,
                    reason: p.reason.to_string(),
                }),
                Err(why) => return malformed(&doc, format!("`signalDelay`: {why}")),
            },
            Err(reject) => Err(reject),
        },
        _ => parse_spec_payload::<update::Payload>(&doc).map(|p| UpdateRequest {
            room_id: p.room_id.to_string(),
            label: p.label.map(|l| l.to_string()),
            description: p.description.map(|d| d.to_string()),
            remove_description: p.remove_description == Some(true),
            tags: p
                .tags
                .map(|t| tags_of(t.0.into_iter().map(|t| t.to_string()).collect())),
            signal_delay: None,
            record_members: None,
            reason: p.reason.to_string(),
        }),
    };
    let UpdateRequest {
        room_id,
        label: new_label,
        description: new_description,
        remove_description,
        tags: new_tags,
        signal_delay: new_delay,
        record_members: new_members,
        reason,
    } = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    // Item 14: a delay the community will not apply refuses the whole request.
    if let Some(d) = new_delay
        && !crate::rooms::community::SIGNAL_DELAY_POLICY.permits(d)
    {
        return refuse(
            &doc,
            if ver == 5 {
                c::UPDATE_V5_SIGNAL_DELAY_NOT_PERMITTED
            } else {
                c::UPDATE_SIGNAL_DELAY_NOT_PERMITTED
            },
            format!(
                "this community keeps the randomised signal delay for every room; `{d}` is not applied"
            ),
            None,
        );
    }

    // Read, compare and write under the record's guard: a renewal moving the authority's
    // expiry at the same moment does not write this change back stale, nor this one its.
    let guard = state.community_rooms.record_lock().await;
    // Item 2: a room the community only hosts is `notFound`, and nothing is kept for it.
    let mut room = match owned(state, &doc, &room_id, c::UPDATE_NOT_FOUND).await {
        Ok(r) if r.status.state.purged_or_purging() => {
            return refuse(
                &doc,
                c::UPDATE_NOT_FOUND,
                format!("room `{room_id}` was removed: nothing of it is left to change"),
                None,
            );
        }
        Ok(r) => r,
        Err(reject) => return reject,
    };
    let before = room.clone();
    // 0.4 item 13: the delay lives in the room's host record, as every room's does.
    let delay_before = match room_signal_delay(state, &room).await {
        Ok(d) => d,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let delay_after = new_delay.unwrap_or(delay_before);
    // 0.5 item 4: record members compare as sets, against those the profile listed at the
    // community's last write. `None` on either side is none.
    let members_before =
        match crate::rooms::community_profile::written_record_members(state, &room_id).await {
            Ok(m) => member_set(m.unwrap_or_default()),
            Err(e) => return app_error_to_reject(&doc, &e),
        };
    let members_after = new_members.clone().map(member_set);
    let members_changed = members_after
        .as_ref()
        .is_some_and(|after| *after != members_before);

    // Item 3: each member given replaces the stored one; an absent one is unchanged.
    if let Some(l) = new_label {
        room.label = l;
    }
    if let Some(d) = new_description {
        room.description = Some(d);
    } else if remove_description {
        room.description = None;
    }
    if let Some(t) = new_tags {
        room.tags = t;
    }
    // Item 4: tags compare as sets — both are kept sorted and unique.
    let before_tags = tag_set(before.tags.iter().cloned());
    let mut details = Vec::new();
    if room.label != before.label {
        details.push(detail_change(
            "label",
            Some(json!(before.label)),
            Some(json!(room.label)),
        ));
    }
    if room.description != before.description {
        details.push(detail_change(
            "description",
            before.description.as_ref().map(|d| json!(d)),
            room.description.as_ref().map(|d| json!(d)),
        ));
    }
    if room.tags != before_tags {
        details.push(detail_change(
            "tags",
            tags_value(&before_tags),
            tags_value(&room.tags),
        ));
    }
    let delay_changed = delay_after != delay_before;
    if delay_changed {
        details.push(detail_change(
            "signalDelay",
            Some(json!(delay_before.as_str())),
            Some(json!(delay_after.as_str())),
        ));
    }
    if members_changed {
        let as_value = |m: &Vec<String>| (!m.is_empty()).then(|| json!(m));
        details.push(detail_change(
            "recordMembers",
            as_value(&members_before),
            members_after.as_ref().and_then(as_value),
        ));
    }
    let changed = !details.is_empty();
    // Item 10: only a change to what the profile carries — the label, the description and
    // (0.5) its record members, never the tags — asks for it to be written again.
    let profile_changed =
        room.label != before.label || room.description != before.description || members_changed;

    if changed {
        // Item 3, together or not at all: the host record first, put back if the owner's
        // record then cannot be written. A watch is never touched; the next signal reads it.
        let at = vti_rooms::clock::unix_secs(vti_rooms::clock::now());
        if delay_changed
            && let Err(e) =
                vti_rooms::storage::set_signal_delay(&state.rooms_ks, &room_id, delay_after, at)
                    .await
        {
            return app_error_to_reject(&doc, &e);
        }
        // Item 5.
        room.details_updated_at = Some(rfc3339(now()));
        room.details_updated_by = Some(actor.did.clone());
        if let Err(e) = state.community_rooms.put_room_details(&room).await {
            if delay_changed
                && let Err(undo) = vti_rooms::storage::set_signal_delay(
                    &state.rooms_ks,
                    &room_id,
                    delay_before,
                    at,
                )
                .await
            {
                tracing::error!(room = %room_id, error = %undo,
                    "could not put back a community room's signal delay after a failed update");
            }
            return app_error_to_reject(&doc, &e);
        }
        // 0.5 item 10: the set the next profile write lists, kept until a write carries it.
        // Together or not at all (item 3): a set that cannot be kept puts the rest back.
        if members_changed
            && let Some(m) = &new_members
            && let Err(e) =
                crate::rooms::community_profile::request_record_members(state, &room_id, m.clone())
                    .await
        {
            if let Err(undo) = state.community_rooms.put_room_details(&before).await {
                tracing::error!(room = %room_id, error = %undo,
                    "could not put back a community room's details after a failed update");
            }
            if delay_changed
                && let Err(undo) = vti_rooms::storage::set_signal_delay(
                    &state.rooms_ks,
                    &room_id,
                    delay_before,
                    at,
                )
                .await
            {
                tracing::error!(room = %room_id, error = %undo,
                    "could not put back a community room's signal delay after a failed update");
            }
            return app_error_to_reject(&doc, &e);
        }
    } else {
        // Item 4: nothing is written, and the answer is the room as it stands. A set given
        // while a profile write is owed is what that write lists, though the last one listed
        // the same: it needs nothing read then (`community_profile::write_at_vta`).
        if let Some(m) = &new_members {
            use crate::rooms::community_profile::{record, request_record_members};
            let kept = match record(&state.community_rooms, &room_id).await {
                Ok(Some(rec)) if rec.pending => {
                    request_record_members(state, &room_id, m.clone()).await
                }
                Ok(_) => Ok(()),
                Err(e) => Err(e),
            };
            if let Err(e) = kept {
                return app_error_to_reject(&doc, &e);
            }
        }
        room = before;
    }
    drop(guard);

    if changed {
        // Item 6: one record, with each changed detail's previous and new value.
        let mut row = change("detailsUpdated", &room);
        row.reason = Some(reason.clone());
        row.details = details;
        audit(state, &actor.did, row).await;
        tracing::info!(room = %room_id, by = %actor.did, "community room details changed");
    }

    // Items 10 and 11: write the profile when the label or description changed, or when
    // the community has never written it (a room made before create 0.3) or an earlier
    // write is still pending; `unchanged` when nothing asked for a write. A failure is
    // `pending`, never a failed update.
    let room_profile =
        match crate::rooms::community_profile::update_needs_write(state, &room_id, profile_changed)
            .await
        {
            Ok(true) => crate::rooms::community_profile::write_now(state, &room, now())
                .await
                .as_str(),
            Ok(false) => "unchanged",
            Err(e) => {
                tracing::warn!(room = %room_id, error = %e,
                    "could not read a community room's profile state; answering pending");
                "pending"
            }
        };

    let delay_now = if changed { delay_after } else { delay_before };
    match community_room(state, &room).await {
        Ok(v) if ver == 5 => respond::<update_v5::Response>(
            &doc,
            json!({
                "room": v,
                "changed": changed,
                "roomProfile": room_profile,
                "signalDelay": delay_now.as_str(),
            }),
        ),
        Ok(v) if ver == 4 => respond::<update_v4::Response>(
            &doc,
            json!({
                "room": v,
                "changed": changed,
                "roomProfile": room_profile,
                "signalDelay": delay_now.as_str(),
            }),
        ),
        Ok(v) => respond::<update::Response>(
            &doc,
            json!({ "room": v, "changed": changed, "roomProfile": room_profile }),
        ),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── vtc/rooms/community/members/* ───────────────────────────────────────

async fn handle_members_add(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked: add::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let room_id = checked.room_id.to_string();
    let member = checked.member.to_string();
    let actions: Vec<String> = checked.actions.0.iter().map(|a| a.to_string()).collect();
    let valid_until = rfc3339(checked.valid_until.system_time());

    let room = match owned(state, &doc, &room_id, c::ADD_NOT_FOUND).await {
        Ok(r) => r,
        Err(reject) => return reject,
    };
    // 0.2: an archived room admits no one, and a room on its way out never will again.
    if let Some(reject) = not_active(&doc, &room, c::ADD_WRONG_STATE) {
        return reject;
    }
    // Item 2: a room the community owns is a community resource.
    match crate::member_portal::active_member(state, &member).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return refuse(
                &doc,
                c::ADD_NOT_A_MEMBER,
                format!("`{member}` is not an active member of this community"),
                None,
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    let Some(holder) = state.community_rooms.key_holder() else {
        return refuse(
            &doc,
            c::ADD_KEY_HOLDER_UNAVAILABLE,
            "this community has no link to the VTA that holds the room's keys",
            None,
        );
    };
    let _guard = state.community_rooms.lock().await;
    // Archived since it was read, under the lock every change of state takes.
    match state.community_rooms.room(&room_id).await {
        Ok(Some(r)) => {
            if let Some(reject) = not_active(&doc, &r, c::ADD_WRONG_STATE) {
                return reject;
            }
        }
        Ok(None) => {
            return refuse(
                &doc,
                c::ADD_NOT_FOUND,
                format!("this community owns no room `{room_id}`"),
                None,
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Item 3.
    match state.community_rooms.member(&room_id, &member).await {
        Ok(Some(r)) if r.state != MemberRecord::REMOVED => {
            return refuse(
                &doc,
                c::ADD_ALREADY_MEMBER,
                format!("`{member}` is already {} in this room", r.state),
                None,
            );
        }
        Ok(_) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }

    if let Err(reject) = bound_step_up(
        state,
        &actor.did,
        &doc,
        &format!("Admit {member} to the community room “{}”", room.label),
    )
    .await
    {
        return reject;
    }

    // Item 4: three credentials, issued by the room through the community's VTA, the
    // authority granting exactly `actions` until `validUntil`.
    let issued = issue_offer(&holder, &room, &member, &actions, &valid_until).await;
    let credentials = match issued {
        Ok(c) => c,
        Err(HolderError::Unavailable(why) | HolderError::NoAnswer(why)) => {
            return refuse(&doc, c::ADD_KEY_HOLDER_UNAVAILABLE, why, None);
        }
        Err(HolderError::Refused { code, message }) => {
            return refuse_logged(
                state,
                &doc,
                c::ADD_KEY_HOLDER_REFUSED,
                format!("the community's VTA refused: {code} {message}"),
                Some(HolderError::refused_details(&code, &message)),
            )
            .await;
        }
    };

    // Item 5: recorded only now, and the credentials kept for the member alone.
    let record = MemberRecord {
        room_id: room_id.clone(),
        member: member.clone(),
        actions: actions.clone(),
        valid_until,
        state: MemberRecord::OFFERED.into(),
        offered_at: rfc3339(now()),
        admitted_at: None,
        removed_at: None,
        suspended_at: None,
        credentials: Some(credentials),
        welcome: None,
        admitted_epoch: None,
        renewal: None,
        sources: Vec::new(),
    };
    if let Err(e) = state.community_rooms.put_member(&record).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);

    let mut row = change("memberOffered", &room);
    row.member = Some(member);
    row.actions = actions;
    row.reason = Some(checked.reason.to_string());
    audit(state, &actor.did, row).await;
    respond::<add::Response>(&doc, json!({ "member": record.wire_v2() }))
}

/// The invitation, membership and authority credentials for `member`.
pub(crate) async fn issue_offer(
    holder: &KeyHolder,
    room: &OwnedRoom,
    member: &str,
    actions: &[String],
    valid_until: &str,
) -> Result<OfferCredentials, HolderError> {
    let internal = |e: AppError| HolderError::Unavailable(e.to_string());
    let common = json!({
        "roomId": room.room_id,
        "signingKeyId": room.signing_key_id,
        "subject": member,
        "validUntil": valid_until,
    });
    let invite = typed::<owner_invite::Payload>(common.clone()).map_err(internal)?;
    let membership = typed::<owner_membership::Payload>(common.clone()).map_err(internal)?;
    let mut authority = common;
    authority["actions"] = json!(actions);
    let authority = typed::<owner_authority::Payload>(authority).map_err(internal)?;

    let invitation = read::<owner_invite::Response>(
        "rooms/owner/invite",
        ask(holder, OWNER_INVITE, invite, SIGN_TIMEOUT).await?,
    )?
    .credential;
    let membership = read::<owner_membership::Response>(
        "rooms/owner/issue-membership",
        ask(holder, OWNER_MEMBERSHIP, membership, SIGN_TIMEOUT).await?,
    )?
    .credential;
    let authority = read::<owner_authority::Response>(
        "rooms/owner/issue-authority",
        ask(holder, OWNER_AUTHORITY, authority, SIGN_TIMEOUT).await?,
    )?
    .credential;
    Ok(OfferCredentials {
        invitation,
        membership,
        authority,
    })
}

/// A renewal of `member`'s admission to `room`: fresh membership and authority
/// credentials, the authority granting exactly `actions` until `valid_until`. No
/// invitation: the member is already in the room (`vtc/rooms/offers/list/0.3` item 5).
pub(crate) async fn issue_renewal(
    holder: &KeyHolder,
    room: &OwnedRoom,
    member: &str,
    actions: &[String],
    valid_until: &str,
) -> Result<(String, String), HolderError> {
    let internal = |e: AppError| HolderError::Unavailable(e.to_string());
    let common = json!({
        "roomId": room.room_id,
        "signingKeyId": room.signing_key_id,
        "subject": member,
        "validUntil": valid_until,
    });
    let membership = typed::<owner_membership::Payload>(common.clone()).map_err(internal)?;
    let mut authority = common;
    authority["actions"] = json!(actions);
    let authority = typed::<owner_authority::Payload>(authority).map_err(internal)?;
    let membership = read::<owner_membership::Response>(
        "rooms/owner/issue-membership",
        ask(holder, OWNER_MEMBERSHIP, membership, SIGN_TIMEOUT).await?,
    )?
    .credential;
    let authority = read::<owner_authority::Response>(
        "rooms/owner/issue-authority",
        ask(holder, OWNER_AUTHORITY, authority, SIGN_TIMEOUT).await?,
    )?
    .credential;
    Ok((membership, authority))
}

/// `vtc/rooms/community/members/remove/0.2`.
async fn handle_members_remove(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked: remove::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let room_id = checked.room_id.to_string();
    let member = checked.member.to_string();
    let reason = checked.reason.to_string();

    let room = match owned(state, &doc, &room_id, c::REMOVE_NOT_FOUND).await {
        Ok(r) if r.status.state.purged_or_purging() => {
            return refuse(
                &doc,
                c::REMOVE_NOT_FOUND,
                format!("room `{room_id}` was removed: nothing of it is left to change"),
                None,
            );
        }
        Ok(r) => r,
        Err(reject) => return reject,
    };
    let _guard = state.community_rooms.lock().await;
    let mut record = match state.community_rooms.member(&room_id, &member).await {
        Ok(Some(r)) if r.state != MemberRecord::REMOVED => r,
        Ok(_) => {
            return refuse(
                &doc,
                c::REMOVE_NOT_IN_ROOM,
                format!("`{member}` holds neither an admission to this room nor an open offer"),
                None,
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    };

    if let Err(reject) = bound_step_up(
        state,
        &actor.did,
        &doc,
        &format!("Remove {member} from the community room “{}”", room.label),
    )
    .await
    {
        return reject;
    }

    // Item 2: an admitted member of a sealed room leaves the group and the room advances,
    // and (trust-tasks-tf #804) the member is withdrawn at the host too on `open` and
    // `attributed` rooms, and an open offer's credentials with them
    // ([`crate::rooms::departures::remove_member`]) — before anything is recorded here.
    let withdrawn = record.state == MemberRecord::OFFERED;
    let mut epoch = None;
    let mut revocation: Option<(Value, String)> = None;
    // A room scheduled for removal was reset: the member's credentials are withdrawn
    // already and are never restored, so nothing is asked of the VTA
    // (`vtc/rooms/community/remove/0.1`).
    let closed_for_good = room.status.state.withdrew_everyone_for_good();
    if !(closed_for_good || (withdrawn && room.visibility == "private")) {
        let Some(holder) = state.community_rooms.key_holder() else {
            return refuse(
                &doc,
                c::REMOVE_KEY_HOLDER_UNAVAILABLE,
                "this community has no link to the VTA that holds the room's keys",
                None,
            );
        };
        let community_did = state
            .config
            .read()
            .await
            .vtc_did
            .clone()
            .unwrap_or_default();
        let outcome = crate::rooms::departures::remove_member(
            &holder,
            &room,
            &community_did,
            &member,
            withdrawn,
            &reason,
        )
        .await;
        match outcome {
            Ok(r) => {
                epoch = r.epoch;
                revocation = r.revocation;
                if let Some(answer) = &r.answer {
                    crate::rooms::community_profile::after_advance(
                        &state.community_rooms,
                        &room_id,
                        answer,
                    )
                    .await;
                }
            }
            // Not answered, or the host — this community — did not answer the VTA: the
            // outcome is unknown, and the VTA settles it on the next request.
            Err(HolderError::Unavailable(why) | HolderError::NoAnswer(why)) => {
                return refuse(&doc, c::REMOVE_KEY_HOLDER_UNAVAILABLE, why, None);
            }
            Err(HolderError::Refused { code, message }) => {
                // `rooms/owner/group/remove/0.4` item 8.2: an earlier removal from this room
                // did not take effect, and nothing of this one was done. The administrator
                // has two things to do, and the VTA's message names the member.
                let said = if code == EARLIER_REMOVAL_REFUSED {
                    format!(
                        "nothing was done: the community's VTA found an earlier removal from \
                         this room still pending, and the room's host refused its revocation \
                         list when the VTA delivered it again, so that earlier removal did not \
                         take effect ({message}). Repeat this removal; then remove the member \
                         that message names again if that is still wanted"
                    )
                } else {
                    format!("the community's VTA refused: {code} {message}")
                };
                return refuse_logged(
                    state,
                    &doc,
                    c::REMOVE_KEY_HOLDER_REFUSED,
                    said,
                    Some(HolderError::refused_details(&code, &message)),
                )
                .await;
            }
        }
    }

    // Item 3: an open offer is withdrawn, so it is never listed or accepted again.
    record.state = MemberRecord::REMOVED.into();
    record.removed_at = Some(rfc3339(now()));
    record.credentials = None;
    record.renewal = None;
    record.sources.clear();
    record.welcome = None;
    // A removal owed on the member's departure from the community, if one is, is settled
    // by this one (`crate::rooms::departures`).
    if let Err(e) = state.community_rooms.settle_removal(&record).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);

    let mut row = change(
        if withdrawn {
            "offerWithdrawn"
        } else {
            "memberRemoved"
        },
        &room,
    );
    let notice = crate::rooms::departures::removal_notice(revocation.is_some());
    row.member = Some(member);
    row.epoch = epoch;
    row.reason = Some(reason);
    if !withdrawn || revocation.is_some() {
        row.note = Some(notice.into());
    }
    audit(state, &actor.did, row).await;

    // Item 4: the structured members say what removal did — `revocation` and
    // `revokedAt` where the host refuses the member's credentials from then on; the notice
    // beside them in `ext` is a courtesy a caller must not depend on (#796).
    let mut body = json!({
        "member": record.wire(),
        "ext": { "org.openvtc": { "notice": notice } },
    });
    if let Some((head, revoked_at)) = revocation {
        body["revocation"] = head;
        body["revokedAt"] = json!(revoked_at);
    }
    if let Some(e) = epoch.filter(|e| *e >= 2 && !withdrawn) {
        body["epoch"] = json!(e);
    }
    respond::<remove::Response>(&doc, body)
}

/// `vtc/rooms/community/members/list` — `0.1` (`RoomMember`, where a suspended admission
/// reads as `admitted`) and `0.2` (`RoomMemberV2`).
async fn handle_members_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    v2: bool,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    if let Err(reject) = capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        return reject;
    }
    let parsed = if v2 {
        parse_spec_payload::<members_list_v2::Payload>(&doc).map(|p| {
            (
                p.room_id.to_string(),
                p.state.map(|s| s.to_string()),
                p.cursor.map(|c| c.to_string()),
                p.limit,
            )
        })
    } else {
        parse_spec_payload::<members_list::Payload>(&doc).map(|p| {
            (
                p.room_id.to_string(),
                p.state.map(|s| s.to_string()),
                p.cursor.map(|c| c.to_string()),
                p.limit,
            )
        })
    };
    let (room_id, want, cursor, limit) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let not_found = if v2 {
        c::MEMBERS_LIST_V2_NOT_FOUND
    } else {
        c::MEMBERS_LIST_NOT_FOUND
    };
    if let Err(reject) = owned(state, &doc, &room_id, not_found).await {
        return reject;
    }
    // As each version names it: 0.1 has no `suspended`, so its `admitted` takes them in.
    let shown_state = |m: &MemberRecord| -> String {
        if !v2 && m.state == MemberRecord::SUSPENDED {
            MemberRecord::ADMITTED.to_string()
        } else {
            m.state.clone()
        }
    };
    let members = match state.community_rooms.members(&room_id).await {
        Ok(m) => m
            .into_iter()
            .filter(|m| want.as_deref().is_none_or(|s| shown_state(m) == s))
            .collect::<Vec<_>>(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let (members, next) = match page(
        &doc,
        members,
        |m| m.member.clone(),
        MEMBERS_CURSOR,
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let items: Vec<Value> = members
        .iter()
        .map(|m| if v2 { m.wire_v2() } else { m.wire() })
        .collect();
    let mut body = json!({ "items": items });
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    // A member whose removal is owed on their departure is still listed as they were until
    // it completes; this says which, and why it has not yet.
    match crate::rooms::departures::ext_for(state, &[room_id.as_str()]).await {
        Ok(Some(owed)) => body["ext"]["org.openvtc"]["departureRemovals"] = owed,
        Ok(None) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    if v2 {
        respond::<members_list_v2::Response>(&doc, body)
    } else {
        respond::<members_list::Response>(&doc, body)
    }
}

// ─── vtc/rooms/offers/* — the member's half ──────────────────────────────

/// The proven signer, when they are an active member now — the only party an offer's
/// tasks answer. A member acting by a persona is one too: a persona whose entry to an event's
/// opt-in room still stands is offered admission as itself (VTI-EVT-244, 246), and the
/// community knows it only as a member of the event's audience — never which member.
async fn active_signer(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
    not_a_member: &str,
) -> Result<String, TrustTaskOutcome> {
    let Some(signer) = ctx.verified_signer.clone() else {
        return Err(reject_with(doc, RejectReason::ProofRequired));
    };
    match crate::member_portal::active_member(state, &signer).await {
        Ok(Some(_)) => Ok(signer),
        Ok(None)
            if crate::community_events::attachments::persona_entered(state, &signer)
                .await
                .map_err(|e| app_error_to_reject(doc, &e))? =>
        {
            Ok(signer)
        }
        Ok(None) => Err(refuse(
            doc,
            not_a_member,
            "the signer is not an active member of this community",
            None,
        )),
        Err(e) => Err(app_error_to_reject(doc, &e)),
    }
}

async fn handle_offers_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let signer = match active_signer(state, ctx, &doc, c::OFFERS_LIST_NOT_A_MEMBER).await {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    let parsed = parse_spec_payload::<offers_list::Payload>(&doc)
        .map(|p| (p.cursor.map(|c| c.to_string()), p.limit));
    let (cursor, limit) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let host = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default();
    let at = now();
    // Item 1: the signer's own, whatever the request carries. Item 3: never a withdrawn
    // one; an accepted one only while a repeat can be answered.
    let all = match state.community_rooms.records_of(&signer).await {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // 0.4 (0.3 item 6): the latest renewal of each admission the member holds, until
    // what it renews expires — on the first page only, in full.
    let mut renewals = Vec::new();
    if cursor.is_none() {
        for r in all.iter().filter(|r| r.state == MemberRecord::ADMITTED) {
            let Some(renewal) = &r.renewal else {
                continue;
            };
            if affinidi_time::parse_rfc3339(&renewal.renews).is_ok_and(|t| t <= at) {
                continue;
            }
            let room = match state.community_rooms.room(&r.room_id).await {
                Ok(Some(room)) => room,
                Ok(None) => continue,
                Err(e) => return app_error_to_reject(&doc, &e),
            };
            let mut item = json!({
                "roomId": r.room_id,
                "host": host,
                "label": room.label,
                "visibility": room.visibility,
                "actions": r.actions,
                "validUntil": renewal.valid_until,
                "renewsAt": renewal.renews,
                "issuedAt": renewal.issued_at,
                "credentials": {
                    "membership": renewal.membership,
                    "authority": renewal.authority,
                },
            });
            if let Some(d) = &room.description {
                item["description"] = json!(d);
            }
            renewals.push(item);
        }
    }
    let records = all
        .into_iter()
        .filter(|r| {
            r.credentials.is_some() && (r.state == MemberRecord::OFFERED || r.welcome_kept(at))
        })
        .collect::<Vec<_>>();
    let (records, next) = match page(
        &doc,
        records,
        |r| r.room_id.clone(),
        OFFERS_CURSOR,
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let mut items = Vec::with_capacity(records.len());
    for r in &records {
        let room = match state.community_rooms.room(&r.room_id).await {
            Ok(Some(room)) => room,
            Ok(None) => continue,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        let Some(credentials) = &r.credentials else {
            continue;
        };
        // The room's details as they stand now, not as they stood when it was offered.
        let mut item = json!({
            "roomId": r.room_id,
            "host": host,
            "label": room.label,
            "visibility": room.visibility,
            "actions": r.actions,
            "validUntil": r.valid_until,
            "offeredAt": r.offered_at,
            "state": if r.state == MemberRecord::OFFERED { "open" } else { "accepted" },
            "credentials": credentials,
        });
        // 0.2 item 4: the description beside the label, and never the tags or anything
        // else of the administrators' tracking.
        if let Some(d) = &room.description {
            item["description"] = json!(d);
        }
        items.push(item);
    }
    let mut body = json!({ "items": items });
    if !renewals.is_empty() {
        body["renewals"] = json!(renewals);
    }
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    respond::<offers_list::Response>(&doc, body)
}

/// `vtc/rooms/memberships/list/0.1`: the community's own record of the signer's
/// admissions to the rooms it owns, in every state, so that every surface the member uses
/// — the member portal through their wallet, `pnm`, OpenVTC — shows the same rooms in the
/// same state. The same record `offers/accept` writes (item 4), never a credential.
/// `vtc/rooms/memberships/list` — `0.1` and `0.2` (with each room's own state).
async fn handle_memberships_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    v2: bool,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let not_a_member = if v2 {
        c::MEMBERSHIPS_LIST_V2_NOT_A_MEMBER
    } else {
        c::MEMBERSHIPS_LIST_NOT_A_MEMBER
    };
    let signer = match active_signer(state, ctx, &doc, not_a_member).await {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    let parsed = if v2 {
        parse_spec_payload::<memberships_list_v2::Payload>(&doc)
            .map(|p| (p.cursor.map(|c| c.to_string()), p.limit))
    } else {
        parse_spec_payload::<memberships_list::Payload>(&doc)
            .map(|p| (p.cursor.map(|c| c.to_string()), p.limit))
    };
    let (cursor, limit) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let host = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default();
    let at = now();
    // Items 1 and 3: the signer's own, in every state, but never an offer withdrawn before
    // it was accepted — recorded as `removed` with no admission.
    let records = match state.community_rooms.records_of(&signer).await {
        Ok(r) => r
            .into_iter()
            .filter(|r| !(r.state == MemberRecord::REMOVED && r.admitted_at.is_none()))
            .collect::<Vec<_>>(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // Item 7: `records_of` is ordered by room, and the cursor names the last room.
    let (records, next) = match page(
        &doc,
        records,
        |r| r.room_id.clone(),
        MEMBERSHIPS_CURSOR,
        cursor.as_deref(),
        limit,
    ) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let mut items = Vec::with_capacity(records.len());
    for r in &records {
        let room = match state.community_rooms.room(&r.room_id).await {
            Ok(Some(room)) => room,
            Ok(None) => continue,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        items.push(membership(&host, &room, r, at, v2));
    }
    let mut body = json!({ "items": items });
    if let Some(n) = next {
        body["nextCursor"] = json!(n);
    }
    if v2 {
        respond::<memberships_list_v2::Response>(&doc, body)
    } else {
        respond::<memberships_list::Response>(&doc, body)
    }
}

/// The `RoomMembership` of `vtc/_shared/0.1/community-room` for one record, at `at`.
/// `RoomMembership` (0.1), or `RoomMembershipV2` (0.2) with the room's own state.
fn membership(host: &str, room: &OwnedRoom, r: &MemberRecord, at: SystemTime, v2: bool) -> Value {
    use crate::rooms::community_lifecycle::RoomState;
    // 0.1 has no `suspended`: the admission still is one.
    let state = if !v2 && r.state == MemberRecord::SUSPENDED {
        MemberRecord::ADMITTED
    } else {
        r.state.as_str()
    };
    let mut v = json!({
        "roomId": r.room_id,
        "host": host,
        "label": room.label,
        "visibility": room.visibility,
        "actions": r.actions,
        "validUntil": r.valid_until,
        "state": state,
        "offeredAt": r.offered_at,
    });
    if v2 {
        // To a member, a room being purged is going away like one scheduled for it.
        let room_state = match room.status.state {
            RoomState::Purging => RoomState::RemovalScheduled,
            s => s,
        };
        v["roomState"] = json!(room_state.as_str());
        if matches!(
            room_state,
            RoomState::Archived | RoomState::RemovalScheduled
        ) {
            let access = room
                .status
                .access
                .unwrap_or(crate::rooms::community_lifecycle::Access::NoAccess);
            v["roomAccess"] = json!(access.as_str());
        }
        if room_state == RoomState::RemovalScheduled
            && let Some(p) = &room.status.purge_at
        {
            v["purgeAt"] = json!(p);
        }
        if r.state == MemberRecord::SUSPENDED
            && let Some(s) = &r.suspended_at
        {
            v["suspendedAt"] = json!(s);
        }
    }
    if let Some(a) = &r.admitted_at {
        v["admittedAt"] = json!(a);
    }
    if let Some(a) = &r.removed_at {
        v["removedAt"] = json!(a);
    }
    // Item 5: exactly while the Welcome of a sealed-tier admission is kept.
    if let Some(until) = repeat_accept_until(room, r, at) {
        v["repeatAcceptUntil"] = json!(rfc3339(until));
    }
    v
}

/// Until when a repeated accept is answered with the kept Welcome, while it still is.
fn repeat_accept_until(room: &OwnedRoom, r: &MemberRecord, at: SystemTime) -> Option<SystemTime> {
    if !sealed(room) || r.welcome.is_none() || !r.welcome_kept(at) {
        return None;
    }
    let admitted = vti_rooms::clock::parse_rfc3339(r.admitted_at.as_deref()?)?;
    Some(vti_rooms::clock::add(
        admitted,
        crate::rooms::community::WELCOME_KEPT,
    ))
}

async fn handle_offers_accept(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    let signer = match active_signer(state, ctx, &doc, c::ACCEPT_NOT_A_MEMBER).await {
        Ok(s) => s,
        Err(reject) => return reject,
    };
    let checked: accept::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let room_id = checked.room_id.to_string();
    let key_package = checked.key_package.as_ref().map(|k| k.to_string());
    let not_found = || {
        refuse(
            &doc,
            c::ACCEPT_NOT_FOUND,
            "no open or recently accepted offer to this room is addressed to you",
            None,
        )
    };
    let room = match state.community_rooms.room(&room_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return not_found(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };

    let _guard = state.community_rooms.lock().await;
    // Item 1: an offer addressed to the proven signer, and to nobody else.
    let mut record = match state.community_rooms.member(&room_id, &signer).await {
        Ok(Some(r)) if r.state != MemberRecord::REMOVED => r,
        Ok(_) => return not_found(),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // Item 2.
    match (sealed(&room), &key_package) {
        (true, None) => {
            return refuse(
                &doc,
                c::ACCEPT_KEY_PACKAGE_REQUIRED,
                "this room is sealed: send the KeyPackage your key holder minted against the \
                 offer's invitation (rooms/keys/key-package)",
                None,
            );
        }
        (false, Some(_)) => {
            return refuse(
                &doc,
                c::ACCEPT_KEY_PACKAGE_NOT_EXPECTED,
                "this room is open and has no group: accept without a KeyPackage",
                None,
            );
        }
        _ => {}
    }

    let at = now();
    // Item 4: a repeat.
    if record.state == MemberRecord::ADMITTED {
        return match (sealed(&room), &record.welcome, &key_package) {
            (false, _, _) => accepted(&doc, &room_id, record.admitted_epoch.unwrap_or(1), None),
            (true, Some(w), Some(kp))
                if record.welcome_kept(at) && w.key_package_digest == key_package_digest(kp) =>
            {
                accepted(&doc, &room_id, w.epoch, Some(w))
            }
            _ => refuse(
                &doc,
                c::ACCEPT_ALREADY_ACCEPTED,
                "this offer was already accepted, with another KeyPackage or too long ago for \
                 its Welcome to be kept: ask the community to remove and re-admit you",
                None,
            ),
        };
    }

    if affinidi_time::parse_rfc3339(&record.valid_until).is_ok_and(|v| v <= at) {
        return refuse(
            &doc,
            c::ACCEPT_OFFER_EXPIRED,
            format!("the offer expired at {}", record.valid_until),
            None,
        );
    }

    let mut welcome = None;
    let epoch = if let Some(kp) = &key_package {
        // Item 3: on a sealed tier, the VTA adds the member to the group — the room
        // advancing at its host, this community — before anything is recorded here.
        let Some(holder) = state.community_rooms.key_holder() else {
            return refuse(
                &doc,
                c::ACCEPT_ADMISSION_PENDING,
                "the community's VTA cannot be reached now; retry the same request",
                None,
            );
        };
        let host = state
            .config
            .read()
            .await
            .vtc_did
            .clone()
            .unwrap_or_default();
        let request = match typed::<owner_add::Payload>(json!({
            "roomId": room_id,
            "host": host,
            "member": signer,
            "keyPackage": kp,
        })) {
            Ok(r) => r,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        // A repeat of an admission whose reply was lost is answered with its Welcome
        // (item 8).
        match ask(&holder, OWNER_GROUP_ADD, request, ADVANCE_TIMEOUT).await {
            Ok(answer) => {
                match read::<owner_add::Response>("rooms/owner/group/add", answer.clone()) {
                    Ok(r) => {
                        crate::rooms::community_profile::after_advance(
                            &state.community_rooms,
                            &room_id,
                            &answer,
                        )
                        .await;
                        let epoch = u64::try_from(r.epoch).unwrap_or(1);
                        welcome = Some(KeptWelcome {
                            key_package_digest: key_package_digest(kp),
                            welcome: r.welcome.to_string(),
                            ratchet_tree: r.ratchet_tree.map(|t| t.to_string()),
                            epoch,
                        });
                        epoch
                    }
                    Err(
                        HolderError::Unavailable(why)
                        | HolderError::NoAnswer(why)
                        | HolderError::Refused { message: why, .. },
                    ) => {
                        return refuse(&doc, c::ACCEPT_ADMISSION_PENDING, why, None);
                    }
                }
            }
            Err(HolderError::Unavailable(why) | HolderError::NoAnswer(why)) => {
                return refuse(&doc, c::ACCEPT_ADMISSION_PENDING, why, None);
            }
            Err(HolderError::Refused { code, message })
                if code == owner_add::error_codes::HOST_UNREACHABLE.code =>
            {
                return refuse(&doc, c::ACCEPT_ADMISSION_PENDING, message, None);
            }
            Err(HolderError::Refused { code, message })
                if code == owner_add::error_codes::KEY_PACKAGE_INVALID.code =>
            {
                return refuse(&doc, c::ACCEPT_KEY_PACKAGE_INVALID, message, None);
            }
            // The member already has a leaf, and the VTA cannot answer this as a repeat:
            // another KeyPackage, an admission whose Welcome the VTA no longer keeps (it
            // keeps it until its next advance of the room or 24 hours —
            // `rooms/owner/group/add/0.3` item 8). They are in the group with no Welcome anyone can give them: that is
            // `alreadyAccepted`, and the record says admitted so a removal can find them.
            Err(HolderError::Refused { code, .. })
                if code == owner_add::error_codes::ALREADY_MEMBER.code =>
            {
                record.state = MemberRecord::ADMITTED.into();
                record.admitted_at = Some(rfc3339(at));
                if let Err(e) = state.community_rooms.put_member(&record).await {
                    return app_error_to_reject(&doc, &e);
                }
                return refuse(
                    &doc,
                    c::ACCEPT_ALREADY_ACCEPTED,
                    "you are already in this room's group, and the Welcome that admitted you is \
                     not kept here: ask the community to remove and re-admit you",
                    None,
                );
            }
            // `rooms/owner/group/add/0.3` item 6.1: the VTA was still settling an earlier
            // removal from this room, the host refused its revocation list on redelivery, and
            // nothing of this admission was done. That earlier removal is no longer pending,
            // so the same acceptance now proceeds. The VTA's message names the member that
            // removal concerned: the administrators are told, the accepting member is not.
            Err(HolderError::Refused { code, message }) if code == ADD_EARLIER_REMOVAL_REFUSED => {
                tracing::warn!(
                    room = %room_id, vta_said = %message,
                    "an earlier removal from a community room did not take effect: the room's \
                     host refused its revocation list when the community's VTA delivered it \
                     again. Remove that member again (`cnm rooms members remove`) if that is \
                     still wanted"
                );
                return refuse_logged(
                    state,
                    &doc,
                    c::ACCEPT_KEY_HOLDER_REFUSED,
                    "nothing was done: the community's VTA first settled an earlier change to \
                     this room, which did not take effect. Your acceptance can now proceed: \
                     send the same request again"
                        .to_string(),
                    Some(HolderError::refused_details(
                        &code,
                        "an earlier removal from this room did not take effect; nothing of this \
                         admission was done",
                    )),
                )
                .await;
            }
            Err(HolderError::Refused { code, message }) => {
                return refuse_logged(
                    state,
                    &doc,
                    c::ACCEPT_KEY_HOLDER_REFUSED,
                    format!("the community's VTA refused: {code} {message}"),
                    Some(HolderError::refused_details(&code, &message)),
                )
                .await;
            }
        }
    } else {
        match vti_rooms::storage::get_room(&state.rooms_ks, &room_id).await {
            Ok(r) => u64::from(r.epoch),
            Err(e) => return app_error_to_reject(&doc, &e),
        }
    };

    record.state = MemberRecord::ADMITTED.into();
    record.admitted_at = Some(rfc3339(at));
    record.admitted_epoch = Some(epoch);
    record.welcome = welcome.clone();
    if let Err(e) = state.community_rooms.put_member(&record).await {
        return app_error_to_reject(&doc, &e);
    }
    drop(_guard);

    // Item 5: never the Welcome or the KeyPackage.
    let mut row = change("memberAdmitted", &room);
    row.member = Some(signer.clone());
    row.epoch = Some(epoch);
    audit(state, &signer, row).await;
    accepted(&doc, &room_id, epoch, welcome.as_ref())
}

fn accepted(
    doc: &TrustTask<Value>,
    room_id: &str,
    epoch: u64,
    welcome: Option<&KeptWelcome>,
) -> TrustTaskOutcome {
    let mut body = json!({ "roomId": room_id, "state": "admitted", "epoch": epoch.max(1) });
    if let Some(w) = welcome {
        body["welcome"] = json!(w.welcome);
        if let Some(t) = &w.ratchet_tree {
            body["ratchetTree"] = json!(t);
        }
    }
    respond::<accept::Response>(doc, body)
}

// ─── archive, unarchive, remove ──────────────────────────────────────────

/// The declared codes of one lifecycle task.
struct LifecycleCodes {
    not_found: &'static str,
    wrong_state: &'static str,
    unavailable: Option<&'static str>,
    refused: Option<&'static str>,
}

/// A transition's refusal as the task declares it.
async fn lifecycle_refusal(
    state: &AppState,
    doc: &TrustTask<Value>,
    room_id: &str,
    codes: &LifecycleCodes,
    r: crate::rooms::community_lifecycle::Refusal,
) -> TrustTaskOutcome {
    use crate::rooms::community_lifecycle::{Refusal, RoomState};
    match r {
        Refusal::WrongState(s) => {
            let fix = match s {
                RoomState::Active => {
                    " — archive it first (`vtc/rooms/community/archive`)".to_string()
                }
                RoomState::Archived => String::new(),
                RoomState::RemovalScheduled => " — its removal is scheduled; cancel it first \
                    (`vtc/rooms/community/removal/cancel`)"
                    .to_string(),
                RoomState::Purging | RoomState::Removed => {
                    " — its content is being or has been deleted, which cannot be undone".into()
                }
            };
            refuse(
                doc,
                codes.wrong_state,
                format!("room `{room_id}` is {}{fix}", s.as_str()),
                Some(json!({ "state": s.as_str() })),
            )
        }
        Refusal::Holder(HolderError::Unavailable(why) | HolderError::NoAnswer(why)) => {
            match codes.unavailable {
                Some(code) => refuse(doc, code, why, None),
                None => app_error_to_reject(doc, &AppError::Internal(why)),
            }
        }
        Refusal::Holder(HolderError::Refused { code, message }) => match codes.refused {
            Some(c) => {
                refuse_logged(
                    state,
                    doc,
                    c,
                    format!("the community's VTA refused: {code} {message}"),
                    Some(HolderError::refused_details(&code, &message)),
                )
                .await
            }
            None => app_error_to_reject(
                doc,
                &AppError::Internal(format!("the community's VTA refused: {code} {message}")),
            ),
        },
        // Never `wrongState`: its details name no state the transition starts from.
        Refusal::Moved(s) => app_error_to_reject(
            doc,
            &AppError::Conflict(format!(
                "room `{room_id}` changed while this request was judged (it is now {}); \
                 nothing was changed — send the request again to have it judged against the \
                 room as it is",
                s.as_str()
            )),
        ),
        Refusal::Internal(AppError::NotFound(m)) => refuse(doc, codes.not_found, m, None),
        Refusal::Internal(e) => app_error_to_reject(doc, &e),
    }
}

/// The room's answer to a lifecycle task: `{ room: CommunityRoomV3, ... }`.
async fn lifecycle_body(
    state: &AppState,
    doc: &TrustTask<Value>,
    out: &crate::rooms::community_lifecycle::Outcome,
) -> Result<Value, TrustTaskOutcome> {
    lifecycle_body_at(state, doc, out, 1).await
}

/// [`lifecycle_body`] with the room at `level` ([`community_room_shaped`]).
async fn lifecycle_body_at(
    state: &AppState,
    doc: &TrustTask<Value>,
    out: &crate::rooms::community_lifecycle::Outcome,
    level: u8,
) -> Result<Value, TrustTaskOutcome> {
    let room = out.room.as_ref().expect("a transition answers its room");
    let room_v = community_room_shaped(state, room, level)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let mut body = json!({ "room": room_v });
    if let Some(x) = room.status.ext() {
        body["ext"] = json!({ "org.openvtc": { "lifecycle": x } });
    }
    Ok(body)
}

/// Read the room, refuse a room the community does not own, and take the requester's
/// gesture bound to this document.
async fn lifecycle_gate(
    state: &AppState,
    doc: &TrustTask<Value>,
    actor: &str,
    room_id: &str,
    not_found: &str,
    what: &str,
) -> Result<OwnedRoom, TrustTaskOutcome> {
    let room = owned(state, doc, room_id, not_found).await?;
    bound_step_up(
        state,
        actor,
        doc,
        &format!("{what} the community room “{}”", room.label),
    )
    .await?;
    Ok(room)
}

/// `vtc/rooms/community/archive/0.1`.
async fn handle_archive(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    use crate::rooms::community_lifecycle::{self as lc, Access, RoomState};
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked: archive::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let room_id = checked.room_id.to_string();
    let access_s = serde_json::to_value(checked.access)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let Some(access) = Access::parse(&access_s) else {
        return malformed(
            &doc,
            format!("`access` `{access_s}` is not readOnly or noAccess"),
        );
    };
    let reason = checked.reason.to_string();
    let codes = LifecycleCodes {
        not_found: c::ARCHIVE_NOT_FOUND,
        wrong_state: c::ARCHIVE_WRONG_STATE,
        unavailable: Some(c::ARCHIVE_KEY_HOLDER_UNAVAILABLE),
        refused: Some(c::ARCHIVE_KEY_HOLDER_REFUSED),
    };
    // Refused before the gesture where the answer is already known: a room on its way out,
    // or one already archived this way (item 2 answers it without a change).
    match state.community_rooms.room(&room_id).await {
        Ok(Some(r)) if r.status.state.withdrew_everyone_for_good() => {
            return lifecycle_refusal(
                state,
                &doc,
                &room_id,
                &codes,
                lc::Refusal::WrongState(r.status.state),
            )
            .await;
        }
        Ok(Some(r))
            if r.status.state == RoomState::Archived
                && r.status.access == Some(access)
                && r.status.pending.is_none() =>
        {
            let out = lc::Outcome {
                room: Some(r),
                ..Default::default()
            };
            return match lifecycle_body(state, &doc, &out).await {
                Ok(mut body) => {
                    body["changed"] = json!(false);
                    respond::<archive::Response>(&doc, body)
                }
                Err(reject) => reject,
            };
        }
        _ => {}
    }
    if let Err(reject) = lifecycle_gate(
        state,
        &doc,
        &actor.did,
        &room_id,
        c::ARCHIVE_NOT_FOUND,
        "Archive",
    )
    .await
    {
        return reject;
    }
    let out = match lc::archive(state, &room_id, access, &actor.did, &reason).await {
        Ok(o) => o,
        Err(r) => return lifecycle_refusal(state, &doc, &room_id, &codes, r).await,
    };
    let mut body = match lifecycle_body(state, &doc, &out).await {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    body["changed"] = json!(out.changed);
    if out.withdrawn_offers > 0 {
        body["withdrawnOffers"] = json!(out.withdrawn_offers);
    }
    if let Some((head, at)) = &out.revocation {
        body["revocation"] = head.clone();
        body["revokedAt"] = json!(at);
    }
    respond::<archive::Response>(&doc, body)
}

/// `vtc/rooms/community/unarchive/0.1`.
async fn handle_unarchive(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    use crate::rooms::community_lifecycle::{self as lc, RoomState};
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked: unarchive::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let room_id = checked.room_id.to_string();
    let reason = checked.reason.to_string();
    let codes = LifecycleCodes {
        not_found: c::UNARCHIVE_NOT_FOUND,
        wrong_state: c::UNARCHIVE_WRONG_STATE,
        unavailable: Some(c::UNARCHIVE_KEY_HOLDER_UNAVAILABLE),
        refused: Some(c::UNARCHIVE_KEY_HOLDER_REFUSED),
    };
    match state.community_rooms.room(&room_id).await {
        // An active room is what unarchiving leads to: nothing to change (item 2).
        Ok(Some(r)) if r.status.state == RoomState::Active && r.status.pending.is_none() => {
            let out = lc::Outcome {
                room: Some(r),
                ..Default::default()
            };
            return match lifecycle_body(state, &doc, &out).await {
                Ok(mut body) => {
                    body["changed"] = json!(false);
                    respond::<unarchive::Response>(&doc, body)
                }
                Err(reject) => reject,
            };
        }
        Ok(Some(r)) if r.status.state != RoomState::Archived && r.status.pending.is_none() => {
            return lifecycle_refusal(
                state,
                &doc,
                &room_id,
                &codes,
                lc::Refusal::WrongState(r.status.state),
            )
            .await;
        }
        _ => {}
    }
    if let Err(reject) = lifecycle_gate(
        state,
        &doc,
        &actor.did,
        &room_id,
        c::UNARCHIVE_NOT_FOUND,
        "Unarchive",
    )
    .await
    {
        return reject;
    }
    let out = match lc::unarchive(state, &room_id, &actor.did, &reason).await {
        Ok(o) => o,
        Err(r) => return lifecycle_refusal(state, &doc, &room_id, &codes, r).await,
    };
    let mut body = match lifecycle_body(state, &doc, &out).await {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    body["changed"] = json!(out.changed);
    respond::<unarchive::Response>(&doc, body)
}

/// `vtc/rooms/community/remove` — `0.2` (`ver` 2), and `0.1` (`ver` 1), still served and held
/// to the same guardrails (VTI-APV-025): a removal is scheduled no sooner than the
/// community's stated minimum (`rooms::community_removal`) on one administrator's word.
/// Asking for less is an **expedited removal**: `0.2` holds it for another holder of
/// `vtc.rooms.manage` to agree, or — in single-administrator mode — brings it forward on
/// the requester's bound step-up (item 6); `0.1`, which has no way to say any of that, is
/// refused and pointed at `0.2`.
///
/// The request is judged outside the room lock (the settings, the approvers, the gesture);
/// a room another request moved meanwhile, still removable, is judged again once against
/// the room as it then is — never answered `wrongState`, whose details name no removable
/// state. The first judgement has usually redeemed the requester's operation-bound
/// step-up, so the second nearly always answers a fresh step-up request (the client
/// gestures and resends, as for any step-up); only a request needing no gesture is
/// decided again outright. A second move answers `taskFailed` (reason `conflict`) to
/// resend. Nothing authorizing is spent for a judgement that moved: the waiver is spent
/// under the room lock in `schedule`.
async fn handle_remove_room(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    let mut moved = false;
    let first = remove_room_judged(state, ctx, doc.clone(), ver, &mut moved).await;
    if !moved {
        return first;
    }
    let mut again = false;
    remove_room_judged(state, ctx, doc, ver, &mut again).await
}

/// One judgement of a removal ([`handle_remove_room`]). `moved` is set when the room moved
/// between the judgement and the write, with nothing written.
async fn remove_room_judged(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
    moved: &mut bool,
) -> TrustTaskOutcome {
    use crate::acl::admin_consent::{Act, OneAgreement, Operation, gesture_then_one_agreement};
    use crate::rooms::community::codes as c;
    use crate::rooms::community_lifecycle::{self as lc, RemovalRecord, RoomState};
    use crate::rooms::community_removal as removal_rules;
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let parsed = if ver >= 2 {
        parse_spec_payload::<remove_room_v2::Payload>(&doc).map(|p| {
            (
                p.room_id.to_string(),
                p.reason.to_string(),
                p.grace_days.map(|d| u32::try_from(d).unwrap_or(0)),
            )
        })
    } else {
        parse_spec_payload::<remove_room::Payload>(&doc).map(|p| {
            (
                p.room_id.to_string(),
                p.reason.to_string(),
                p.grace_days.map(|d| u32::try_from(d).unwrap_or(0)),
            )
        })
    };
    let (room_id, reason, grace_days) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let codes = LifecycleCodes {
        not_found: c::REMOVE_ROOM_NOT_FOUND,
        wrong_state: c::REMOVE_ROOM_WRONG_STATE,
        unavailable: Some(c::REMOVE_ROOM_KEY_HOLDER_UNAVAILABLE),
        refused: Some(c::REMOVE_ROOM_KEY_HOLDER_REFUSED),
    };
    let level = if ver >= 2 { 2 } else { 1 };
    if let Err(reject) = owned(state, &doc, &room_id, c::REMOVE_ROOM_NOT_FOUND).await {
        return reject;
    }
    // Item 2: a pending change is finished first, and the request judged against the state
    // the room reached.
    let room = match lc::settle_pending(state, &room_id).await {
        Ok(r) => r,
        Err(r) => return lifecycle_refusal(state, &doc, &room_id, &codes, r).await,
    };
    if !matches!(
        room.status.state,
        RoomState::Archived | RoomState::RemovalScheduled
    ) {
        return lifecycle_refusal(
            state,
            &doc,
            &room_id,
            &codes,
            lc::Refusal::WrongState(room.status.state),
        )
        .await;
    }
    let settings = match removal_rules::load(state).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let judged = lc::Judged::of(&room);
    let now = now();
    // Item 5: a scheduled room keeps its removal — a reschedule never restarts the minimum.
    // A room scheduled before removals were recorded is read as requested when it was
    // scheduled, under the minimum in force now.
    let removal = match (&room.status.state, &room.status.removal) {
        (RoomState::RemovalScheduled, Some(r)) => r.clone(),
        (RoomState::RemovalScheduled, None) => RemovalRecord::new(
            room.status
                .changed_at
                .as_deref()
                .and_then(vti_rooms::clock::parse_rfc3339)
                .unwrap_or(now),
            room.status.changed_by.as_deref().unwrap_or(&actor.did),
            settings.minimum_grace_days,
        ),
        _ => RemovalRecord::new(now, &actor.did, settings.minimum_grace_days),
    };
    let grace = grace_days
        .unwrap_or_else(|| settings.effective_default())
        .min(lc::MAX_REMOVAL_GRACE_DAYS);
    let requested = vti_rooms::clock::add(now, Duration::from_secs(u64::from(grace) * 86_400));
    let minimum_at = removal.minimum_purge_at();
    let executing = crate::admin_actions::executing().is_some();

    if requested >= minimum_at && !executing {
        // Item 5: at or after the minimum, on the requester's authority and gesture alone.
        let what = if requested <= now {
            "Remove now, and delete the content of,"
        } else {
            "Remove"
        };
        if let Err(reject) = lifecycle_gate(
            state,
            &doc,
            &actor.did,
            &room_id,
            c::REMOVE_ROOM_NOT_FOUND,
            what,
        )
        .await
        {
            return reject;
        }
        let out = match lc::schedule(
            state, &room_id, &judged, requested, removal, &actor.did, &reason, None,
        )
        .await
        {
            Ok(o) => o,
            Err(r) => {
                *moved = matches!(r, lc::Refusal::Moved(_));
                return lifecycle_refusal(state, &doc, &room_id, &codes, r).await;
            }
        };
        return removal_scheduled(state, &doc, out, &actor.did, None, level).await;
    }

    // Item 6: an expedited removal.
    let below = || {
        json!({
            "minimumGraceDays": removal.minimum_grace_days,
            "minimumPurgeAt": removal.minimum_purge_at,
        })
    };
    if ver < 2 {
        return app_error_to_reject(
            &doc,
            &AppError::Forbidden(format!(
                "this community's minimum delay before a room's purge is {} day(s) (not before \
                 {}); remove with graceDays {} or more, or ask for an expedited removal with \
                 vtc/rooms/community/remove/0.2 (VTI-APV-025)",
                removal.minimum_grace_days, removal.minimum_purge_at, removal.minimum_grace_days
            )),
        );
    }
    let op = Operation {
        type_uri: &doc.type_uri.to_string(),
        payload: &doc.payload,
    };
    let gate = gesture_then_one_agreement(
        state,
        Act::ExpediteRoomRemoval,
        &actor.did,
        &room_id,
        op,
        &format!(
            "Remove the community room “{}” sooner than the community's {}-day minimum",
            room.label, removal.minimum_grace_days
        ),
        &format!(
            "Purge the community room “{}” ({room_id}) before the community's minimum ({}): \
             {} day(s) from the request",
            room.label, removal.minimum_purge_at, grace
        ),
    )
    .await;
    let gate = match gate {
        Ok(g) => g,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    match gate {
        OneAgreement::StepUpRequired(request) => {
            task_error_to_reject(&doc, &TaskError::step_up(request))
        }
        OneAgreement::NobodyToAgree => refuse(
            &doc,
            c::REMOVE_ROOM_GRACE_BELOW_MINIMUM,
            format!(
                "this community's minimum delay before a room's purge is {} day(s), and no other \
                 administrator holds vtc.rooms.manage to agree to bringing it forward; remove \
                 with graceDays {} or more (counted from the removal's first request), or not \
                 before {} (VTI-APV-025)",
                removal.minimum_grace_days, removal.minimum_grace_days, removal.minimum_purge_at
            ),
            Some(below()),
        ),
        OneAgreement::Ready(grant) => match grant.action_id().map(str::to_string) {
            // Item 7: another administrator agreed, and the approved action runs this
            // document again.
            Some(action_id) => {
                // The approval was for the expedite this removal holds: a removal that holds
                // another (superseded, or cancelled and requested again) is answered as a
                // move, never re-judged. `bring_forward` checks it again under the lock.
                let Some(r) = room
                    .status
                    .removal
                    .clone()
                    .filter(|r| r.expedite_action_id.as_deref() == Some(action_id.as_str()))
                else {
                    return lifecycle_refusal(
                        state,
                        &doc,
                        &room_id,
                        &codes,
                        lc::Refusal::Moved(room.status.state),
                    )
                    .await;
                };
                let purge_at = r
                    .requested_purge_at
                    .as_deref()
                    .and_then(vti_rooms::clock::parse_rfc3339)
                    .unwrap_or(requested);
                let approver =
                    match crate::admin_actions::removal_notices::approver_of(state, &action_id)
                        .await
                    {
                        Ok(a) => a,
                        Err(e) => return app_error_to_reject(&doc, &e),
                    };
                // Who asked for the expedite: the approved action's requester — not the
                // removal's first requester, whom a reschedule keeps on the record.
                let expediter = match crate::admin_actions::executing() {
                    Some(exec) => exec.requester,
                    None => actor.did.clone(),
                };
                let out = match lc::bring_forward(
                    state,
                    &room_id,
                    &action_id,
                    purge_at,
                    "agreement",
                    &expediter,
                    approver.as_deref(),
                    Some(grant),
                )
                .await
                {
                    Ok(o) => o,
                    Err(r) => return lifecycle_refusal(state, &doc, &room_id, &codes, r).await,
                };
                crate::admin_actions::record_effect(state).await;
                removal_scheduled(state, &doc, out, &expediter, Some(&expediter), level).await
            }
            // Single-administrator mode: the requester's bound step-up stands in for the
            // agreement (VTI-APV-022, VTI-APV-025 item 4); spending it audits at `Critical`.
            None => {
                let mut removal = removal;
                // Closed only once the schedule lands: a room that moved changes nothing.
                let superseded = removal.expedite_action_id.take();
                removal.requested_purge_at = None;
                removal.expedited = true;
                removal.expedited_under = Some("singleAdministratorMode".into());
                // The waiver is spent inside `schedule`, under the room lock once the
                // judgement holds, so a room that moved leaves no `Critical` row for an
                // expedite that never happened.
                let out = match lc::schedule(
                    state,
                    &room_id,
                    &judged,
                    requested.max(now),
                    removal,
                    &actor.did,
                    &reason,
                    Some(grant),
                )
                .await
                {
                    Ok(o) => o,
                    Err(r) => {
                        *moved = matches!(r, lc::Refusal::Moved(_));
                        return lifecycle_refusal(state, &doc, &room_id, &codes, r).await;
                    }
                };
                crate::admin_actions::record_effect(state).await;
                if let Some(id) = superseded {
                    let _ = crate::admin_actions::removal_notices::close(
                        state,
                        &id,
                        "replaced: the removal was brought forward in single-administrator mode",
                    )
                    .await;
                }
                if let Some(room) = &out.room {
                    lc::audit_expedited_alone(state, room, &actor.did).await;
                }
                removal_scheduled(state, &doc, out, &actor.did, Some(&actor.did), level).await
            }
        },
        OneAgreement::Hold(ticket) => {
            // Scheduled at the minimum — a room already scheduled keeps its `purgeAt` —
            // and held for one other holder's agreement.
            let purge_at = match (&room.status.state, room.status.purge_at.as_deref()) {
                (RoomState::RemovalScheduled, Some(at)) => {
                    vti_rooms::clock::parse_rfc3339(at).unwrap_or(minimum_at)
                }
                _ => minimum_at,
            };
            let previous = removal.expedite_action_id.clone();
            let requested_at = removal.requested_at.clone();
            let out = match lc::schedule(
                state, &room_id, &judged, purge_at, removal, &actor.did, &reason, None,
            )
            .await
            {
                Ok(o) => o,
                Err(r) => {
                    *moved = matches!(r, lc::Refusal::Moved(_));
                    return lifecycle_refusal(state, &doc, &room_id, &codes, r).await;
                }
            };
            if let Some(id) = previous {
                let _ = crate::admin_actions::removal_notices::close(
                    state,
                    &id,
                    "replaced: a later expedited request for this room's removal",
                )
                .await;
            }
            let action = match ticket.park(state).await {
                Ok(a) => a,
                Err(e) => return app_error_to_reject(&doc, &e),
            };
            let requested_purge_at = rfc3339(requested.max(now));
            let action_id = action.id.clone();
            if let Err(e) = lc::update_removal(state, &room_id, &requested_at, |r| {
                r.expedite_action_id = Some(action_id);
                r.requested_purge_at = Some(requested_purge_at);
            })
            .await
            {
                return app_error_to_reject(&doc, &e);
            }
            // Item 8: a removal scheduled — here at the minimum, with the expedite held —
            // is told to every other eligible party, who may cancel it.
            tell_of_removal(
                state,
                &doc,
                &room_id,
                out.previous_removal.as_ref(),
                &actor.did,
            )
            .await;
            app_error_to_reject(
                &doc,
                &crate::admin_actions::parked_error(state, &action).await,
            )
        }
    }
}

/// Tell every other eligible party of the removal `room_id` is now scheduled under (item 8),
/// revising its last notice — or `previous`'s, the removal it replaced — and record the new
/// notice on the removal. Best effort: nothing to tell once the purge has begun.
async fn tell_of_removal(
    state: &AppState,
    doc: &TrustTask<Value>,
    room_id: &str,
    previous: Option<&crate::rooms::community_lifecycle::RemovalRecord>,
    requester: &str,
) {
    use crate::rooms::community_removal as removal_rules;
    let room = match state.community_rooms.room(room_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(room = %room_id, error = %e, "could not read a room to tell of its removal");
            return;
        }
    };
    if room.status.state.purged_or_purging() {
        return;
    }
    let Some(r) = room.status.removal.clone() else {
        return;
    };
    let previous = r
        .notice_action_id
        .clone()
        .or_else(|| previous.and_then(|p| p.notice_action_id.clone()));
    let summary = removal_rules::removal_summary(&room.label, room_id, &room.status);
    if let Some(id) = removal_rules::tell(
        state,
        &doc.type_uri.to_string(),
        &doc.payload,
        requester,
        room_id,
        summary,
        previous.as_deref(),
    )
    .await
    {
        let _ = crate::rooms::community_lifecycle::update_removal(
            state,
            room_id,
            &r.requested_at,
            |x| x.notice_action_id = Some(id),
        )
        .await;
    }
}

/// A removal request that took effect: tell the other administrators (item 8), close what
/// a purge begun leaves nothing to agree to (item 9), and answer the room.
///
/// `requester` made this request; `expediter` is set when it brought the removal forward
/// (it may not be who first requested the removal, whom a reschedule keeps on the record).
async fn removal_scheduled(
    state: &AppState,
    doc: &TrustTask<Value>,
    out: crate::rooms::community_lifecycle::Outcome,
    requester: &str,
    expediter: Option<&str>,
    level: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community_removal as removal_rules;
    let Some(room) = out.room.clone() else {
        return app_error_to_reject(
            doc,
            &AppError::Internal("a removal answers its room".into()),
        );
    };
    let room_id = room.room_id.clone();
    if room.status.state.purged_or_purging() {
        if let Err(e) = removal_rules::settle_purging(state, &room_id).await {
            tracing::warn!(room = %room_id, error = %e, "could not close a purged room's removal items");
        }
        // VTI-APV-025: an expedited removal is reported to every other administrator —
        // and one whose purge began at once leaves no scheduled removal to tell of.
        if let (Some(r), Some(expediter)) = (room.status.removal.as_ref(), expediter) {
            let summary =
                removal_rules::expedited_purge_summary(&room.label, &room_id, r, expediter);
            removal_rules::tell(
                state,
                &doc.type_uri.to_string(),
                &doc.payload,
                expediter,
                &room_id,
                summary,
                None,
            )
            .await;
        }
    } else {
        tell_of_removal(
            state,
            doc,
            &room_id,
            out.previous_removal.as_ref(),
            requester,
        )
        .await;
    }
    let room = match state.community_rooms.room(&room_id).await {
        Ok(Some(r)) => r,
        Ok(None) => room,
        Err(e) => return app_error_to_reject(doc, &e),
    };
    let out = crate::rooms::community_lifecycle::Outcome {
        room: Some(room),
        ..out
    };
    let mut body = match lifecycle_body_at(state, doc, &out, level).await {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    if let Some((head, at)) = &out.revocation {
        body["revocation"] = head.clone();
        body["revokedAt"] = json!(at);
    }
    if level >= 2 {
        respond::<remove_room_v2::Response>(doc, body)
    } else {
        respond::<remove_room::Response>(doc, body)
    }
}

/// `vtc/rooms/community/removal/cancel` — `0.2` (`ver` 2) and `0.1`: any holder of
/// `vtc.rooms.manage` calls a scheduled removal off, and the room stays archived with
/// `noAccess`. The removal's held expedited request and notice are closed `invalidated`,
/// and the other administrators told.
async fn handle_removal_cancel(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    ver: u8,
) -> TrustTaskOutcome {
    use crate::rooms::community::codes as c;
    use crate::rooms::community_lifecycle::{self as lc, RoomState};
    use crate::rooms::community_removal as removal_rules;
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let parsed = if ver >= 2 {
        parse_spec_payload::<removal_cancel_v2::Payload>(&doc)
            .map(|p| (p.room_id.to_string(), p.reason.to_string()))
    } else {
        parse_spec_payload::<removal_cancel::Payload>(&doc)
            .map(|p| (p.room_id.to_string(), p.reason.to_string()))
    };
    let (room_id, reason) = match parsed {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let codes = LifecycleCodes {
        not_found: c::REMOVAL_CANCEL_NOT_FOUND,
        wrong_state: c::REMOVAL_CANCEL_WRONG_STATE,
        unavailable: None,
        refused: None,
    };
    if let Ok(Some(r)) = state.community_rooms.room(&room_id).await
        && r.status.state != RoomState::RemovalScheduled
    {
        return lifecycle_refusal(
            state,
            &doc,
            &room_id,
            &codes,
            lc::Refusal::WrongState(r.status.state),
        )
        .await;
    }
    // No gesture: stopping a mistaken removal is never harder than making it.
    if let Err(reject) = owned(state, &doc, &room_id, c::REMOVAL_CANCEL_NOT_FOUND).await {
        return reject;
    }
    let out = match lc::cancel_removal(state, &room_id, &actor.did, &reason).await {
        Ok(o) => o,
        Err(r) => return lifecycle_refusal(state, &doc, &room_id, &codes, r).await,
    };
    if let Some(previous) = &out.previous_removal {
        removal_rules::close_items(
            state,
            previous,
            "invalidated: the removal was cancelled, and the room stays archived",
        )
        .await;
    }
    if let Some(room) = &out.room {
        let summary = format!(
            "The removal of the community room “{}” ({room_id}) was cancelled by {}: it stays \
             archived with noAccess, and nothing of it is purged.",
            room.label, actor.did
        );
        removal_rules::tell(
            state,
            &doc.type_uri.to_string(),
            &doc.payload,
            &actor.did,
            &room_id,
            summary,
            None,
        )
        .await;
    }
    let level = if ver >= 2 { 2 } else { 1 };
    match lifecycle_body_at(state, &doc, &out, level).await {
        Ok(body) if ver >= 2 => respond::<removal_cancel_v2::Response>(&doc, body),
        Ok(body) => respond::<removal_cancel::Response>(&doc, body),
        Err(reject) => reject,
    }
}

/// `vtc/rooms/community/removal/settings/show/0.1`: the community's room-removal settings,
/// to any holder of `vtc.rooms.manage`, with a pending lowering that has come due applied
/// first.
async fn handle_settings_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        return reject;
    }
    if let Err(reject) = parse_spec_payload::<settings_show::Payload>(&doc) {
        return reject;
    }
    let settings = match crate::rooms::community_removal::load(state).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let mut body = json!({ "settings": settings.wire() });
    if crate::acl::admin_consent::single_admin_mode(state).await {
        body["singleAdministratorMode"] = json!(true);
    }
    respond::<settings_show::Response>(&doc, body)
}

/// `vtc/rooms/community/removal/settings/update/0.1`: a holder of `vtc.rooms.manage` over
/// every room changes the community's room-removal settings (VTI-APV-025). A raise takes
/// effect at once on the requester's bound step-up; a lowering of the minimum takes another
/// such holder's agreement (threshold one) — or, in single-administrator mode, the bound
/// step-up, audited at `Critical` — and, with nobody else to agree, waits out the minimum
/// it replaces as `pendingMinimum`. Never moves a removal already scheduled.
async fn handle_settings_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::acl::admin_consent::{Act, OneAgreement, Operation, gesture_then_one_agreement};
    use crate::rooms::community::codes as c;
    use crate::rooms::community_removal::{self as removal_rules, SUBJECT, Takes};
    let actor = match capable_signer(state, ctx, &doc, Capability::RoomsManage, None).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let checked: settings_update::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let minimum = u32::try_from(checked.minimum_grace_days).unwrap_or(u32::MAX);
    let default = u32::try_from(checked.default_grace_days).unwrap_or(u32::MAX);
    let reason = checked.reason.to_string();
    if default < minimum {
        return refuse(
            &doc,
            c::SETTINGS_DEFAULT_BELOW_MINIMUM,
            format!(
                "the default grace period ({default} day(s)) is below the minimum asked for \
                 ({minimum} day(s)); the default must be at least the minimum"
            ),
            Some(json!({ "minimumGraceDays": minimum })),
        );
    }
    let current = match removal_rules::load(state).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let executing = crate::admin_actions::executing().is_some();
    let lowering = minimum < current.minimum_grace_days;
    let what = format!(
        "Set the community's room-removal minimum to {minimum} day(s) and its default to \
         {default} day(s)"
    );
    let how = if !lowering && !executing {
        if let Err(reject) = bound_step_up(state, &actor.did, &doc, &what).await {
            return reject;
        }
        (
            Takes::Now,
            "a raise, or no change to the minimum, on the requester's step-up".into(),
            None,
        )
    } else {
        let op = Operation {
            type_uri: &doc.type_uri.to_string(),
            payload: &doc.payload,
        };
        let gate = match gesture_then_one_agreement(
            state,
            Act::LowerRoomRemovalMinimum,
            &actor.did,
            SUBJECT,
            op,
            &what,
            &format!(
                "Lower the community's room-removal minimum from {} to {minimum} day(s)",
                current.minimum_grace_days
            ),
        )
        .await
        {
            Ok(g) => g,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        match gate {
            OneAgreement::StepUpRequired(request) => {
                return task_error_to_reject(&doc, &TaskError::step_up(request));
            }
            OneAgreement::Hold(ticket) => {
                return match ticket.park(state).await {
                    Ok(action) => app_error_to_reject(
                        &doc,
                        &crate::admin_actions::parked_error(state, &action).await,
                    ),
                    Err(e) => app_error_to_reject(&doc, &e),
                };
            }
            OneAgreement::NobodyToAgree => {
                if let Err(reject) = bound_step_up(state, &actor.did, &doc, &what).await {
                    return reject;
                }
                (
                    Takes::Later,
                    "a lowering nobody else could agree to: in force once the minimum it \
                     replaces has run (VTI-APV-025)"
                        .into(),
                    None,
                )
            }
            OneAgreement::Ready(grant) => {
                let note = match grant.action_id() {
                    Some(id) => format!("a lowering agreed to by another administrator ({id})"),
                    None => "a lowering in single-administrator mode: the requester's bound \
                             step-up stood in for another administrator's agreement \
                             (VTI-APV-022, VTI-APV-025)"
                        .into(),
                };
                (Takes::Now, note, Some(grant))
            }
        }
    };
    let (takes, note, grant) = how;
    let requester = match crate::admin_actions::executing() {
        Some(exec) => exec.requester,
        None => actor.did.clone(),
    };
    // The grant is spent inside `write`, under the settings lock and only once the minimum
    // it was judged against still holds: a conflict leaves the agreement unspent.
    let (before, after) = match removal_rules::write(
        state,
        &requester,
        current.minimum_grace_days,
        minimum,
        default,
        takes,
        &reason,
        note,
        grant,
    )
    .await
    {
        Ok(x) => x,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    crate::admin_actions::record_effect(state).await;
    if before != after {
        let single = crate::acl::admin_consent::single_admin_mode(state).await;
        let summary = format!(
            "The community's room-removal settings changed from a minimum of {} and a default of \
             {} day(s) to a minimum of {} and a default of {} day(s){}{}.",
            before.minimum_grace_days,
            before.default_grace_days,
            after.minimum_grace_days,
            after.default_grace_days,
            after
                .pending_minimum
                .as_ref()
                .map(|p| format!(
                    "; a minimum of {} day(s) takes effect at {}",
                    p.minimum_grace_days, p.effective_at
                ))
                .unwrap_or_default(),
            if single {
                " (single-administrator mode)"
            } else {
                ""
            }
        );
        let recipients = removal_rules::others(state, Act::RoomRemovalNotice, &requester, SUBJECT)
            .await
            .unwrap_or_default();
        if let Err(e) = crate::admin_actions::removal_notices::raise(
            state,
            crate::admin_actions::removal_notices::Notice {
                op: Operation {
                    type_uri: &doc.type_uri.to_string(),
                    payload: &doc.payload,
                },
                requester: &requester,
                subject: SUBJECT,
                summary,
                recipients,
            },
        )
        .await
        {
            tracing::warn!(error = %e, "could not tell the other administrators of the room-removal settings");
        }
    }
    respond::<settings_update::Response>(&doc, json!({ "settings": after.wire() }))
}
