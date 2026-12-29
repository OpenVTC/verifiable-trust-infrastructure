//! The community's stated rules for removing a room it owns (**VTI-APV-025**,
//! `vtc/rooms/community/removal/settings/{show,update}/0.1`), and the action-list items a
//! removal raises (`vtc/rooms/community/remove/0.2` items 6 – 9).
//!
//! # The settings
//!
//! `minimumGraceDays` is the least delay between a removal's request and its purge; a
//! removal asking for less is **expedited**, and takes another holder of
//! `vtc.rooms.manage`'s agreement — or, in single-administrator mode, the requester's
//! bound step-up. `0` states no minimum: any administrator may purge at once (retire,
//! then delete), for content that must not stay. `defaultGraceDays` is what a removal
//! naming none is given.
//!
//! They are the community's record, kept in the `community_rooms` keyspace (backed up),
//! never runtime configuration: `config/patch` must not be a way round the rule that a
//! lowered minimum takes another party's agreement or waits out the minimum it replaces.
//! Until an administrator states them, `[rooms.community] removal_minimum_grace_days`
//! (default 7) and `removal_grace_days` (default 30) are the initial ones — so a restore
//! of a backup taken before they were stated reads the host's defaults again.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vtc_audit::{AuditEvent, CommunityRoomChangedData, FieldChange};
use vti_common::error::AppError;

use super::community_lifecycle::{self as lc, MAX_REMOVAL_GRACE_DAYS, RemovalRecord};
use crate::acl::admin_consent::{Act, approvers_for};
use crate::admin_actions::removal_notices::{self, Notice};
use crate::server::AppState;

/// The subject the settings' actions name (`rooms.community.removal.settings`).
pub const SUBJECT: &str = "rooms.community.removal";

/// The settings' record in the `community_rooms` keyspace.
const KEY: &str = "removal-settings";

/// Serialises every read-modify-write of the settings, so a pending lowering taking
/// effect is recorded, and audited, once.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `RemovalSettings` (`vtc/_shared/0.9`), as stored and answered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Settings {
    pub minimum_grace_days: u32,
    pub default_grace_days: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_minimum: Option<PendingMinimum>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
}

/// `PendingMinimum`: a lowering made without agreement, in force from `effectiveAt`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PendingMinimum {
    pub minimum_grace_days: u32,
    pub effective_at: String,
    pub requested_by: String,
}

impl Settings {
    /// The grace period a removal naming none is given: the default, never below the
    /// minimum in force (while a lowering is pending, the stored default may be).
    pub fn effective_default(&self) -> u32 {
        self.default_grace_days.max(self.minimum_grace_days)
    }

    pub fn wire(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }
}

fn days(n: u32) -> Duration {
    Duration::from_secs(u64::from(n) * 86_400)
}

/// The community's initial settings, from host configuration.
pub async fn initial(state: &AppState) -> Settings {
    let config = state.config.read().await;
    let (minimum, default) = match config.rooms.community.as_ref() {
        Some(c) => (c.removal_minimum_grace_days(), c.removal_grace_days()),
        None => (
            lc::DEFAULT_REMOVAL_MINIMUM_GRACE_DAYS,
            lc::DEFAULT_REMOVAL_GRACE_DAYS,
        ),
    };
    Settings {
        minimum_grace_days: minimum,
        default_grace_days: default.max(minimum),
        pending_minimum: None,
        updated_at: None,
        updated_by: None,
    }
}

async fn stored(state: &AppState) -> Result<Option<Settings>, AppError> {
    state.community_rooms.keyspace().get(KEY).await
}

async fn put(state: &AppState, s: &Settings) -> Result<(), AppError> {
    state.community_rooms.keyspace().insert(KEY, s).await?;
    super::community::changed();
    Ok(())
}

/// The settings in force now. A pending lowering whose `effectiveAt` has passed takes
/// effect here — recorded, and audited, once.
pub async fn load(state: &AppState) -> Result<Settings, AppError> {
    let _guard = LOCK.lock().await;
    load_locked(state).await
}

async fn load_locked(state: &AppState) -> Result<Settings, AppError> {
    let Some(mut s) = stored(state).await? else {
        return Ok(initial(state).await);
    };
    let due = s.pending_minimum.as_ref().is_some_and(|p| {
        vti_rooms::clock::parse_rfc3339(&p.effective_at)
            .is_some_and(|at: SystemTime| at <= vti_rooms::clock::now())
    });
    if due && let Some(p) = s.pending_minimum.take() {
        let before = s.clone();
        s.minimum_grace_days = p.minimum_grace_days;
        s.updated_at = Some(p.effective_at.clone());
        s.updated_by = Some(p.requested_by.clone());
        put(state, &s).await?;
        audit(
            state,
            &p.requested_by,
            "removalSettingsChanged",
            &before,
            &s,
            None,
            format!(
                "the lowered minimum requested by {} took effect at {}, once the minimum it \
                 replaced had run (VTI-APV-025)",
                p.requested_by, p.effective_at
            ),
        )
        .await;
    }
    Ok(s)
}

/// How a settings change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    /// At once: a raise, or a lowering agreed to (or waived in single-administrator mode).
    Now,
    /// A lowering nobody else could agree to: recorded as `pendingMinimum`, in force once
    /// the minimum it replaces has run from now. The default is stored at once.
    Later,
}

/// Change the settings to `minimum` / `default` as `actor` asked, `how` it takes effect.
/// Answers the settings before and after. Never moves a removal already scheduled.
///
/// `judged_minimum` is the minimum in force when the request was judged — whether it
/// lowers the minimum, and so what agreement it needed — outside [`LOCK`]. A minimum that
/// moved since (a raise, or a lowering that took effect) is refused as a conflict with
/// nothing written: otherwise a request judged a raise or no change, stale after a
/// concurrent raise, would lower the minimum with nobody's agreement (VTI-APV-025).
///
/// `grant` — another administrator's agreement, or the consent waived in
/// single-administrator mode — is spent under [`LOCK`] only once that check passes and
/// before anything is written, so a conflict leaves it unspent (the gate redeemed the
/// gesture; spending is the record, not the guard against a second use).
#[allow(clippy::too_many_arguments)]
pub async fn write(
    state: &AppState,
    actor: &str,
    judged_minimum: u32,
    minimum: u32,
    default: u32,
    how: Takes,
    reason: &str,
    note: String,
    grant: Option<crate::acl::admin_consent::ReadyGrant>,
) -> Result<(Settings, Settings), AppError> {
    let _guard = LOCK.lock().await;
    let before = load_locked(state).await?;
    if before.minimum_grace_days != judged_minimum {
        return Err(AppError::Conflict(format!(
            "the community's room-removal minimum changed from {judged_minimum} to {} day(s) \
             while this request was judged; nothing was changed — send it again to have it \
             judged against the minimum in force (VTI-APV-025)",
            before.minimum_grace_days
        )));
    }
    if let Some(grant) = grant {
        grant.spend(state).await?;
    }
    let now = vti_rooms::clock::now();
    let at = vti_rooms::clock::rfc3339_secs(now);
    let mut after = before.clone();
    after.default_grace_days = default.min(MAX_REMOVAL_GRACE_DAYS);
    match how {
        Takes::Now => {
            after.minimum_grace_days = minimum.min(MAX_REMOVAL_GRACE_DAYS);
            after.pending_minimum = None;
        }
        Takes::Later => {
            after.pending_minimum = Some(PendingMinimum {
                minimum_grace_days: minimum.min(MAX_REMOVAL_GRACE_DAYS),
                effective_at: vti_rooms::clock::rfc3339_secs(vti_rooms::clock::add(
                    now,
                    days(before.minimum_grace_days),
                )),
                requested_by: actor.to_string(),
            });
        }
    }
    after.updated_at = Some(at);
    after.updated_by = Some(actor.to_string());
    put(state, &after).await?;
    let event = if how == Takes::Later {
        "removalSettingsRequested"
    } else {
        "removalSettingsChanged"
    };
    audit(state, actor, event, &before, &after, Some(reason), note).await;
    Ok((before, after))
}

async fn audit(
    state: &AppState,
    actor: &str,
    event: &str,
    before: &Settings,
    after: &Settings,
    reason: Option<&str>,
    note: String,
) {
    let Some(writer) = state.audit_writer.as_ref() else {
        return;
    };
    let mut details = Vec::new();
    for (field, old, new) in [
        (
            "minimumGraceDays",
            before.minimum_grace_days,
            after.minimum_grace_days,
        ),
        (
            "defaultGraceDays",
            before.default_grace_days,
            after.default_grace_days,
        ),
    ] {
        if old != new {
            details.push(FieldChange {
                field: field.into(),
                old: Some(json!(old)),
                new: Some(json!(new)),
            });
        }
    }
    if before.pending_minimum != after.pending_minimum {
        details.push(FieldChange {
            field: "pendingMinimum".into(),
            old: before
                .pending_minimum
                .as_ref()
                .map(|p| serde_json::to_value(p).unwrap_or(Value::Null)),
            new: after
                .pending_minimum
                .as_ref()
                .map(|p| serde_json::to_value(p).unwrap_or(Value::Null)),
        });
    }
    let data = CommunityRoomChangedData {
        event: event.to_string(),
        // Every room the community owns.
        room_id: "*".into(),
        visibility: String::new(),
        member: None,
        actions: Vec::new(),
        epoch: None,
        note: Some(note),
        reason: reason.map(str::to_string),
        details,
    };
    if let Err(e) = writer
        .write(actor, None, AuditEvent::CommunityRoomChanged(data))
        .await
    {
        tracing::warn!(error = %e, "could not audit a change to the room-removal settings");
    }
}

// ─── the removal's items ─────────────────────────────────────────────────

/// What an expedited removal's approver agrees to (`remove/0.2` item 7): the room's state
/// and the removal it would bring forward — who asked for it, and when. Neither a
/// reschedule within the minimum nor the action and notice ids the community records
/// move it.
pub async fn expedite_pin(state: &AppState, room_id: &str) -> Result<Value, AppError> {
    let room = state.community_rooms.room(room_id).await?;
    Ok(json!(room.map(|r| json!({
        "state": r.status.state.as_str(),
        "requestedAt": r.status.removal.as_ref().map(|x| x.requested_at.clone()),
        "requestedBy": r.status.removal.as_ref().map(|x| x.requested_by.clone()),
    }))))
}

/// Every other party eligible to request a removal of `subject` (every live, unsuspended
/// holder of `vtc.rooms.manage` but `requester`): those told of it, any of whom may stop
/// it, and from whom an expedited removal's agreement comes (VTI-APV-025 items 1, 3).
pub async fn others(
    state: &AppState,
    act: Act,
    requester: &str,
    subject: &str,
) -> Result<Vec<String>, AppError> {
    approvers_for(
        state,
        act,
        &[],
        requester,
        subject,
        crate::auth::session::now_epoch(),
    )
    .await
}

/// Tell every other holder of `vtc.rooms.manage` of a removal request that took effect,
/// with an acknowledge item naming its task and payload (`remove/0.2` item 8,
/// `removal/cancel/0.2`), closing `previous` — the notice it revises — `invalidated`.
/// Answers the new notice's id, or `None` when there is nobody to tell.
pub async fn tell(
    state: &AppState,
    type_uri: &str,
    payload: &Value,
    requester: &str,
    room_id: &str,
    summary: String,
    previous: Option<&str>,
) -> Option<String> {
    if let Some(id) = previous
        && let Err(e) = removal_notices::close(
            state,
            id,
            "revised: a later request changed the removal, and a new notice says so",
        )
        .await
    {
        tracing::warn!(action = %id, error = %e, "could not close a revised removal notice");
    }
    let recipients = match others(state, Act::RoomRemovalNotice, requester, room_id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(room = %room_id, error = %e, "could not read who to tell of a room's removal");
            return None;
        }
    };
    match removal_notices::raise(
        state,
        Notice {
            op: crate::acl::admin_consent::Operation { type_uri, payload },
            requester,
            subject: room_id,
            summary,
            recipients,
        },
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!(room = %room_id, error = %e, "could not tell the other administrators of a room's removal");
            None
        }
    }
}

/// Close the open items a removal raised — its held expedited request and its notice —
/// `invalidated`, saying `why`. Best effort: an item left open is closed by the
/// lifecycle worker's next pass ([`settle_purging`]) or settles by itself.
pub async fn close_items(state: &AppState, removal: &RemovalRecord, why: &str) {
    for id in [&removal.expedite_action_id, &removal.notice_action_id]
        .into_iter()
        .flatten()
    {
        if let Err(e) = removal_notices::close(state, id, why).await {
            tracing::warn!(action = %id, error = %e, "could not close a room removal's item");
        }
    }
}

/// `remove/0.2` item 9: once a room's purge has begun, its held expedited request and its
/// notice are closed as no longer needed, and forgotten on the removal. Run by the
/// lifecycle worker, and after a transition that began the purge.
pub async fn settle_purging(state: &AppState, room_id: &str) -> Result<(), AppError> {
    let Some(room) = state.community_rooms.room(room_id).await? else {
        return Ok(());
    };
    if !room.status.state.purged_or_purging() {
        return Ok(());
    }
    let Some(removal) = room.status.removal.clone() else {
        return Ok(());
    };
    if removal.expedite_action_id.is_none() && removal.notice_action_id.is_none() {
        return Ok(());
    }
    close_items(
        state,
        &removal,
        "no longer needed: the room's purge has begun, and nothing is left to agree to or \
         cancel",
    )
    .await;
    lc::update_removal(state, room_id, &removal.requested_at, |r| {
        r.expedite_action_id = None;
        r.notice_action_id = None;
    })
    .await?;
    Ok(())
}

/// The summary a removal's items carry: what will be destroyed, and when.
pub fn removal_summary(room_label: &str, room_id: &str, status: &lc::OwnerStatus) -> String {
    let removal = status.removal.as_ref();
    format!(
        "The community room “{room_label}” ({room_id}) is {}{}{}. When it purges, its content \
         is destroyed and its identity retired; until then any administrator holding \
         vtc.rooms.manage may cancel it.",
        status.state.as_str(),
        status
            .purge_at
            .as_deref()
            .map(|at| format!(", purge at {at}"))
            .unwrap_or_default(),
        removal
            .map(|r| format!(
                "; requested at {} by {}, minimum {} day(s) (not before {}){}",
                r.requested_at,
                r.requested_by,
                r.minimum_grace_days,
                r.minimum_purge_at,
                match (
                    r.expedited_under.as_deref(),
                    r.requested_purge_at.as_deref()
                ) {
                    (Some("agreement"), _) =>
                        ", expedited on another administrator's agreement".to_string(),
                    (Some(_), _) => ", expedited in single-administrator mode".to_string(),
                    (None, Some(at)) => format!(
                        "; a purge at {at}, sooner than the minimum, awaits another \
                         administrator's agreement"
                    ),
                    (None, None) => String::new(),
                }
            ))
            .unwrap_or_default(),
    )
}

/// The summary of the report an expedited purge begun makes to the other administrators
/// (VTI-APV-025): there is nothing left to cancel. `expediter` asked for the expedite; the
/// removal itself may have been requested earlier by someone else.
pub fn expedited_purge_summary(
    room_label: &str,
    room_id: &str,
    removal: &RemovalRecord,
    expediter: &str,
) -> String {
    format!(
        "An expedited purge of the community room “{room_label}” ({room_id}) began at {}: \
         {expediter} brought it forward, sooner than the community's minimum of {} day(s), \
         {}. The removal was first requested at {} by {}. Its content is being destroyed and \
         its identity retired; it can no longer be cancelled.",
        vti_rooms::clock::rfc3339_secs(vti_rooms::clock::now()),
        removal.minimum_grace_days,
        match removal.expedited_under.as_deref() {
            Some("agreement") => "on another administrator's agreement",
            _ => "in single-administrator mode, on their bound step-up",
        },
        removal.requested_at,
        removal.requested_by,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::admin_consent::ReadyGrant;
    use crate::rooms::community_lifecycle::tests::{audited_vtc, waivers_audited};

    /// A settings change refused as a conflict leaves the agreement (here a waiver)
    /// unspent: no `consentWaived` row; the same grant on a current judgement is spent
    /// with the write (VTI-APV-025, VTI-APV-022).
    #[tokio::test]
    async fn a_settings_conflict_leaves_the_grant_unspent() {
        let vtc = audited_vtc().await;
        let state = &vtc.state;
        let waived =
            || ReadyGrant::waived_for_test(Act::LowerRoomRemovalMinimum, "did:key:z6MkA", SUBJECT);
        write(
            state,
            "did:key:z6MkA",
            7,
            14,
            30,
            Takes::Now,
            "r",
            "raise".into(),
            None,
        )
        .await
        .unwrap();
        let stale = write(
            state,
            "did:key:z6MkA",
            7,
            3,
            30,
            Takes::Now,
            "r",
            "lower".into(),
            Some(waived()),
        )
        .await;
        assert!(matches!(stale, Err(AppError::Conflict(_))), "{stale:?}");
        assert_eq!(waivers_audited(state).await, 0);
        assert_eq!(load(state).await.unwrap().minimum_grace_days, 14);

        let (_, after) = write(
            state,
            "did:key:z6MkA",
            14,
            3,
            30,
            Takes::Now,
            "r",
            "lower".into(),
            Some(waived()),
        )
        .await
        .unwrap();
        assert_eq!(after.minimum_grace_days, 3);
        assert_eq!(waivers_audited(state).await, 1);
    }
}
