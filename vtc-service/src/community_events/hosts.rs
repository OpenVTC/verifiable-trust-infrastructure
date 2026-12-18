//! Who hosts an event by appointment: `vtc.events.manage` qualified `event:<eventId>`, a
//! resource grant on the host's access-control entry (`vtc/events/hosts/{appoint,remove}`,
//! VTI-EVT-070 – 074), beside their role and never inside its ceiling, so a member with no
//! administrative role may hold it.
//!
//! The grant, its review when its granter departs or no longer covers it
//! (`acl.grants.review`, `eventGrants`), and its withdrawal are
//! [`crate::acl::appointment`]'s, shared with group managers and board facilitators.
//!
//! A meeting's chair and secretary (`vtc.events.chair` / `vtc.events.secretary` at the
//! event, VTI-EVT-257) are appointed by its hosts and recorded the same way; their reviews
//! travel in the same `eventGrants` list, each item naming its `role`.

use crate::clock;
use serde::{Deserialize, Serialize};
use tracing::warn;
use vti_common::error::AppError;

use crate::acl::appointment::{self, Held, Kind};
use crate::server::AppState;

const KIND: Kind = Kind::EventHost;

/// One grant under a granter's review, as the action item lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewItem {
    pub subject: String,
    pub event_id: String,
    /// `chair` or `secretary` for a meeting's role (VTI-EVT-257); absent for a host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

impl ReviewItem {
    fn kind(&self) -> Kind {
        match self.role.as_deref() {
            Some("chair") => Kind::MeetingChair,
            Some("secretary") => Kind::MeetingSecretary,
            _ => KIND,
        }
    }
}

/// Every kind of appointment this module reviews: hosts, then a meeting's roles.
const KINDS: [Kind; 3] = [KIND, Kind::MeetingChair, Kind::MeetingSecretary];

fn role_of(kind: Kind) -> Option<String> {
    match kind {
        Kind::MeetingChair => Some("chair".into()),
        Kind::MeetingSecretary => Some("secretary".into()),
        _ => None,
    }
}

/// The items of `kind`, as the shared appointment code takes them.
fn held(items: &[ReviewItem], kind: Kind) -> Vec<Held> {
    items
        .iter()
        .filter(|i| i.kind() == kind)
        .map(|i| Held {
            subject: i.subject.clone(),
            id: i.event_id.clone(),
        })
        .collect()
}

/// Write `subject`'s appointment to host `event_id`, delegated by `granter`. The caller has
/// checked the granter covers it (VTI-EVT-071).
///
/// # Errors
/// A store failure, or no access-control entry for `subject`.
pub async fn appoint(
    state: &AppState,
    granter: &str,
    subject: &str,
    event_id: &str,
) -> Result<(), AppError> {
    appointment::appoint(state, KIND, granter, subject, event_id, None).await
}

/// Appoint every live host of `from` to host `to` as well, each delegated by the granter of
/// their appointment to `from`: a series' continuation is hosted as the series was
/// (VTI-EVT-197). Returns the DIDs appointed.
///
/// # Errors
/// A store failure.
pub async fn carry(state: &AppState, from: &str, to: &str) -> Result<Vec<String>, AppError> {
    let mut carried = Vec::new();
    for a in appointment::holders(state, KIND, from).await? {
        appointment::appoint(state, KIND, &a.granter, &a.subject, to, None).await?;
        carried.push(a.subject);
    }
    Ok(carried)
}

/// Remove `subject`'s appointment to host `event_id`. `false`: they held none.
///
/// # Errors
/// A store failure.
pub async fn withdraw(state: &AppState, subject: &str, event_id: &str) -> Result<bool, AppError> {
    appointment::withdraw(state, KIND, subject, event_id).await
}

/// Remove every appointment to host `event_id`, as deleting a draft does.
///
/// # Errors
/// A store failure.
pub async fn withdraw_all(state: &AppState, event_id: &str) -> Result<usize, AppError> {
    appointment::withdraw_all(state, KIND, event_id).await
}

/// The entries appointed to host `event_id`, sorted. Holders of `vtc.events.manage` for the
/// whole community or the calendar's group run the event without being listed. A booking's
/// hosts are its page's owner and the hosts it books, by no appointment (VTI-BKG-050, 067).
///
/// # Errors
/// A store failure.
pub async fn entries(state: &AppState, event_id: &str) -> Result<Vec<String>, AppError> {
    if let Some(ev) = super::get_event(&state.events_ks, event_id).await?
        && ev.is_booking()
    {
        let mut out = vec![ev.created_by];
        out.extend(ev.booking_hosts);
        out.sort();
        out.dedup();
        return Ok(out);
    }
    appointment::holder_entries(state, KIND, event_id).await
}

/// One pass over every event host's appointment, and every meeting chair's and secretary's
/// ([`appointment::sweep`]): one review item per granter who departed or no longer covers what
/// they granted, and the appointments withdrawn at its deadline (VTI-EVT-074, VTI-EVT-257).
/// Returns the grants withdrawn.
///
/// # Errors
/// A store failure.
pub async fn sweep(state: &AppState) -> Result<usize, AppError> {
    let mut raised: std::collections::BTreeMap<String, Vec<ReviewItem>> =
        std::collections::BTreeMap::new();
    let mut withdrawn = 0;
    let mut deadline = None;
    for kind in KINDS {
        let swept = appointment::sweep(state, kind).await?;
        withdrawn += swept.withdrawn.len();
        deadline = Some(swept.deadline);
        for (granter, items) in swept.raised {
            raised
                .entry(granter)
                .or_default()
                .extend(items.into_iter().map(|h| ReviewItem {
                    subject: h.subject,
                    event_id: h.id,
                    role: role_of(kind),
                }));
        }
    }
    let deadline = deadline.map_or(0, |d| clock::unix_secs(d).max(0) as u64);
    for (granter, items) in raised {
        warn!(
            granter,
            grants = items.len(),
            "event host and meeting role appointments are under review, and withdrawn unless \
             re-affirmed (VTI-ACL-071)"
        );
        if let Err(e) =
            crate::admin_actions::raise_event_grants_review(state, &granter, &items, deadline).await
        {
            warn!(granter, error = %e, "the event grants review could not be raised; the sweep still withdraws at the deadline");
        }
    }
    Ok(withdrawn)
}

/// Re-affirm each listed appointment still under `granter`'s review under the first approver
/// whose own entry covers it, who becomes its granter.
///
/// # Errors
/// A store failure.
pub async fn reaffirm(
    state: &AppState,
    granter: &str,
    items: &[ReviewItem],
    approvers: &[String],
) -> Result<serde_json::Value, AppError> {
    let (mut reaffirmed, mut uncovered) = (0u64, 0u64);
    for kind in KINDS {
        let held = held(items, kind);
        if held.is_empty() {
            continue;
        }
        let out = appointment::reaffirm(state, kind, granter, &held, approvers).await?;
        reaffirmed += out["reaffirmed"].as_u64().unwrap_or(0);
        uncovered += out["uncovered"].as_u64().unwrap_or(0);
    }
    Ok(serde_json::json!({ "reaffirmed": reaffirmed, "uncovered": uncovered }))
}

/// Withdraw each listed appointment still under `granter`'s review, as a declined review does.
///
/// # Errors
/// A store failure.
pub async fn withdraw_reviewed(
    state: &AppState,
    granter: &str,
    items: &[ReviewItem],
) -> Result<(), AppError> {
    for kind in KINDS {
        let held = held(items, kind);
        if !held.is_empty() {
            appointment::withdraw_reviewed(state, kind, granter, &held).await?;
        }
    }
    Ok(())
}
