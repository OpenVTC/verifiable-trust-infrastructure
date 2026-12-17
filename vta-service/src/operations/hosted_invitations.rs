//! Invitations to, and registrations for, events hosted by a person (VTI-PEV-010 – 031).
//!
//! # Remote first, one sender
//!
//! An invitation is a record of its own, written **before** anything is sent (VTI-PEV-011),
//! with the `event` notification it carries beside it: the notification's identifier, the
//! revision the invitee should hold, whether it is withdrawn, the revision last sent and the
//! event `sequence` the latest revision states. [`settle`] is the only sender: it brings every
//! invitation of an event in step with the event — a new revision when the `sequence` moved, a
//! withdrawal when the event is cancelled or the invitation revoked (VTI-PEV-012) — and sends
//! each revision not yet sent, **as the host** (`operations::send_as`, VTI-TRN-023), signed
//! with the host's `authentication` key (VTI-NTF-006). A send that fails leaves the revision
//! unsent, and the next pass sends it again: the calendar sweeper calls [`settle_all`] every
//! pass, and every change that may move an invitation calls [`settle`] at once.
//!
//! Nothing is sent once the event has ended: its notification has lapsed (VTI-NTF-064). The
//! notification carries the host, the event's identifier, the task that opens it, the audience
//! and the event's period — never its title, place or anyone else invited (VTI-NTF-003).
//!
//! # Store layout ([`crate::keyspaces::CALENDAR`])
//!
//! Beside the events, under the event's context, so a context deletion takes them:
//!
//! - `pevinv:<contextId>\0<eventId>\0<invitationId>` → [`Invitation`]
//! - `pevreg:<contextId>\0<eventId>\0<registrationId>` → [`Registration`]

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::SystemTime;
use vta_sdk::notifications::{KIND_EVENT, identity};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::hosted_events::HostedEvent;
use crate::server::AppState;

/// The audit actor of a notification sent for an invitation: this agent, carrying on an
/// invitation a party with standing made.
const ACTOR: &str = "vta:event-invitations";

/// The task an invitee opens a notified hosted event with (VTI-PEV-011).
pub const INVITEE_OPEN_WITH: &str = "https://trusttasks.org/spec/vta/events/invitee/show/0.1";

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn new_id(prefix: &str) -> String {
    use base64::Engine as _;
    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    format!(
        "{prefix}_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

fn inv_prefix(ctx: &str, event_id: &str) -> String {
    format!("pevinv:{ctx}\0{event_id}\0")
}
fn reg_prefix(ctx: &str, event_id: &str) -> String {
    format!("pevreg:{ctx}\0{event_id}\0")
}
/// Every invitation and registration key of a context, for [`purge_context`].
fn ctx_prefixes(ctx: &str) -> [String; 2] {
    [format!("pevinv:{ctx}\0"), format!("pevreg:{ctx}\0")]
}

// ─── records ─────────────────────────────────────────────────────────────

/// The `event` notification an invitation carries, and how far it has been sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    /// Unguessable and not descriptive.
    pub notification_id: String,
    /// The revision the invitee should hold.
    pub revision: u64,
    pub withdrawn: bool,
    /// The highest revision the first hop accepted; 0 for none.
    pub sent_revision: u64,
    /// The event `sequence` the latest revision states.
    pub sequence: u64,
}

impl Notice {
    fn new(sequence: u64) -> Self {
        Self {
            notification_id: format!("ntf-{}", uuid::Uuid::new_v4().simple()),
            revision: 1,
            withdrawn: false,
            sent_revision: 0,
            sequence,
        }
    }

    /// Bring the notice in step: a withdrawal when `withdraw`, else a new revision when the
    /// event's sequence moved (VTI-PEV-012). `true` when it changed.
    fn advance(&mut self, sequence: u64, withdraw: bool) -> bool {
        if self.withdrawn {
            return false;
        }
        if withdraw {
            self.revision += 1;
            self.withdrawn = true;
            return true;
        }
        if self.sequence != sequence {
            self.revision += 1;
            self.sequence = sequence;
            return true;
        }
        false
    }
}

/// One invitation (`VtaEventInvitation`, with the notice it carries).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Invitation {
    pub invitation_id: String,
    pub event_id: String,
    pub context_id: String,
    pub invitee: String,
    /// `active` or `revoked`.
    pub status: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
    pub notice: Notice,
}

impl Invitation {
    #[must_use]
    pub fn active(&self) -> bool {
        self.status == "active"
    }

    #[must_use]
    pub fn to_wire(&self) -> Value {
        json!({
            "invitationId": self.invitation_id,
            "eventId": self.event_id,
            "invitee": self.invitee,
            "status": self.status,
            "createdAt": stamp(self.created_at),
            "updatedAt": stamp(self.updated_at),
        })
    }
}

/// One registration (`VtaEventRegistration`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Registration {
    pub registration_id: String,
    pub event_id: String,
    pub context_id: String,
    pub registrant_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// `RegistrationStatus`.
    pub status: String,
    pub guests: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_of_conduct_acknowledged: Option<String>,
    /// The order the registration joined the waitlist in, while it is waitlisted.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub waitlisted_at: Option<SystemTime>,
    pub roster: String,
    pub event_sequence: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub updated_at: SystemTime,
}

impl Registration {
    /// Places it takes: itself and its guests, while `going`.
    #[must_use]
    pub fn places(&self) -> u64 {
        if self.status == "going" {
            1 + self.guests
        } else {
            0
        }
    }

    /// As `VtaEventRegistration`; `answers` only for the principal and the registrant
    /// (VTI-PEV-041), `waitlist_position` where waitlisted.
    #[must_use]
    pub fn to_wire(&self, waitlist_position: Option<usize>) -> Value {
        let mut v = json!({
            "registrationId": self.registration_id,
            "eventId": self.event_id,
            "registrantDid": self.registrant_did,
            "status": self.status,
            "guests": self.guests,
            "roster": self.roster,
            "eventSequence": self.event_sequence,
            "createdAt": stamp(self.created_at),
            "updatedAt": stamp(self.updated_at),
        });
        if let Some(n) = &self.display_name {
            v["displayName"] = json!(n);
        }
        if let Some(a) = &self.answers {
            v["answers"] = a.clone();
        }
        if let Some(c) = &self.code_of_conduct_acknowledged {
            v["codeOfConductAcknowledged"] = json!(c);
        }
        if let Some(p) = waitlist_position {
            v["waitlistPosition"] = json!(p);
        }
        if let Some(n) = &self.note {
            v["note"] = json!(n);
        }
        v
    }
}

// ─── storage ─────────────────────────────────────────────────────────────

async fn read_prefix<T: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: String,
) -> Result<Vec<T>, AppError> {
    Ok(ks
        .prefix_iter_raw(prefix.into_bytes())
        .await?
        .into_iter()
        .filter_map(|(_k, v)| serde_json::from_slice::<T>(&v).ok())
        .collect())
}

pub async fn invitations(
    ks: &KeyspaceHandle,
    ev: &HostedEvent,
) -> Result<Vec<Invitation>, AppError> {
    let mut out: Vec<Invitation> =
        read_prefix(ks, inv_prefix(&ev.context_id, &ev.event_id)).await?;
    out.sort_by(|a, b| (a.created_at, &a.invitation_id).cmp(&(b.created_at, &b.invitation_id)));
    Ok(out)
}

pub async fn put_invitation(ks: &KeyspaceHandle, inv: &Invitation) -> Result<(), AppError> {
    ks.insert(
        format!(
            "{}{}",
            inv_prefix(&inv.context_id, &inv.event_id),
            inv.invitation_id
        ),
        inv,
    )
    .await
}

pub async fn registrations(
    ks: &KeyspaceHandle,
    ev: &HostedEvent,
) -> Result<Vec<Registration>, AppError> {
    let mut out: Vec<Registration> =
        read_prefix(ks, reg_prefix(&ev.context_id, &ev.event_id)).await?;
    out.sort_by(|a, b| (a.created_at, &a.registration_id).cmp(&(b.created_at, &b.registration_id)));
    Ok(out)
}

pub async fn put_registration(ks: &KeyspaceHandle, reg: &Registration) -> Result<(), AppError> {
    ks.insert(
        format!(
            "{}{}",
            reg_prefix(&reg.context_id, &reg.event_id),
            reg.registration_id
        ),
        reg,
    )
    .await
}

/// The invitation of `ev` naming `who`, in whatever form it is given.
pub async fn invitation_for(
    ks: &KeyspaceHandle,
    ev: &HostedEvent,
    who: &str,
) -> Result<Option<Invitation>, AppError> {
    let who = identity(who);
    Ok(invitations(ks, ev)
        .await?
        .into_iter()
        .find(|i| identity(&i.invitee) == who))
}

/// The registration of `ev` by `who`.
pub async fn registration_for(
    ks: &KeyspaceHandle,
    ev: &HostedEvent,
    who: &str,
) -> Result<Option<Registration>, AppError> {
    let who = identity(who);
    Ok(registrations(ks, ev)
        .await?
        .into_iter()
        .find(|r| identity(&r.registrant_did) == who))
}

/// Remove every invitation and registration of `ev` (it was deleted).
pub async fn remove_for_event(ks: &KeyspaceHandle, ev: &HostedEvent) -> Result<(), AppError> {
    for prefix in [
        inv_prefix(&ev.context_id, &ev.event_id),
        reg_prefix(&ev.context_id, &ev.event_id),
    ] {
        for key in ks.prefix_keys(prefix).await? {
            ks.remove(key).await?;
        }
    }
    Ok(())
}

/// Remove every invitation and registration held in `ctx` (the context was deleted).
pub async fn purge_context(ks: &KeyspaceHandle, ctx: &str) -> Result<usize, AppError> {
    let mut n = 0;
    for prefix in ctx_prefixes(ctx) {
        for key in ks.prefix_keys(prefix).await? {
            ks.remove(key).await?;
            n += 1;
        }
    }
    Ok(n)
}

// ─── counts ──────────────────────────────────────────────────────────────

/// Places taken by `going` registrations and their guests.
#[must_use]
pub fn going_count(regs: &[Registration]) -> u64 {
    regs.iter().map(Registration::places).sum()
}

/// The event's capacity, where it sets one.
#[must_use]
pub fn capacity(ev: &HostedEvent) -> Option<u64> {
    ev.registration.get("capacity").and_then(Value::as_u64)
}

#[must_use]
pub fn full(ev: &HostedEvent, regs: &[Registration]) -> bool {
    capacity(ev).is_some_and(|c| going_count(regs) >= c)
}

/// The waitlist, in queue order.
#[must_use]
pub fn waitlist(regs: &[Registration]) -> Vec<&Registration> {
    let mut w: Vec<&Registration> = regs.iter().filter(|r| r.status == "waitlisted").collect();
    w.sort_by(|a, b| {
        (a.waitlisted_at, &a.registration_id).cmp(&(b.waitlisted_at, &b.registration_id))
    });
    w
}

/// The 1-based waitlist position of `reg`, if waitlisted.
#[must_use]
pub fn position(regs: &[Registration], reg: &Registration) -> Option<usize> {
    waitlist(regs)
        .iter()
        .position(|r| r.registration_id == reg.registration_id)
        .map(|i| i + 1)
}

/// Move the waitlist in order while places are free (VTI-EVT-033). Returns the registrations
/// it changed, for the caller to store.
#[must_use]
pub fn promote(ev: &HostedEvent, regs: &mut [Registration], now: SystemTime) -> Vec<String> {
    let mut changed = Vec::new();
    let Some(cap) = capacity(ev) else {
        // No limit: nobody should be waitlisted, but free any that are.
        for r in regs.iter_mut().filter(|r| r.status == "waitlisted") {
            r.status = "going".into();
            r.waitlisted_at = None;
            r.updated_at = now;
            r.event_sequence = ev.sequence;
            changed.push(r.registration_id.clone());
        }
        return changed;
    };
    loop {
        let taken = going_count(regs);
        let order: Vec<String> = waitlist(regs)
            .iter()
            .map(|r| r.registration_id.clone())
            .collect();
        let Some(next) = order.first() else {
            break;
        };
        let Some(r) = regs.iter_mut().find(|r| &r.registration_id == next) else {
            break;
        };
        if taken + 1 + r.guests > cap {
            break;
        }
        r.status = "going".into();
        r.waitlisted_at = None;
        r.updated_at = now;
        r.event_sequence = ev.sequence;
        changed.push(r.registration_id.clone());
    }
    changed
}

/// The event as the vtc/events `EventRef` an invitee holds as a receipt (VTI-PEV-022).
#[must_use]
pub fn event_ref(ev: &HostedEvent) -> Value {
    let mut v = json!({
        "eventId": ev.event_id,
        "title": ev.title,
        "when": ev.when,
        "status": ev.status,
        "sequence": ev.sequence,
    });
    if let Some(p) = &ev.place_summary {
        v["placeSummary"] = json!(p);
    }
    if let Some(r) = &ev.suggested_reminder_minutes {
        v["suggestedReminderMinutes"] = r.clone();
    }
    v
}

// ─── contacts (VTI-PEV-010) ──────────────────────────────────────────────

/// Whether `invitee` is a contact of `host` in `ctx`: a party with which the principal holds a
/// relationship credential in that context, or one the principal recorded as a contact known
/// by the host (VTI-PEV-010).
pub async fn is_contact(
    state: &AppState,
    ctx: &str,
    host: &str,
    invitee: &str,
) -> Result<bool, AppError> {
    let who = identity(invitee);
    let store =
        vta_persona::PersonaStore::new(state.persona_ks.clone(), state.persona_correlation_key);
    if store
        .list_contacts(ctx, Some(host))
        .await?
        .iter()
        .any(|c| identity(&c.subject_did) == who)
    {
        return Ok(true);
    }
    super::notifications::relationship_in(state, invitee, ctx).await
}

// ─── the notification ────────────────────────────────────────────────────

/// The `notifications/notify` payload for `inv` (VTI-NTF-064, VTI-NTF-068): the host as the
/// thing's holder, the invitee as the audience, the period, and nothing else of the event.
#[must_use]
pub fn notify_payload(ev: &HostedEvent, inv: &Invitation) -> Value {
    let mut n = json!({
        "notificationId": inv.notice.notification_id,
        "revision": inv.notice.revision,
        "kind": KIND_EVENT,
        "subject": {
            "heldBy": ev.host,
            "id": ev.event_id,
            "openWith": INVITEE_OPEN_WITH,
        },
        "audience": inv.invitee,
        "status": if inv.notice.withdrawn { "withdrawn" } else { "available" },
        "relayable": false,
    });
    if let Some((start, end)) = ev.period() {
        n["validFrom"] = json!(stamp(start));
        n["validUntil"] = json!(stamp(end));
    }
    json!({ "notification": n })
}

/// Build, sign as the host and send one revision of `inv`'s notification. `Ok` only when the
/// first hop accepted it.
async fn send_revision(
    state: &AppState,
    ev: &HostedEvent,
    inv: &Invitation,
) -> Result<(), AppError> {
    let now = crate::clock::now();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": vta_sdk::trust_tasks::TASK_NOTIFICATIONS_NOTIFY_0_1,
        "issuer": ev.host,
        "recipient": inv.invitee,
        "issuedAt": stamp(now),
        "payload": notify_payload(ev, inv),
    });
    if let Some((_, end)) = ev.period() {
        doc["expiresAt"] = json!(stamp(end));
    }
    // VTI-NTF-006 / VTI-NTF-021: signed as the host, with a key its document lists for
    // `authentication`. The authority is an administrator of exactly the event's context —
    // the host's own scope and no wider — carrying on an invitation a party with standing
    // there made (VTI-PEV-013), as a room-list redelivery carries on its caller's delivery.
    let auth = crate::auth::AuthClaims {
        did: ACTOR.to_string(),
        role: vti_common::acl::Role::Admin,
        allowed_contexts: vec![ev.context_id.clone()],
        session_id: ACTOR.to_string(),
        ..Default::default()
    };
    let doc = super::room_act::sign_as(state, &auth, &ev.host, doc).await?;
    super::send_as::send_as(state, &ev.context_id, &ev.host, &inv.invitee, &doc).await?;
    Ok(())
}

/// Bring every invitation of `ev` in step with it and send each revision not yet sent
/// (VTI-PEV-011, VTI-PEV-012). A failed send is left for the next pass. Returns how many
/// revisions were sent.
pub async fn settle(state: &AppState, event_id: &str) -> Result<usize, AppError> {
    let now = crate::clock::now();
    let _g = super::hosted_events::lock().await;
    let Some(ev) = super::hosted_events::get(&state.calendar_ks, event_id).await? else {
        return Ok(0);
    };
    // A draft has invited nobody; an ended event's notifications have lapsed.
    if ev.status == "draft" || ev.ended(now) {
        return Ok(0);
    }
    let cancelled = ev.status == "cancelled";
    let mut sent = 0;
    for mut inv in invitations(&state.calendar_ks, &ev).await? {
        let changed = inv.notice.advance(ev.sequence, cancelled || !inv.active());
        if changed {
            inv.updated_at = now;
            put_invitation(&state.calendar_ks, &inv).await?;
        }
        if inv.notice.sent_revision >= inv.notice.revision {
            continue;
        }
        match send_revision(state, &ev, &inv).await {
            Ok(()) => {
                inv.notice.sent_revision = inv.notice.revision;
                put_invitation(&state.calendar_ks, &inv).await?;
                sent += 1;
            }
            Err(e) => {
                tracing::warn!(event = %ev.event_id, invitation = %inv.invitation_id, error = %e,
                    "an invitation's notification was not sent; the next pass tries again");
            }
        }
    }
    Ok(sent)
}

/// [`settle`] every hosted event — the sweeper's pass.
pub async fn settle_all(state: &AppState) -> Result<usize, AppError> {
    let mut ids = Vec::new();
    for ctx in vta_support::contexts::list_contexts(&state.contexts_ks).await? {
        for ev in super::hosted_events::in_context(&state.calendar_ks, &ctx.id).await? {
            ids.push(ev.event_id);
        }
    }
    let mut sent = 0;
    for id in ids {
        sent += settle(state, &id).await?;
    }
    Ok(sent)
}

/// A new invitation of `ev` for `invitee`.
#[must_use]
pub fn new_invitation(ev: &HostedEvent, invitee: &str, now: SystemTime) -> Invitation {
    Invitation {
        invitation_id: new_id("inv"),
        event_id: ev.event_id.clone(),
        context_id: ev.context_id.clone(),
        invitee: invitee.to_string(),
        status: "active".into(),
        created_at: now,
        updated_at: now,
        notice: Notice::new(ev.sequence),
    }
}

/// A new registration identifier.
#[must_use]
pub fn new_registration_id() -> String {
    new_id("reg")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<Invitation>(
            r#"{"invitationId":"inv_1","eventId":"pev_1","contextId":"ctx","invitee":"did:example:i","status":"active","createdAt":"{T}","updatedAt":"{T}","notice":{"notificationId":"ntf-1","revision":1,"withdrawn":false,"sentRevision":0,"sequence":1}}"#,
        );
    }

    #[test]
    fn registration_chrono_form_round_trips() {
        crate::clock::assert_chrono_forms_round_trip::<Registration>(
            r#"{"registrationId":"reg_1","eventId":"pev_1","contextId":"ctx","registrantDid":"did:example:i","status":"waitlisted","guests":0,"waitlistedAt":"{T}","roster":"visible","eventSequence":1,"createdAt":"{T}","updatedAt":"{T}"}"#,
        );
    }

    /// VTI-PEV-012: a new revision on every sequence change, and a withdrawal once.
    #[test]
    fn vti_pev_012_a_notice_revises_on_sequence_and_withdraws_once() {
        let mut n = Notice::new(0);
        assert!(!n.advance(0, false));
        assert!(n.advance(1, false));
        assert_eq!((n.revision, n.sequence), (2, 1));
        assert!(n.advance(1, true));
        assert!(n.withdrawn);
        assert_eq!(n.revision, 3);
        assert!(!n.advance(2, true), "withdrawn once");
    }
}
