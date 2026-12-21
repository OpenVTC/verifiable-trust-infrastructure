//! Tickets (VTI-EVT-170 – 174).
//!
//! A ticket is a W3C Verifiable Credential 2.0 (`EventTicketCredential`) naming the
//! registrant's identifier as its subject and the event, issued when a registration becomes
//! `going` on an event that issues tickets — by the event's own identity where it has one, by
//! the community otherwise — valid until the event ends, with a slot in the community's shared
//! revocation list (never a set of the event's own, VTI-CRD-014). It is signed by the
//! community's VTA (`keys/sign-document`), kept exactly as issued, and shown only to its
//! registrant (VTI-EVT-174).
//!
//! The events sweeper is the one owner of issuance and revocation: it issues a ticket to each
//! registrant going who holds none, and revokes each ticket whose registration stopped being
//! `going` or whose event was cancelled (VTI-EVT-172). A registration may land before its
//! ticket; it never waits on the community's VTA.
//!
//! A ticket's slot is recorded on its registration before the ticket is signed
//! (`Registration::ticket_slot`) and reused by every attempt, so an unreachable VTA spends no
//! slot a pass, and a slot a lost ticket may name is never without an owner to revoke it.

use crate::clock;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};
use vti_common::error::AppError;

use super::{EventRecord, Lifecycle, RegStatus, Registration, Ticket};
use crate::credentials::vmc::CredentialStatusRef;
use crate::groups::identity;
use crate::server::AppState;
use crate::status_list;

/// The identifier a ticket names as its subject: a member's current DID, or the partner's
/// member's or guest's own (VTI-EVT-170).
///
/// # Errors
/// A store failure.
pub async fn subject_did(state: &AppState, reg: &Registration) -> Result<Option<String>, AppError> {
    if let Some(did) = &reg.registrant_did {
        return Ok(Some(did.clone()));
    }
    Ok(
        crate::directory::read::subject_by_entry(state, &reg.entry_id)
            .await?
            .map(|s| s.card.did),
    )
}

/// The ticket credential, unsigned.
#[must_use]
pub fn document(
    ev: &EventRecord,
    issuer: &str,
    community: &str,
    subject: &str,
    credential_id: &str,
    valid_from: SystemTime,
    valid_until: SystemTime,
    status: &CredentialStatusRef,
) -> Value {
    let stamp = |t: SystemTime| clock::secs(t);
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": credential_id,
        "type": ["VerifiableCredential", "EventTicketCredential"],
        "issuer": issuer,
        "validFrom": stamp(valid_from),
        "validUntil": stamp(valid_until),
        "credentialSubject": {
            "id": subject,
            "event": {
                "eventId": ev.event_id,
                "community": community,
            },
        },
        "credentialStatus": status,
    })
}

/// Why a ticket was not issued.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssueError {
    /// The VTA's transport gave no answer at all (not delivered, no reply within the
    /// deadline): whether it signed is unknown, and the next request would likely fare the
    /// same, so one ends a sweep pass's issuing ([`sweep`]). The slot stays recorded on the
    /// registration for the next attempt.
    NoAnswer(String),
    /// No answer this service could use for this one ticket (its issuer's level could not be
    /// read, an answer that does not verify, …): whether the VTA signed is unknown, but the
    /// trouble may be this ticket's own, so only this registration waits before its next
    /// attempt. The slot stays recorded.
    Unavailable(String),
    /// Anything else: no key holder, a refusal, a full status list, a store failure, an
    /// event that has ended, a registration that no longer owes a ticket.
    Failed(String),
}

impl std::fmt::Display for IssueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoAnswer(why) => write!(f, "the community's VTA did not answer: {why}"),
            Self::Unavailable(why) => write!(f, "the ticket could not be signed: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

fn failed(e: impl std::fmt::Display) -> IssueError {
    IssueError::Failed(e.to_string())
}

/// Issue `reg`'s ticket for `ev` (VTI-EVT-170 – 172), in the slot recorded on the
/// registration for it ([`Registration::ticket_slot`], allocated and recorded first if
/// none is). The caller stores it with [`keep`].
///
/// # Errors
/// [`IssueError`].
pub async fn issue(
    state: &AppState,
    ev: &EventRecord,
    reg: &Registration,
    now: SystemTime,
) -> Result<Ticket, IssueError> {
    let setup = identity::setup(state).await.map_err(IssueError::Failed)?;
    let subject = subject_did(state, reg)
        .await
        .map_err(failed)?
        .ok_or_else(|| failed("the registrant has no identifier to name"))?;
    let (_, end) = ev.interval().map_err(|e| failed(format!("{e:?}")))?;
    if end <= now {
        return Err(failed("the event has ended"));
    }
    let (issuer, key_id) = match &ev.identity {
        Some(id) if id.revoked_at.is_none() => (id.did.clone(), id.signing_key_id.clone()),
        _ => (setup.community_did.clone(), setup.community_key_id.clone()),
    };
    let (slot, list_credential_id) = owed_slot(state, ev, reg).await?;
    let status = CredentialStatusRef::revocation(list_credential_id, slot);
    let credential_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let doc = document(
        ev,
        &issuer,
        &setup.community_did,
        &subject,
        &credential_id,
        now,
        end,
        &status,
    );
    // As its issuer, by that identity's level (VTI-KEY-080, VTI-KEY-110).
    let credential =
        crate::credentials::issuer::sign_held(state, &setup.holder, &issuer, &key_id, doc)
            .await
            .map_err(|e| {
                let why = super::identity::holder_message(&e);
                match e {
                    crate::rooms::community::HolderError::NoAnswer(_) => IssueError::NoAnswer(why),
                    e if e.may_have_signed() => IssueError::Unavailable(why),
                    _ => IssueError::Failed(why),
                }
            })?;
    Ok(Ticket {
        credential,
        valid_until: end,
        status_list_index: slot,
        revoked: false,
    })
}

/// The slot `reg`'s owed ticket names: the one recorded on the registration, or a fresh one
/// recorded there before anything is signed (R2.1). A slot recorded first always has an
/// owner, so a ticket the VTA signed and this service lost is revoked by [`sweep`] once no
/// longer owed, and a failed attempt spends no slot of its own.
async fn owed_slot(
    state: &AppState,
    ev: &EventRecord,
    reg: &Registration,
) -> Result<(u32, String), IssueError> {
    let ks = &state.events_ks;
    let purpose = affinidi_status_list::StatusPurpose::Revocation;
    let _guard = super::WRITE_LOCK.lock().await;
    let Some(mut fresh) = super::get_registration(ks, &ev.event_id, &reg.slot())
        .await
        .map_err(failed)?
    else {
        return Err(failed("the registration is gone"));
    };
    if fresh.status != RegStatus::Going || fresh.ticket.as_ref().is_some_and(|t| !t.revoked) {
        return Err(failed("the registration no longer owes a ticket"));
    }
    if let Some(slot) = fresh.ticket_slot {
        let list = status_list::get_state(&state.status_lists_ks, purpose.clone())
            .await
            .map_err(failed)?
            .ok_or_else(|| failed("the revocation status list is not initialised"))?;
        // A recorded slot whose bit is already set was given up — its flip landed, and the
        // write clearing the record did not — so a ticket in it would be revoked on arrival.
        // It stays given up; the ticket gets a fresh one.
        if (slot as usize) < list.assigned.len() && !list.is_set(slot as usize) {
            return Ok((slot, list.list_credential_id));
        }
        fresh.ticket_slot = None;
    }
    // Reserved, so a crash before the registration is written leaves the slot to the boot
    // sweep (kept; nothing was signed, but nothing says so), never assigned to nobody;
    // confirmed once the registration names it — the boot sweep recognises a registration's
    // `ticket_slot` as its owner.
    let (slot, list_credential_id) =
        status_list::try_reserve(&state.status_lists_ks, purpose.clone())
            .await
            .map_err(failed)?
            .ok_or_else(|| failed("the revocation status list is full"))?;
    fresh.ticket_slot = Some(slot);
    if let Err(e) = super::put_registration(ks, &fresh).await {
        // Unrecorded and nothing signed: the slot is nobody's, so it goes back.
        status_list::release(&state.status_lists_ks, purpose, slot).await;
        return Err(failed(e));
    }
    status_list::confirm_issued(&state.status_lists_ks, purpose, slot).await;
    Ok((slot, list_credential_id))
}

/// What [`keep`] did with an issued ticket.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Kept {
    /// Stored on the registration.
    Stored(Ticket),
    /// The registration already holds a live ticket (another issuance won): that one.
    Existing(Ticket),
    /// The registration no longer owes it: revoked.
    Revoked,
}

/// Store `ticket`, just issued for `reg` by [`issue`], on the registration as it is now —
/// re-read under the events' write lock, since it may have changed while the VTA signed.
///
/// Stored only while the registration is going, holds no live ticket, and still records the
/// ticket's slot as the one owed: a ticket issued in a slot the registration no longer owes
/// (revoked since, or replaced by a later attempt's) is revoked, never stored as live. A
/// spare that shares the held ticket's slot is dropped, never revoked, or it would revoke
/// the ticket held.
///
/// # Errors
/// A store failure.
pub async fn keep(
    state: &AppState,
    reg: &Registration,
    ticket: Ticket,
    now: SystemTime,
) -> Result<Kept, AppError> {
    let ks = &state.events_ks;
    let slot = ticket.status_list_index;
    let _guard = super::WRITE_LOCK.lock().await;
    let fresh = super::get_registration(ks, &reg.event_id, &reg.slot()).await?;
    let held = fresh
        .as_ref()
        .and_then(|f| f.ticket.clone())
        .filter(|t| !t.revoked);
    match (fresh, held) {
        (_, Some(held)) => {
            if held.status_list_index != slot {
                let mut spare = ticket;
                revoke(state, &mut spare).await?;
            }
            Ok(Kept::Existing(held))
        }
        (Some(mut fresh), None)
            if fresh.status == RegStatus::Going && fresh.ticket_slot == Some(slot) =>
        {
            fresh.ticket_slot = None;
            fresh.ticket = Some(ticket.clone());
            fresh.updated_at = now;
            super::put_registration(ks, &fresh).await?;
            Ok(Kept::Stored(ticket))
        }
        (fresh, None) => {
            let mut spare = ticket;
            revoke(state, &mut spare).await?;
            if let Some(mut fresh) = fresh.filter(|f| f.ticket_slot == Some(slot)) {
                fresh.ticket_slot = None;
                super::put_registration(ks, &fresh).await?;
            }
            Ok(Kept::Revoked)
        }
    }
}

/// Revoke `ticket` in the community's revocation list (VTI-EVT-172). Idempotent.
///
/// # Errors
/// A store failure.
pub async fn revoke(state: &AppState, ticket: &mut Ticket) -> Result<bool, AppError> {
    if ticket.revoked {
        return Ok(false);
    }
    let slot = ticket.status_list_index;
    status_list::with_locked(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
        move |row| {
            status_list::flip(row, slot, true)
                .map_err(|e| AppError::Internal(format!("flip status-list bit {slot}: {e}")))
        },
    )
    .await?;
    ticket.revoked = true;
    Ok(true)
}

/// The first retry after a failed issuance, and the most any retry waits.
const RETRY_FIRST: Duration = Duration::from_secs(5);
const RETRY_CAP: Duration = Duration::from_secs(300);

/// Per registration: failed attempts in a row, and when the next may be made. In memory
/// only: a restart tries again at once, once. The event's end is the cap on retrying.
static BACKOFF: LazyLock<Mutex<HashMap<String, (u32, SystemTime)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn backoff() -> std::sync::MutexGuard<'static, HashMap<String, (u32, SystemTime)>> {
    BACKOFF
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn may_try(registration_id: &str, now: SystemTime) -> bool {
    backoff()
        .get(registration_id)
        .is_none_or(|(_, next)| *next <= now)
}

fn failed_attempt(registration_id: &str, now: SystemTime) -> Duration {
    let mut map = backoff();
    // A registration deleted while waiting is never seen again by a pass: drop any entry
    // whose wait ended well over a cap ago, so the map holds only live waits.
    map.retain(|_, (_, next)| {
        now.duration_since(*next).is_ok_and(|d| d <= RETRY_CAP * 2) || *next > now
    });
    let (n, next) = map.entry(registration_id.to_string()).or_insert((0, now));
    *n = n.saturating_add(1);
    let wait = RETRY_FIRST
        .saturating_mul(2u32.saturating_pow(n.saturating_sub(1)))
        .min(RETRY_CAP);
    *next = now + wait;
    wait
}

fn forget_attempts(registration_id: &str) {
    backoff().remove(registration_id);
}

/// One pass: issue the tickets owed and revoke the ones no longer valid (VTI-EVT-170, 172).
/// Returns `(issued, revoked)`.
///
/// Each ticket is issued in the slot recorded on its registration
/// ([`Registration::ticket_slot`]), so a failed attempt spends no slot. A registration whose
/// last attempt failed waits (5 s, doubling to 5 minutes, in memory), and the first
/// attempt the community's VTA does not answer at all ([`IssueError::NoAnswer`]) ends the
/// pass's issuing — a failure of one ticket's own only makes that one wait — so an outage costs
/// one request a pass, not one per registrant; revocations go on. A recorded slot no longer
/// owed — the registrant stopped going, the event was cancelled or ended — has its bit set:
/// the VTA may have signed a ticket naming it.
///
/// # Errors
/// A store failure; a failure to issue one ticket is logged and retried.
pub async fn sweep(state: &AppState, now: SystemTime) -> Result<(usize, usize), AppError> {
    let ks = &state.events_ks;
    let (mut issued, mut revoked) = (0, 0);
    let mut vta_down = false;
    for ev in super::events(ks).await? {
        let cancelled = ev.status == Lifecycle::Cancelled;
        let live = ev.status == Lifecycle::Published && !ev.ended(now);
        // Read once per event: which held tickets' bits are already set.
        let list = if ev.tickets && live {
            status_list::get_state(
                &state.status_lists_ks,
                affinidi_status_list::StatusPurpose::Revocation,
            )
            .await?
        } else {
            None
        };
        for mut reg in super::registrations_of(ks, &ev.event_id).await? {
            let going = reg.status == RegStatus::Going;
            let owed = ev.tickets && live && going;
            if !owed {
                forget_attempts(&reg.registration_id);
                if reg.ticket_slot.is_some() {
                    settle_unowed_slot(state, &reg, ev.tickets && live).await?;
                }
            }
            // A held ticket whose bit is set reads as revoked to every verifier, whatever the
            // record says: a flip landed and the write recording it did not (a crash, a
            // failed put). Recorded as revoked, so an owed one is replaced below — every
            // flip-then-write window heals here.
            if owed
                && let (Some(t), Some(list)) = (reg.ticket.as_ref(), list.as_ref())
                && !t.revoked
                && (t.status_list_index as usize) < list.assigned.len()
                && list.is_set(t.status_list_index as usize)
                && record_revoked(state, &reg).await?
            {
                reg.ticket = reg.ticket.take().map(|mut t| {
                    t.revoked = true;
                    t
                });
            }
            // A ticket revoked once is replaced when its registrant is going again.
            if reg.ticket.as_ref().is_some_and(|t| t.revoked) && owed {
                reg.ticket = None;
            }
            match reg.ticket.as_ref() {
                Some(t) if !t.revoked && (cancelled || !going) => {
                    if revoke_held(state, &reg, going_keeps(&ev), now).await? {
                        revoked += 1;
                    }
                }
                None if owed && !vta_down && may_try(&reg.registration_id, now) => {
                    match issue(state, &ev, &reg, now).await {
                        Ok(t) => {
                            forget_attempts(&reg.registration_id);
                            if matches!(keep(state, &reg, t, now).await?, Kept::Stored(_)) {
                                issued += 1;
                            }
                        }
                        Err(e) => {
                            let wait = failed_attempt(&reg.registration_id, now);
                            // Only the VTA not answering at all ends the pass: a failure of
                            // this one ticket's own waits alone (its backoff), so it never
                            // starves another event's tickets.
                            vta_down = matches!(e, IssueError::NoAnswer(_));
                            tracing::warn!(
                                event = %ev.event_id,
                                registration = %reg.registration_id,
                                retry_in_secs = wait.as_secs(),
                                error = %e,
                                "a ticket could not be issued; the events sweeper tries again"
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if vta_down {
        tracing::warn!(
            "the community's VTA did not answer a ticket's signing; no further tickets are \
             asked for this pass"
        );
    }
    Ok((issued, revoked))
}

/// Whether a registrant going again keeps the ticket they hold: on any event not cancelled,
/// whether or not it is live or still issues tickets.
fn going_keeps(ev: &super::EventRecord) -> bool {
    ev.status != Lifecycle::Cancelled
}

/// Record as revoked the ticket `reg` holds whose bit is already set, re-read under the
/// events' write lock: only if the registration still holds that same ticket, unrevoked.
/// Returns whether it was recorded.
async fn record_revoked(state: &AppState, reg: &Registration) -> Result<bool, AppError> {
    let ks = &state.events_ks;
    let Some(slot) = reg.ticket.as_ref().map(|t| t.status_list_index) else {
        return Ok(false);
    };
    let _guard = super::WRITE_LOCK.lock().await;
    let Some(mut fresh) = super::get_registration(ks, &reg.event_id, &reg.slot()).await? else {
        return Ok(false);
    };
    let Some(t) = fresh
        .ticket
        .as_mut()
        .filter(|t| !t.revoked && t.status_list_index == slot)
    else {
        return Ok(false);
    };
    t.revoked = true;
    tracing::warn!(
        event = %reg.event_id,
        registration = %reg.registration_id,
        slot,
        "a held ticket's status-list bit was set without the record saying so; it is recorded \
         revoked and a new ticket is issued"
    );
    super::put_registration(ks, &fresh).await?;
    Ok(true)
}

/// Revoke the live ticket `reg` holds, as the registration is now: re-read under the
/// events' write lock, so what another writer changed since the pass read it stands.
///
/// Only while it is still to be revoked: on an event not cancelled, a registrant going again
/// since the pass read the registration keeps the ticket they hold.
async fn revoke_held(
    state: &AppState,
    reg: &Registration,
    going_keeps: bool,
    now: SystemTime,
) -> Result<bool, AppError> {
    let ks = &state.events_ks;
    let _guard = super::WRITE_LOCK.lock().await;
    let Some(mut fresh) = super::get_registration(ks, &reg.event_id, &reg.slot()).await? else {
        return Ok(false);
    };
    if going_keeps && fresh.status == RegStatus::Going {
        return Ok(false);
    }
    let Some(t) = fresh.ticket.as_mut().filter(|t| !t.revoked) else {
        return Ok(false);
    };
    revoke(state, t).await?;
    fresh.updated_at = now;
    super::put_registration(ks, &fresh).await?;
    Ok(true)
}

/// `reg` records a slot for a ticket it no longer owes: kept as an ambiguous failure keeps
/// one (bit set, never handed out again, counted in `keptSlots`, alerted), since the VTA may
/// have signed a ticket naming it, and only then is the record cleared. A flip that fails
/// leaves the record, so the next pass tries again: the slot was confirmed when it was
/// recorded, so nothing else would ever revoke it.
async fn settle_unowed_slot(
    state: &AppState,
    reg: &Registration,
    event_issues: bool,
) -> Result<(), AppError> {
    let ks = &state.events_ks;
    let _guard = super::WRITE_LOCK.lock().await;
    let Some(mut fresh) = super::get_registration(ks, &reg.event_id, &reg.slot()).await? else {
        return Ok(());
    };
    if event_issues && fresh.status == RegStatus::Going {
        // Going again since the pass read it: still owed.
        return Ok(());
    }
    let Some(slot) = fresh.ticket_slot else {
        return Ok(());
    };
    keep_unowed_slot(state, slot).await?;
    fresh.ticket_slot = None;
    super::put_registration(ks, &fresh).await
}

/// Set `slot`'s bit and mark it kept, in one write under the list's lock. A failure is
/// returned, never only logged: the caller keeps its record of the slot until it lands.
pub(crate) async fn keep_unowed_slot(state: &AppState, slot: u32) -> Result<(), AppError> {
    let purpose = affinidi_status_list::StatusPurpose::Revocation;
    let kept_slots =
        status_list::with_locked(&state.status_lists_ks, purpose.clone(), move |row| {
            if slot as usize >= row.assigned.len() {
                return Err(AppError::Internal(format!(
                    "status-list slot {slot} is outside the list"
                )));
            }
            let was_set = row.is_set(slot as usize);
            status_list::flip(row, slot, true)
                .map_err(|e| AppError::Internal(format!("flip status-list bit {slot}: {e}")))?;
            row.assigned[slot as usize] = true;
            if !was_set {
                row.kept_slots += 1;
            }
            row.pending.retain(|p| *p != slot);
            Ok(row.kept_slots)
        })
        .await?;
    tracing::warn!(
        security_alert = true,
        event = "status_list_slot_kept",
        purpose = %purpose,
        slot,
        kept_slots,
        "a ticket's recorded status-list slot is no longer owed and the VTA may have signed a \
         ticket naming it: its bit is set, so any such ticket reads as revoked, and the slot \
         is never handed out again"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::community_events as ce;

    async fn community() -> crate::test_support::TestVtc {
        let tv = crate::test_support::TestVtc::builder().build().await;
        status_list::ensure_initial(
            &tv.state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
            "https://vtc.example.com/v1/status-lists/revocation".to_string(),
        )
        .await
        .unwrap();
        tv
    }

    fn held(slot: u32) -> Ticket {
        Ticket {
            credential: serde_json::json!({}),
            valid_until: SystemTime::now(),
            status_list_index: slot,
            revoked: false,
        }
    }

    /// VTI-EVT-172: the revoke arm re-reads the registration under the lock, and a registrant
    /// going again since the pass read it keeps the ticket they hold.
    #[tokio::test]
    async fn a_registrant_going_again_before_the_revoke_keeps_the_ticket() {
        let tv = community().await;
        let ks = &tv.state.events_ks;
        let mut reg = ce::tests::reg("r1", RegStatus::Going, 0, 0);
        reg.ticket = Some(held(3));
        ce::put_registration(ks, &reg).await.unwrap();
        // What the pass read: not going.
        let mut stale = reg.clone();
        stale.status = RegStatus::Withdrawn;

        let revoked = revoke_held(&tv.state, &stale, true, SystemTime::now())
            .await
            .unwrap();
        assert!(!revoked);
        let fresh = ce::get_registration(ks, &reg.event_id, &reg.slot())
            .await
            .unwrap()
            .unwrap();
        assert!(!fresh.ticket.unwrap().revoked);

        // Once it is not owed, it is revoked.
        let revoked = revoke_held(&tv.state, &stale, false, SystemTime::now())
            .await
            .unwrap();
        assert!(revoked);
    }

    /// LOW: on an event not cancelled — ended, or with tickets turned off — a registrant
    /// going again since the pass read the registration keeps the ticket they hold; on a
    /// cancelled one it is revoked.
    #[tokio::test]
    async fn going_again_keeps_the_ticket_on_any_event_not_cancelled() {
        let tv = community().await;
        let ks = &tv.state.events_ks;
        let mut ev = ce::tests::event_with(serde_json::json!({ "mode": "open" }));
        ev.tickets = false;
        assert!(going_keeps(&ev), "tickets off, published");
        ev.status = Lifecycle::Draft;
        assert!(going_keeps(&ev), "not live");
        ev.status = Lifecycle::Cancelled;
        assert!(!going_keeps(&ev));

        let mut reg = ce::tests::reg("r1", RegStatus::Going, 0, 0);
        reg.ticket = Some(held(3));
        ce::put_registration(ks, &reg).await.unwrap();
        let mut stale = reg.clone();
        stale.status = RegStatus::Withdrawn;
        ev.status = Lifecycle::Published;
        assert!(
            !revoke_held(&tv.state, &stale, going_keeps(&ev), SystemTime::now())
                .await
                .unwrap()
        );
        let fresh = ce::get_registration(ks, &reg.event_id, &reg.slot())
            .await
            .unwrap()
            .unwrap();
        assert!(!fresh.ticket.unwrap().revoked);
    }

    /// R2.1: a recorded slot no longer owed is cleared only once its bit is set. A flip that
    /// fails (here a slot the list cannot hold) leaves the record for the next pass.
    #[tokio::test]
    async fn an_unowed_slot_whose_flip_fails_stays_recorded() {
        let tv = community().await;
        let ks = &tv.state.events_ks;
        let mut reg = ce::tests::reg("r1", RegStatus::Withdrawn, 0, 0);
        reg.ticket_slot = Some(u32::MAX);
        ce::put_registration(ks, &reg).await.unwrap();

        assert!(settle_unowed_slot(&tv.state, &reg, true).await.is_err());
        let fresh = ce::get_registration(ks, &reg.event_id, &reg.slot())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.ticket_slot, Some(u32::MAX), "kept for the next pass");

        let mut ok = fresh;
        ok.ticket_slot = Some(5);
        ce::put_registration(ks, &ok).await.unwrap();
        settle_unowed_slot(&tv.state, &ok, true).await.unwrap();
        let fresh = ce::get_registration(ks, &ok.event_id, &ok.slot())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.ticket_slot, None);
        let row = status_list::get_state(
            &tv.state.status_lists_ks,
            affinidi_status_list::StatusPurpose::Revocation,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(row.is_set(5));
        assert!(row.assigned[5]);
    }
}
