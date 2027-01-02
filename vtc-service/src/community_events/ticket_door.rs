//! The ticket door (VTI-EVT-173): `vtc/events/checkin/ticket-session/{start,status}/0.1`.
//!
//! Door staff open a **door session** — an OpenID4VP 1.0 presentation session asking for the
//! event's ticket ([`super::tickets`]) with a nonce generated for that session alone — and a
//! registrant's wallet answers it at `response_uri` like any other wallet session
//! ([`crate::oid4vp::wallet`]). The session's answer is a door outcome, not join evidence:
//!
//! 1. `ticketInvalid` — the presentation does not verify (the holder proof over this session's
//!    nonce and client identifier, the ticket's issuer proof, its validity window), it is not
//!    an `EventTicketCredential`, its holder is not its subject, or its issuer is neither the
//!    community nor the event's own identity (VTI-EVT-140 – 145);
//! 2. `wrongEvent` — a ticket to another event, or on a series registered by occurrence to
//!    another occurrence;
//! 3. `ticketRevoked` — its slot in the community's shared revocation list is set
//!    (VTI-CRD-014, VTI-EVT-171), or the event was cancelled, which revokes every ticket
//!    (VTI-EVT-172);
//! 4. `notGoing` — the registration holding it is not `going`;
//! 5. `ticketUsed` — it has admitted someone before, for this occurrence on a series.
//!
//! The **used-ticket record** is written under [`super::WRITE_LOCK`], the lock every check-in
//! takes, so a ticket admits once however many sessions it reaches. It is keyed by the
//! ticket's identifier, hashed, and kept as long as the event's records are. Nothing of the
//! presentation is kept beyond the outcome (consumer rule 8).

use crate::clock;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use tracing::{info, warn};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::series::Occurrence;
use super::{CheckInMethod, EventRecord, Lifecycle, RegStatus, Registration};
use crate::oid4vp::session::{
    self, DoorBinding, DoorOutcome, RefusalReason, TicketRefusal, WalletSession,
};
use crate::oid4vp::wallet::{self, StartRefusal};
use crate::server::AppState;

/// The DCQL credential query id a door session asks for its ticket under.
pub const TICKET_QUERY_ID: &str = "ticket";

/// The credential type a ticket carries (VTI-EVT-170).
pub const TICKET_TYPE: &str = "EventTicketCredential";

const USED_PREFIX: &str = "tkused:";

/// The DCQL query a door session asks: one ticket, as a W3C Data Integrity credential, bound to
/// its holder.
#[must_use]
pub fn ticket_query() -> Value {
    json!({
        "credentials": [{
            "id": TICKET_QUERY_ID,
            "format": crate::join::criteria::LDP_VC_FORMAT,
            "meta": { "type_values": [["VerifiableCredential", TICKET_TYPE]] },
            "require_cryptographic_holder_binding": true,
        }]
    })
}

/// Open a door session for `ev` (and, on a series, `occurrence`) on behalf of `opener_did`, the
/// start document's proof signer — `ticket-session/start/0.1` consumer rule 3. The caller has
/// checked the door's authority and the event's state. Returns the stored session and the
/// wallet invocation URI.
///
/// # Errors
/// [`StartRefusal::VerifierNotConfigured`] where the community holds no verifier identity of
/// the kind asked for (or none at all); a store failure otherwise.
pub async fn open(
    state: &AppState,
    opener_did: &str,
    ev: &EventRecord,
    occurrence: Option<&Occurrence>,
    prefix: Option<&str>,
    now: SystemTime,
) -> Result<(WalletSession, String), StartRefusal> {
    let (cfg, public_url, community_name) = {
        let config = state.config.read().await;
        (
            config.oid4vp.clone(),
            config.public_url.clone(),
            config.vtc_name.clone(),
        )
    };
    let verifier = wallet::resolve_verifier(state, prefix, &cfg, public_url).await?;
    let published = ticket_query();
    let query = affinidi_openid4vp::DcqlQuery::from_json(&published)
        .map_err(|e| AppError::Internal(format!("ticket query: {e}")))?;
    let (mut session, wallet_uri) = wallet::open_request(
        &verifier,
        &cfg,
        community_name,
        opener_did,
        query,
        published,
        now,
    )
    .await?;
    session.door = Some(DoorBinding {
        event_id: ev.event_id.clone(),
        occurrence: occurrence.map(|o| o.original.clone()),
        outcome: None,
    });
    session::insert(&state.oid4vp_sessions_ks, &session).await?;
    info!(
        session = %crate::oid4vp::session::log_name(&session.id),
        event = %ev.event_id,
        door = %opener_did,
        identity = %session.identity_id,
        "door session opened"
    );
    Ok((session, wallet_uri))
}

/// Where a door session stands for `ticket-session/status/0.1`: `pending`, `admitted` (with
/// the check-in), `refused` (with the reason) or `expired`.
#[must_use]
pub fn state_of(session: &WalletSession, now: SystemTime) -> (&'static str, Option<&DoorOutcome>) {
    let outcome = session.door.as_ref().and_then(|d| d.outcome.as_ref());
    match outcome {
        Some(o @ DoorOutcome::Admitted(_)) => ("admitted", Some(o)),
        Some(o @ DoorOutcome::Refused(_)) => ("refused", Some(o)),
        // Never answered: expired once past `expiresAt` (consumer rule 7). A session a wallet
        // has claimed and is still being checked is not: its answer is on its way.
        None if session.phase == session::SessionPhase::Expired
            || (session.phase.is_open() && now >= session.expires_at) =>
        {
            ("expired", None)
        }
        None => ("pending", None),
    }
}

fn used_key(event_id: &str, occurrence: Option<&str>, ticket_id: &str) -> String {
    let digest = hex::encode(Sha256::digest(ticket_id.as_bytes()));
    format!(
        "{USED_PREFIX}{event_id}:{}:{digest}",
        occurrence.unwrap_or("-")
    )
}

/// Whether the ticket `ticket_id` has admitted anyone to `event_id` (on a series, to
/// `occurrence`).
///
/// # Errors
/// A store failure.
pub async fn is_used(
    ks: &KeyspaceHandle,
    event_id: &str,
    occurrence: Option<&str>,
    ticket_id: &str,
) -> Result<bool, AppError> {
    Ok(ks
        .get_raw(used_key(event_id, occurrence, ticket_id))
        .await?
        .is_some())
}

/// Drop an event's used-ticket record with its other records (VTI-EVT-090, 093).
///
/// # Errors
/// A store failure.
pub async fn forget_used(ks: &KeyspaceHandle, event_id: &str) -> Result<(), AppError> {
    let prefix = format!("{USED_PREFIX}{event_id}:");
    for (key, _) in ks.prefix_iter_raw(prefix.as_bytes().to_vec()).await? {
        ks.remove(key).await?;
    }
    Ok(())
}

/// A ticket whose presentation verified, as the door reads it.
struct Presented {
    /// The ticket credential's `id`.
    ticket_id: String,
    /// The event it names.
    event_id: String,
    /// Its slot in the revocation list it names, and that list.
    status: Option<(String, u32)>,
}

/// Step 1: verify the presentation and read the ticket out of it, or `ticketInvalid`.
async fn verify_ticket(
    state: &AppState,
    session: &WalletSession,
    vp_token: &affinidi_openid4vp::response::VpToken,
    now: SystemTime,
) -> Result<Presented, TicketRefusal> {
    let invalid = |detail: &dyn std::fmt::Display| {
        warn!(session = %crate::oid4vp::session::log_name(&session.id), %detail, "door: ticket refused as invalid");
        TicketRefusal::TicketInvalid
    };
    // One presentation, answering the ticket query.
    let mut entries = vp_token.iter();
    let (Some((query_id, presentations)), None) = (entries.next(), entries.next()) else {
        return Err(invalid(&"the vp_token does not answer exactly one query"));
    };
    if query_id != TICKET_QUERY_ID || presentations.len() != 1 {
        return Err(invalid(&"the vp_token does not carry one ticket"));
    }
    let vp = &presentations[0];
    let set = crate::credentials::verify_presentation_entry(
        vp,
        &session.client_id,
        &session.nonce,
        state.did_resolver.as_ref(),
        &state.x509_trust_anchors,
        now,
    )
    .await
    .map_err(|e| invalid(&e))?;
    let [p] = set.as_slice() else {
        return Err(invalid(
            &"the presentation does not carry exactly one credential",
        ));
    };
    // The raw credential the verified presentation carried: the DI path verified it in place.
    let vc = vp
        .get("verifiableCredential")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .ok_or_else(|| invalid(&"not a Data Integrity presentation"))?;
    if !p.types.iter().any(|t| t == TICKET_TYPE) {
        return Err(invalid(&"not an EventTicketCredential"));
    }
    // Key binding: the wallet proved control of the ticket's subject (VTI-EVT-170).
    let subject = p.claims.get("id").and_then(Value::as_str);
    if subject != Some(p.holder_did.as_str()) || !p.holder_bound {
        return Err(invalid(&"the holder is not the ticket's subject"));
    }
    let ticket_id = vc
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(&"the ticket has no id"))?
        .to_string();
    let event_id = p
        .claims
        .pointer("/event/eventId")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(&"the ticket names no event"))?
        .to_string();
    // Issued by the community, or by the identity of the event it names (VTI-EVT-140 – 145).
    let community = crate::notifications::own_did(state).await;
    let mut issuers: Vec<String> = community.into_iter().collect();
    if let Ok(Some(named)) = super::get_event(&state.events_ks, &event_id).await
        && let Some(identity) = named.identity
    {
        issuers.push(identity.did);
    }
    if !issuers.contains(&p.issuer_did) {
        return Err(invalid(
            &"issued by neither the community nor the event's identity",
        ));
    }
    // Its slot in the community's shared list (VTI-CRD-014): a ticket naming no slot, or a list
    // that is not the community's, is not one the community issued.
    let status = p.credential_status.as_ref().and_then(|s| {
        let list = s.get("statusListCredential")?.as_str()?.to_string();
        let index = s.get("statusListIndex")?.as_str()?.parse().ok()?;
        Some((list, index))
    });
    Ok(Presented {
        ticket_id,
        event_id,
        status,
    })
}

/// Whether the ticket's slot is set in the community's shared revocation list. A ticket naming
/// a list that is not the community's is not one the community issued.
async fn revoked(
    state: &AppState,
    status: Option<&(String, u32)>,
) -> Result<Option<bool>, AppError> {
    let Some((list, index)) = status else {
        return Ok(None);
    };
    let Some(row) = crate::status_list::get_state(
        &state.status_lists_ks,
        affinidi_status_list::StatusPurpose::Revocation,
    )
    .await?
    else {
        return Ok(None);
    };
    if row.list_credential_id != *list || (*index as usize) >= row.capacity {
        return Ok(None);
    }
    Ok(Some(row.is_set(*index as usize)))
}

/// Answer a claimed door session from the wallet's decrypted `vp_token` (or why it could not be
/// read) — `ticket-session/start/0.1` consumer rules 4 – 6. Admitting records the check-in
/// (method `ticket`) and the used-ticket record under one lock, offers the event's attendance
/// badge and audits the check-in.
///
/// # Errors
/// A store failure; the wallet's answer is then left unrecorded and the session closes when it
/// expires.
pub async fn answer(
    state: &AppState,
    session: &WalletSession,
    vp_token: Result<affinidi_openid4vp::response::VpToken, RefusalReason>,
    now: SystemTime,
) -> Result<DoorOutcome, AppError> {
    let Some(door) = session.door.as_ref() else {
        return Err(AppError::Internal("not a door session".into()));
    };
    let vp_token = match vp_token {
        Ok(t) => t,
        Err(reason) => {
            // A wallet that declined, or a response that cannot be read, presented no valid
            // ticket; a session is answered once (consumer rule 7).
            info!(session = %crate::oid4vp::session::log_name(&session.id), ?reason, "door: no ticket presented");
            return Ok(DoorOutcome::Refused(TicketRefusal::TicketInvalid));
        }
    };
    let presented = match verify_ticket(state, session, &vp_token, now).await {
        Ok(p) => p,
        Err(r) => return Ok(DoorOutcome::Refused(r)),
    };
    let refuse = |r: TicketRefusal| {
        info!(session = %crate::oid4vp::session::log_name(&session.id), event = %door.event_id, refusal = r.as_str(), "door: ticket refused");
        Ok(DoorOutcome::Refused(r))
    };
    // Still step 1: a ticket naming no slot in the community's shared list, or a list that is
    // not the community's, is not one the community issued.
    let Some(is_revoked) = revoked(state, presented.status.as_ref()).await? else {
        return refuse(TicketRefusal::TicketInvalid);
    };
    // 2. A ticket to this event.
    if presented.event_id != door.event_id {
        return refuse(TicketRefusal::WrongEvent);
    }
    let ks = &state.events_ks;
    let Some(ev) = super::get_event(ks, &door.event_id).await? else {
        return refuse(TicketRefusal::WrongEvent);
    };
    let _guard = super::WRITE_LOCK.lock().await;
    let held = super::registrations_of(ks, &ev.event_id)
        .await?
        .into_iter()
        .find(|r| {
            r.ticket.as_ref().is_some_and(|t| {
                t.credential.get("id").and_then(Value::as_str) == Some(&presented.ticket_id)
            })
        });
    // On a series registered by occurrence, a ticket admits to its own occurrence only.
    if let Some(reg) = &held
        && reg.occurrence.is_some()
        && reg.occurrence != door.occurrence
    {
        return refuse(TicketRefusal::WrongEvent);
    }
    // 3. Not revoked in the community's shared list (VTI-EVT-171); a cancelled event's tickets
    //    are revoked (VTI-EVT-172).
    if is_revoked || ev.status == Lifecycle::Cancelled {
        return refuse(TicketRefusal::TicketRevoked);
    }
    // 4. The registration it names is going.
    let Some(mut reg) = held.filter(|r| r.status == RegStatus::Going) else {
        return refuse(TicketRefusal::NotGoing);
    };
    // 5. It has not admitted anyone before (to this occurrence).
    let occ = door.occurrence.as_deref();
    if is_used(ks, &ev.event_id, occ, &presented.ticket_id).await? {
        return refuse(TicketRefusal::TicketUsed);
    }
    ks.insert_raw(
        used_key(&ev.event_id, occ, &presented.ticket_id),
        clock::unix_secs(now).to_string().into_bytes(),
    )
    .await?;
    // VTI-EVT-195: a whole-series registration is checked in to each occurrence; one already
    // checked in is admitted without a second check-in (consumer rule 6).
    let checked_in_now = reg.check_in_for(occ).is_none();
    if checked_in_now {
        let occurrence = match occ {
            Some(o) => super::series::find(&ev, o).ok().flatten(),
            None => None,
        };
        let cal = super::get_calendar(ks, &ev.calendar_id).await?;
        super::door::record(
            ks,
            &ev,
            cal.as_ref(),
            &mut reg,
            CheckInMethod::Ticket,
            None,
            now,
            occurrence.as_ref(),
        )
        .await?;
    }
    drop(_guard);
    let check_in = super::check_in_wire_for(&reg, occ);
    if checked_in_now {
        admitted_follow_up(state, session, &ev, &reg, now).await;
    }
    info!(session = %crate::oid4vp::session::log_name(&session.id), event = %ev.event_id, registration = %reg.registration_id, "door: ticket admitted");
    Ok(DoorOutcome::Admitted(check_in))
}

/// The attendance badge (VTI-EVT-186) and the audit record of a check-in by ticket. The wallet's
/// answer stands whatever these do; a failure is logged.
async fn admitted_follow_up(
    state: &AppState,
    session: &WalletSession,
    ev: &EventRecord,
    reg: &Registration,
    now: SystemTime,
) {
    if let Err(e) = super::door::offer_attendance_badge(state, ev, reg, now).await {
        warn!(event = %ev.event_id, error = %e, "door: the attendance badge could not be offered");
    }
    // The door that opened the session is the actor, as door staff are of a check-in by name.
    if let Some(writer) = state.audit_writer.as_ref() {
        let data = vtc_audit::EventChangedData {
            event_id: Some(ev.event_id.clone()),
            calendar_id: None,
            registration_id: Some(reg.registration_id.clone()),
            entry_id: Some(reg.entry_id.clone()),
            change: "checkedIn".into(),
            fields: vec![CheckInMethod::Ticket.as_str().to_string()],
        };
        if let Err(e) = writer
            .write(
                &session.applicant_did,
                None,
                vtc_audit::AuditEvent::EventChanged(data),
            )
            .await
        {
            warn!(event = %ev.event_id, error = %e, "door: the check-in could not be audited");
        }
    }
}
