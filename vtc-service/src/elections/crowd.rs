//! What the crowd floor asks of the community while an election runs (`vtc/elections/create/0.6`
//! items 13 and 14, VTI-CRD-053, VTI-VOT-065 – 067, 072), and the elections an earlier build left
//! waiting to be registered.
//!
//! - **Before voting opens**, the eligible parties are counted on every pass ([`watch`]). Too few,
//!   and the managers are told at once; still too few an hour before opening, and the election is
//!   cancelled.
//! - **After it closes**, the community keeps a board head read from a closed board
//!   ([`closing_head`]), and then states how many tickets it issued ([`state_ticket_count`]): one
//!   number, kept before it is sent, and the ballot box discloses nothing without it.
//! - **An election from before this build** still waiting for its registration has no rules
//!   recorded. Whether the ballot box took it is asked first ([`ask_before_registering`]); if it
//!   did not, nothing is sent until a manager says so.
//!
//! The elections sweeper is the one retry owner of all of it.

use std::time::SystemTime;

use serde_json::{Value, json};

use super::gate::Acting;
use super::link::{BoxAnswer, REPLY_TIMEOUT};
use super::ops::{self, EndAttempt};
use super::store::{
    self, BelowFloor, BoxRefusal, Delivery, ElectionRecord, ElectionRules, EndKind, Standing,
    TicketCount,
};
use super::{roll, sweeper};
use crate::clock;
use crate::error::AppError;
use crate::server::AppState;
use crate::store::KeyspaceHandle;

// ─── before voting opens ─────────────────────────────────────────────────

/// Why an election short of its floor is cancelled: said to the ballot box, and audited.
const TOO_FEW: &str = "fewer parties than the election's crowd floor were eligible to vote as \
                       voting was about to open (VTI-VOT-066)";

/// Whether a count made at `now` is one an election opens, or is cancelled, on: from an hour before
/// voting opens.
pub(super) fn last_count(rec: &ElectionRecord, now: SystemTime) -> bool {
    now + store::CANCEL_BELOW_FLOOR_BEFORE >= rec.voting_opens
}

/// Whether voting has opened in `rec` with nobody having counted its voters in the hour before
/// ([`watch`] does on its next pass).
pub(super) fn uncounted_at_opening(rec: &ElectionRecord, now: SystemTime) -> bool {
    rec.floor_counted() && !rec.floor_met && now >= rec.voting_opens
}

/// Count who may vote in `rec` now, and act on it (create/0.6 item 13). Returns whether the
/// election was asked to be cancelled, so the pass does nothing more with it.
///
/// Nothing is counted under a credential roll, whose holders the community cannot number at
/// creation either (VTI-VOT-028): the tickets issued hold those to the floor. Once voting has
/// opened, an election is looked at only if it was found short, or if nobody was counted in the
/// hour before because the community was not running: members who leave during the vote end
/// nothing. Nor does a restore: once voting has opened in an election a backup brought back
/// ([`ElectionRecord::opened_before_restore`]), the count is of the backup's member list and says
/// nothing about who could vote when it opened, so a manager is asked and nothing is cancelled.
///
/// # Errors
/// A store failure.
pub async fn watch(
    state: &AppState,
    acting: &Acting<'_>,
    rec: &ElectionRecord,
    now: SystemTime,
) -> Result<bool, AppError> {
    let Some(floor) = rec.crowd_floor() else {
        return Ok(false);
    };
    let running = matches!(
        rec.standing,
        Standing::PendingRegistration | Standing::Registered
    );
    let watched = now < rec.voting_opens || rec.below_floor.is_some() || !rec.floor_met;
    if !running || !watched || now >= rec.voting_closes || !rec.floor_counted() {
        return Ok(false);
    }
    let id = rec.election_id.as_str();
    let Some(eligible) = roll::eligible(state, &rec.manifest, None).await? else {
        return Ok(false);
    };
    if eligible >= floor {
        let last = last_count(rec, now);
        if rec.below_floor.is_some() || (last && !rec.floor_met) {
            store::update(state.elections.ks(), id, |cur| {
                cur.below_floor = None;
                cur.floor_met |= last;
            })
            .await?;
        }
        if rec.below_floor.is_some() {
            tracing::info!(
                election = id,
                eligible,
                floor,
                "enough parties may vote in the election again"
            );
        }
        return Ok(false);
    }
    let first = rec.below_floor.is_none();
    if rec.below_floor.as_ref().map(|b| b.eligible) != Some(eligible) {
        store::update(state.elections.ks(), id, |cur| {
            cur.below_floor
                .get_or_insert(BelowFloor {
                    since: now,
                    eligible,
                })
                .eligible = eligible;
        })
        .await?;
    }
    if first {
        tracing::warn!(
            election = id,
            eligible,
            floor,
            restored = rec.opened_before_restore(now),
            "fewer parties than the crowd floor may vote in the election; unless enough may by \
             then it is cancelled an hour before voting opens, or, where voting was open before a \
             restore from a backup, left to an administrator (elections.ballotBox.review)"
        );
        sweeper::audit_because(
            state,
            id,
            "belowCrowdFloor",
            None,
            Some(format!("{eligible} eligible, crowd floor {floor}")),
        )
        .await;
        // Raised now, not on the action list's next sweep: enough members may still be found.
        if let Some(rec) = store::get(state.elections.ks(), id).await?
            && let Some(trouble) = store::box_troubles(&rec, now)
                .into_iter()
                .find(|t| matches!(t, store::BoxTrouble::BelowCrowdFloor { .. }))
            && let Err(e) =
                crate::admin_actions::queues::raise_election_box(state, &rec, &trouble).await
        {
            tracing::warn!(election = id, error = %e, "could not ask an administrator about it yet");
        }
    }
    if !last_count(rec, now) || rec.opened_before_restore(now) {
        return Ok(false);
    }
    // Asked already, and waiting to be asked again: the sweeper does.
    if rec.pending_end.as_ref().is_some_and(|p| p.next_at > now) {
        return Ok(true);
    }
    tracing::warn!(
        election = id,
        eligible,
        floor,
        "cancelling the election: too few parties may vote in it"
    );
    if ops::request_end(state, acting, id, EndKind::Cancel, TOO_FEW, now).await? == EndAttempt::Done
    {
        sweeper::audit_because(
            state,
            id,
            "cancelled",
            Some("success".into()),
            Some(TOO_FEW.into()),
        )
        .await;
    }
    Ok(true)
}

/// A manager asked that the eligible parties be counted again now.
///
/// # Errors
/// A store failure, or that they are still too few.
pub(super) async fn count_again(
    state: &AppState,
    acting: &Acting<'_>,
    rec: &ElectionRecord,
    now: SystemTime,
) -> Result<Value, String> {
    watch(state, acting, rec, now)
        .await
        .map_err(|e| e.to_string())?;
    let rec = store::get(state.elections.ks(), &rec.election_id)
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("no election {}", rec.election_id))?;
    match (&rec.below_floor, rec.crowd_floor()) {
        (Some(b), Some(floor)) if rec.standing != Standing::Cancelled => Err(format!(
            "still only {} may vote, and the crowd floor is {floor}. The community counts again by \
             itself every minute",
            b.eligible
        )),
        (Some(_), _) => Ok(json!({ "electionId": rec.election_id, "cancelled": true })),
        (None, _) => Ok(json!({ "electionId": rec.election_id, "enough": true })),
    }
}

/// A manager agreed that a vote open since before a restore goes on, though the restored member
/// list has fewer who may vote than its crowd floor. The tickets issued still hold it to the floor.
///
/// # Errors
/// A store failure.
pub(super) async fn keep_open(state: &AppState, election_id: &str) -> Result<Value, String> {
    store::update(state.elections.ks(), election_id, |cur| {
        cur.below_floor = None;
        cur.floor_met = true;
    })
    .await
    .map_err(|e| e.to_string())?;
    sweeper::audit_because(
        state,
        election_id,
        "keptOpenAfterRestore",
        None,
        Some("fewer parties than the crowd floor are in the restored member list".into()),
    )
    .await;
    Ok(json!({ "electionId": election_id, "goesOn": true }))
}

// ─── after it closes ─────────────────────────────────────────────────────

/// Keep a head of the board as it stands once closed, read with the election's state in the one
/// document the ballot box signs (`voting/election/show/0.5`): the head certification holds what
/// comes after it to, the ticket count and every revealed ballot among it. Best effort: the
/// sweeper asks again.
pub(super) async fn closing_head(state: &AppState, rec: &ElectionRecord, now: SystemTime) {
    let id = rec.election_id.as_str();
    let Some((election, document)) = ops::shown_at_box(state, rec, now).await else {
        return;
    };
    let head = election["head"].clone();
    match election["state"].as_str() {
        Some("closed" | "tallied") if head.is_object() => {
            let kept = store::update(state.elections.ks(), id, |cur| {
                cur.checkpoint_asked_at = Some(now);
                ops::keep_head(cur, head, document, true);
                cur.final_checkpoint = true;
            })
            .await;
            if let Err(e) = kept {
                tracing::warn!(election = id, error = %e, "could not keep the closed board's head");
            }
        }
        // A cancellation whose answer was lost, found out only now.
        Some("cancelled") if rec.issuance_stopped => {
            match ops::record_ended(state, id, Standing::Cancelled).await {
                Ok(true) => {
                    sweeper::audit(state, id, "cancelled", "success".into()).await;
                }
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(election = id, error = %e, "could not record the election's cancellation");
                }
            }
        }
        // Its clock may be behind this one.
        _ => tracing::debug!(
            election = id,
            "the ballot box has not closed the election yet"
        ),
    }
}

/// Whether voting is over in `rec` and its count is still to be stated.
fn to_count(rec: &ElectionRecord, now: SystemTime) -> bool {
    rec.crowd_floor().is_some()
        && (rec.standing == Standing::Closed
            || (rec.standing == Standing::Registered && now >= rec.voting_closes))
        && rec
            .ticket_count
            .as_ref()
            .is_none_or(|c| c.accepted_at.is_none() && c.refusal.is_none())
}

/// Whether a count signed at `signed` is still one the ballot box would take, sent now.
fn still_fresh(signed: SystemTime, now: SystemTime) -> bool {
    let w = vti_common::trust_task::acceptance::VTI_ACCEPTANCE_WINDOW;
    now >= signed && clock::since(now, signed) + w.clock_skew + REPLY_TIMEOUT < w.max_age
}

/// Whether a refusal of the count is worth sending it again for by itself: the ballot box's clock
/// has not reached the close, or it could not take it now. An election it does not hold is another
/// trouble, already reported.
fn count_again_later(code: &str) -> bool {
    let task_code = code.rsplit_once(':').map(|(_, c)| c);
    match task_code {
        Some(c) => matches!(c, "notOpen" | "electionUnknown"),
        None => !matches!(
            code,
            "permissionDenied"
                | "unsupportedType"
                | "unsupportedVersion"
                | "malformedRequest"
                | "proofInvalid"
                | "proofRequired"
        ),
    }
}

/// State to the ballot box how many tickets the community issued for `election_id`, once voting
/// has closed and a head of the closed board is held (`voting/election/ticket-count/0.1`).
///
/// The number is read from the issuance record inside the critical section tickets are issued in,
/// and kept before it is sent: after that no ticket is issued and no other number is ever stated.
/// The same signed request is sent until the ballot box would no longer take it, then a new one
/// with the same number. Returns whether the ballot box answered that its board holds it.
///
/// # Errors
/// A store failure.
pub async fn state_ticket_count(
    state: &AppState,
    _acting: &Acting<'_>,
    election_id: &str,
    now: SystemTime,
) -> Result<bool, AppError> {
    let ks = state.elections.ks();
    let (rec, count) = {
        let _issuing = state.elections.issue_lock.lock().await;
        let Some(rec) = store::get(ks, election_id).await? else {
            return Ok(false);
        };
        if !to_count(&rec, now) || !rec.final_checkpoint {
            return Ok(false);
        }
        let count = match &rec.ticket_count {
            Some(c) => c.clone(),
            // Restored from a backup taken while it issued tickets: only a manager may say that
            // the number is right ([`count_after_restore`]).
            None if store::count_held(&rec).is_some() => return Ok(false),
            None => match fix_count(ks, &rec, now).await? {
                Some(c) => c,
                None => return Ok(false),
            },
        };
        (rec, count)
    };
    if count.next_at > now {
        return Ok(false);
    }
    let n = count.tickets_issued;
    let link = match ops::box_link(state, &rec.ballot_box).await {
        Ok(l) => l,
        Err(e) => {
            put_off(state, election_id, &count, now, e.to_string(), false).await?;
            return Ok(false);
        }
    };
    let request = match (&count.document, count.signed_at) {
        (Some(d), Some(at)) if still_fresh(at, now) => d.clone(),
        _ => {
            let payload = json!({
                "community": ops::community_did(state).await,
                "electionId": election_id,
                "manifestDigest": rec.manifest_digest,
                "ticketsIssued": n,
            });
            let uri = format!("{}voting/election/ticket-count/0.1", ops::SPEC);
            let signed = match link.sign(&rec.ballot_box, &uri, &payload).await {
                Ok(d) => d,
                Err(e) => {
                    put_off(state, election_id, &count, now, e.to_string(), true).await?;
                    return Ok(false);
                }
            };
            store::update(ks, election_id, |cur| {
                if let Some(c) = &mut cur.ticket_count {
                    c.document = Some(signed.clone());
                    c.signed_at = Some(now);
                }
            })
            .await?;
            signed
        }
    };
    let answer = link.send_signed(&rec.ballot_box, &request).await;
    ops::heard_from_box(state, election_id, &answer, now).await;
    match answer {
        Ok(BoxAnswer::Success { payload, document }) => {
            let e = &payload["election"];
            let ours = e["electionId"] == election_id
                && e["manifestDigest"] == rec.manifest_digest.as_str()
                && e["ticketsIssued"].as_u64() == Some(n);
            if !ours {
                let why = "it answered with another election's count".to_string();
                put_off(state, election_id, &count, now, why, true).await?;
                return Ok(false);
            }
            let head = e["head"].clone();
            store::update(ks, election_id, |cur| {
                if let Some(c) = &mut cur.ticket_count {
                    c.accepted_at = Some(now);
                    c.document = None;
                    c.last_error = None;
                }
                if head.is_object() {
                    ops::keep_head(cur, head, document, true);
                }
            })
            .await?;
            tracing::info!(
                election = election_id,
                tickets_issued = n,
                "the ballot box holds the count of the tickets issued"
            );
            sweeper::audit_because(
                state,
                election_id,
                "ticketCountStated",
                Some("success".into()),
                Some(format!("{n} tickets issued")),
            )
            .await;
            if rec.crowd_floor().is_some_and(|floor| n < floor) {
                withhold(
                    state,
                    election_id,
                    "fewer tickets than its crowd floor were issued",
                )
                .await;
            }
            Ok(true)
        }
        Ok(BoxAnswer::Refused { code, message }) if count_again_later(&code) => {
            // Signed afresh next time: the refused one may be known by its identifier.
            put_off(
                state,
                election_id,
                &count,
                now,
                format!("{code} {message}"),
                true,
            )
            .await?;
            Ok(false)
        }
        Ok(BoxAnswer::Refused { code, message }) => {
            tracing::error!(
                election = election_id, ballot_box = %rec.ballot_box, %code, %message,
                tickets_issued = n, security_alert = true,
                "the ballot box refused the count of the tickets issued, so nothing of the \
                 election is disclosed; an administrator is asked to look \
                 (elections.ballotBox.review)"
            );
            store::update(ks, election_id, |cur| {
                if let Some(c) = &mut cur.ticket_count {
                    c.document = None;
                    c.refusal = Some(BoxRefusal {
                        code: code.clone(),
                        message,
                    });
                }
            })
            .await?;
            sweeper::audit(state, election_id, "ticketCountRefused", code).await;
            Ok(false)
        }
        Err(e) => {
            put_off(state, election_id, &count, now, e.to_string(), false).await?;
            Ok(false)
        }
    }
}

/// The count was not taken: ask again after a wait, with a new request when `sign_again`.
async fn put_off(
    state: &AppState,
    election_id: &str,
    count: &TicketCount,
    now: SystemTime,
    why: String,
    sign_again: bool,
) -> Result<(), AppError> {
    let attempts = count.attempts.saturating_add(1);
    let wait = ops::delivery_backoff(attempts);
    tracing::warn!(
        election = election_id, attempts, retry_in_secs = wait.as_secs(), error = %why,
        "the ballot box did not take the count of the tickets issued; sending it again"
    );
    store::update(state.elections.ks(), election_id, |cur| {
        if let Some(c) = &mut cur.ticket_count {
            c.attempts = attempts;
            c.next_at = now + wait;
            c.last_error = Some(why);
            if sign_again {
                c.document = None;
            }
        }
    })
    .await?;
    Ok(())
}

/// Fix the number `rec` states from its issuance record, once and for good. The caller holds
/// `issue_lock`, and no ticket is issued after it is let go.
async fn fix_count(
    ks: &KeyspaceHandle,
    rec: &ElectionRecord,
    now: SystemTime,
) -> Result<Option<TicketCount>, AppError> {
    let first = TicketCount {
        tickets_issued: store::tickets_issued(ks, rec).await?,
        attempts: 0,
        next_at: now,
        last_error: None,
        document: None,
        signed_at: None,
        accepted_at: None,
        refusal: None,
    };
    store::update(ks, &rec.election_id, |cur| {
        cur.ticket_count.get_or_insert(first).clone()
    })
    .await
}

/// A manager agreed that the count held since a restore be stated: `shown` is the number their
/// item named, and no other is ever sent on their word.
///
/// # Errors
/// A store failure, or why it was not stated.
pub(super) async fn count_after_restore(
    state: &AppState,
    acting: &Acting<'_>,
    election_id: &str,
    shown: u64,
    now: SystemTime,
) -> Result<Value, String> {
    let ks = state.elections.ks();
    {
        let _issuing = state.elections.issue_lock.lock().await;
        let rec = store::get(ks, election_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("no election {election_id}"))?;
        if !rec.final_checkpoint {
            return Err(
                "the community does not hold a head of the closed board yet: it reads one \
                        by itself; try again in a few minutes"
                    .into(),
            );
        }
        let n = store::tickets_issued(ks, &rec)
            .await
            .map_err(|e| e.to_string())?;
        if n != shown {
            // The record's own running count was behind. Another item asks about this number.
            store::update(ks, election_id, |cur| cur.tickets_issued = n)
                .await
                .map_err(|e| e.to_string())?;
            return Err(format!(
                "the community holds {n} tickets, not the {shown} this item names: another item asks \
                 about that number"
            ));
        }
        fix_count(ks, &rec, now).await.map_err(|e| e.to_string())?;
    }
    sweeper::audit_because(
        state,
        election_id,
        "ticketCountAgreedAfterRestore",
        None,
        Some(format!("{shown} tickets issued")),
    )
    .await;
    send_count_now(state, acting, election_id, now).await
}

/// A manager asked that a refused count be sent again: the same number, always.
///
/// # Errors
/// A store failure, or why it was still not taken.
pub(super) async fn send_count_again(
    state: &AppState,
    acting: &Acting<'_>,
    rec: &ElectionRecord,
    now: SystemTime,
) -> Result<Value, String> {
    let id = rec.election_id.as_str();
    let ks = state.elections.ks();
    store::update(ks, id, |cur| {
        if let Some(c) = &mut cur.ticket_count {
            c.refusal = None;
            c.next_at = now;
        }
    })
    .await
    .map_err(|e| e.to_string())?;
    send_count_now(state, acting, id, now).await
}

/// Send the count of `id` now, and say what came of it.
async fn send_count_now(
    state: &AppState,
    acting: &Acting<'_>,
    id: &str,
    now: SystemTime,
) -> Result<Value, String> {
    let ks = state.elections.ks();
    if state_ticket_count(state, acting, id, now)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(json!({ "electionId": id, "ticketCountStated": true }));
    }
    let count = store::get(ks, id)
        .await
        .map_err(|e| e.to_string())?
        .and_then(|r| r.ticket_count);
    Err(match count {
        Some(TicketCount {
            refusal: Some(r), ..
        }) => format!(
            "the ballot box refused the count again: {} {}",
            r.code, r.message
        ),
        Some(c) => format!(
            "the ballot box did not take the count: {}. The community keeps sending it by itself",
            c.last_error.unwrap_or_else(|| "no answer".into())
        ),
        None => "the election has no count to send".into(),
    })
}

/// Record that nothing of `election_id` is ever to be disclosed (VTI-VOT-065, VTI-VOT-066): no
/// decryption is authorized and no result is read or certified for it after this.
pub(super) async fn withhold(state: &AppState, election_id: &str, why: &str) {
    let first = store::update(state.elections.ks(), election_id, |cur| {
        !std::mem::replace(&mut cur.withheld, true)
    })
    .await;
    match first {
        Ok(Some(true)) => {
            tracing::info!(
                election = election_id,
                why,
                "the election stays closed for good: nothing of it is disclosed"
            );
            sweeper::audit_because(state, election_id, "withheld", None, Some(why.into())).await;
        }
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(election = election_id, error = %e, "could not record that the election is withheld");
        }
    }
}

// ─── elections from before this build ────────────────────────────────────

/// What the ballot box said of an election a build from before `ElectionRecord::rules` left
/// waiting to be registered.
pub(super) enum AskedBefore {
    /// It holds it: an earlier delivery whose answer was lost.
    Registered,
    /// It does not, or it holds another election under its identifier. A manager decides.
    Held,
    /// It did not say.
    Unanswered(String),
    /// The election was cancelled while it was asked: what is recorded stands.
    Superseded,
}

/// Ask the ballot box whether it holds `rec`, which an earlier build recorded and never heard
/// registered, before anything else is sent about it. A registration delivered now would be a new
/// election under settings its requester chose before there were others; so where there is none,
/// delivery stops and a manager is asked whether to register it as it was created. Its rules are
/// never changed.
///
/// # Errors
/// A store failure.
pub(super) async fn ask_before_registering(
    state: &AppState,
    rec: &ElectionRecord,
    now: SystemTime,
) -> Result<AskedBefore, AppError> {
    let id = rec.election_id.as_str();
    let ks = state.elections.ks();
    let payload = json!({ "community": ops::community_did(state).await, "electionId": id });
    let answer = match ops::box_link(state, &rec.ballot_box).await {
        Ok(link) => {
            ops::exchange_with_manifest(link.as_ref(), rec, "voting/election/show", &payload).await
        }
        Err(e) => Err(e),
    };
    let unanswered = match answer {
        Ok(BoxAnswer::Success { payload, .. }) => {
            let ours = payload["election"]["electionId"] == id
                && payload["election"]["manifestDigest"] == rec.manifest_digest.as_str();
            let recorded = store::update(ks, id, |cur| {
                if cur.standing != Standing::PendingRegistration || (cur.issuance_stopped && !ours)
                {
                    return false;
                }
                cur.delivery = None;
                cur.rules.get_or_insert(ElectionRules::Earlier);
                if ours {
                    cur.standing = Standing::Registered;
                } else {
                    cur.standing = Standing::RegistrationRefused;
                    cur.refusal = Some(BoxRefusal {
                        code: "alreadyRegistered".into(),
                        message: "the ballot box holds another election under this identifier"
                            .into(),
                    });
                }
                true
            })
            .await?;
            if recorded != Some(true) {
                return Ok(AskedBefore::Superseded);
            }
            let change = if ours {
                "registered"
            } else {
                "registrationRefused"
            };
            sweeper::audit(state, id, change, "success".into()).await;
            return Ok(if ours {
                AskedBefore::Registered
            } else {
                AskedBefore::Held
            });
        }
        Ok(BoxAnswer::Refused { code, .. }) if ops::is_election_unknown(&code) => {
            let recorded = store::update(ks, id, |cur| {
                if cur.standing != Standing::PendingRegistration || cur.issuance_stopped {
                    return false;
                }
                cur.delivery = None;
                cur.held_from_before = Some(now);
                true
            })
            .await?;
            if recorded != Some(true) {
                return Ok(AskedBefore::Superseded);
            }
            tracing::warn!(
                election = id, ballot_box = %rec.ballot_box,
                "this election was created before the community's upgrade and its ballot box holds \
                 no registration of it; it is not registered until an administrator decides \
                 (elections.ballotBox.review)"
            );
            sweeper::audit(state, id, "heldFromBeforeUpgrade", code).await;
            return Ok(AskedBefore::Held);
        }
        Ok(BoxAnswer::Refused { code, message }) => format!("{code} {message}"),
        Err(e) => e.to_string(),
    };
    let attempts = rec
        .delivery
        .as_ref()
        .map_or(0, |d| d.attempts)
        .saturating_add(1);
    let recorded = store::update(ks, id, |cur| {
        if cur.standing != Standing::PendingRegistration || cur.issuance_stopped {
            return false;
        }
        cur.delivery = Some(Delivery {
            attempts,
            next_at: now + ops::delivery_backoff(attempts),
            last_error: Some(unanswered.clone()),
        });
        true
    })
    .await?;
    Ok(if recorded == Some(true) {
        AskedBefore::Unanswered(unanswered)
    } else {
        AskedBefore::Superseded
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_is_sent_again_only_while_the_ballot_box_would_take_it() {
        let now = SystemTime::now();
        assert!(still_fresh(now, now + clock::minutes(5)));
        assert!(!still_fresh(now, now + clock::minutes(10)));
        // This clock was set back: signed again, rather than held to be fresh for ever.
        assert!(!still_fresh(now + clock::minutes(1), now));
    }

    #[test]
    fn only_a_refusal_time_can_cure_is_sent_again() {
        for later in [
            "voting/election/ticket-count:notOpen",
            "voting/election/ticket-count:electionUnknown",
            "rateLimited",
            "unavailable",
            "internalError",
        ] {
            assert!(count_again_later(later), "{later}");
        }
        for never in [
            "voting/election/ticket-count:alreadyCounted",
            "voting/election/ticket-count:countNotTaken",
            "voting/election/ticket-count:manifestMismatch",
            "permissionDenied",
            "unsupportedVersion",
        ] {
            assert!(!count_again_later(never), "{never}");
        }
    }

    #[test]
    fn vti_vot_072_a_count_is_stated_only_under_a_floor_and_only_after_voting() {
        let now = SystemTime::now();
        let mut rec = store::test_record(now);
        rec.voting_closes = now + clock::hours(1);
        rec.rules = Some(ElectionRules::V0_5 {
            crowd_floor: 10,
            small_group: false,
            projection: false,
        });
        assert!(!to_count(&rec, now));
        assert!(to_count(&rec, now + clock::hours(1)));
        rec.standing = Standing::Closed;
        assert!(to_count(&rec, now));
        rec.standing = Standing::Cancelled;
        assert!(!to_count(&rec, now + clock::hours(2)));
        rec.standing = Standing::Closed;
        rec.rules = Some(ElectionRules::Earlier);
        assert!(!to_count(&rec, now));
    }
}
