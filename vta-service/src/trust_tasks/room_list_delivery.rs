//! The redelivery of a room's revocation list that did not reach a host the room was
//! registered with — `rooms/owner/register/0.2`, *The room's revocation list*, items 4 and 5
//! (trust-tasks-tf #821).
//!
//! A host told about a room and not given its list honours, from the moment it serves the
//! room, every credential the room has withdrawn. `register` answers such a room `pending`
//! and retains the delivery ([`room_revocation::OutstandingDelivery`]); this sweeper is the
//! **single retry owner** of it:
//!
//! - each attempt delivers the **latest** list this agent holds, which keeps every live entry
//!   of the one first delivered;
//! - a host that answers with that list's head ends it (`inForce`), and so does a refusal —
//!   which is **never** repeated (item 5); a `stale` refusal, with no later list of this
//!   agent's own, is surfaced as the room's key possibly in more than one party's hands, at
//!   `warn` with `security_alert`;
//! - anything else (no answer, another head, no `admin` grant to present yet) keeps it, and
//!   the next attempt waits a capped exponential backoff with full jitter;
//! - a persona this agent cannot sign a request as — its DID document lists no key this
//!   agent holds under `authentication` (VTI-KEY-081), or no key of it is found held and
//!   active at all — is not retried on the climb a transient failure gets: the delivery is
//!   parked at the backoff's cap at once ([`Attempt::Unsignable`]), reported at `warn`, and
//!   its first park audited (`rooms.owner.register.redelivery-parked`). It is **kept, never
//!   dropped**: the host still lacks the list, and a "no key found" here cannot be told
//!   from a record that will read again (one being rotated, migrated or restored, or of a
//!   method this build does not resolve). Dropping it would leave a withdrawn credential
//!   honoured at the host for good; keeping it costs an hourly local read. Abandoning a
//!   delivery only on positive evidence that the persona is gone is left for later.
//!
//! Remote first and crash-safe: the record is written before the first delivery and removed
//! only after the host's answer, so a process that dies mid-delivery leaves it for the next
//! sweep — a repeat delivery is answered as accepted. The backoff lives in memory only: after
//! a restart every outstanding delivery is due at once, which is the right answer for a host
//! serving a room without its withdrawals.
//!
//! The deliveries are made as the persona the record names — the identity whose `admin` grant
//! the first delivery presented — under authority confined to that persona's own context: the
//! sweeper re-sends a list the room already signed, and signs nothing as the room.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use rand::RngExt as _;
use tokio::time::Instant;
use vti_common::acl::Role;

use crate::auth::AuthClaims;
use crate::operations::room_revocation::{self, OutstandingDelivery};
use crate::server::AppState;

use super::room_owner_group::{Delivery, HostCall, HostCallError};

/// How often the sweeper looks for a delivery that is due.
pub(crate) const SWEEP_INTERVAL: Duration = Duration::from_secs(30);
/// The first retry's ceiling; each further one doubles, up to [`BACKOFF_CAP`].
const BACKOFF_BASE: Duration = Duration::from_secs(30);
const BACKOFF_CAP: Duration = Duration::from_secs(60 * 60);

/// The audit actor of a redelivery: this agent, carrying on a delivery a caller started.
const ACTOR: &str = "vta:room-revocation-redelivery";

/// What one attempt came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// The host answered with the head of the list delivered. The record is gone.
    InForce { sequence: u64 },
    /// The host refused the list, with its code. The record is gone, and the list is not
    /// delivered again on its own.
    Refused { code: String },
    /// No usable answer. The record stays.
    Pending { why: String },
    /// This agent cannot sign a request as the persona the record names: its document lists
    /// no key held under `authentication`, or no key of it is found held and active. Nothing
    /// was sent. The record stays, and the next attempt waits [`BACKOFF_CAP`].
    Unsignable { why: String },
    /// Nothing left to deliver — the room's list is no longer held here. The record is gone.
    Nothing,
}

/// When each outstanding delivery is next due, and how many attempts it has failed.
#[derive(Default)]
pub(crate) struct Schedule {
    due: HashMap<(String, String), (u32, Instant)>,
    /// The deliveries parked at the cap ([`Attempt::Unsignable`]), so a park is audited
    /// once, when it begins, rather than at every hourly attempt.
    parked: HashSet<(String, String)>,
    /// The delivery rows of this sweeper's store that do not read and have been reported,
    /// so each is reported once while it stays unreadable — per store, not per process.
    unreadable: room_revocation::UnreadableDeliveries,
}

impl Schedule {
    /// Keep only what `outstanding` still holds: a delivery settled elsewhere — by
    /// `rooms/owner/revoke`, the operator's remedy for a parked one — is gone from the
    /// store, and a schedule kept for it would grow without end and, should the same room
    /// and host be parked again, keep that park from being audited.
    fn retain(&mut self, outstanding: &[OutstandingDelivery]) {
        let live: HashSet<(String, String)> = outstanding
            .iter()
            .map(|d| (d.room_id.clone(), d.host.clone()))
            .collect();
        self.due.retain(|k, _| live.contains(k));
        self.parked.retain(|k| live.contains(k));
    }

    #[cfg(test)]
    pub(crate) fn tracks(&self, room_id: &str, host: &str) -> bool {
        let key = (room_id.to_string(), host.to_string());
        self.due.contains_key(&key) || self.parked.contains(&key)
    }

    fn is_due(&self, d: &OutstandingDelivery, now: Instant) -> bool {
        self.due
            .get(&(d.room_id.clone(), d.host.clone()))
            .is_none_or(|(_, at)| *at <= now)
    }

    fn failed(&mut self, d: &OutstandingDelivery, now: Instant) {
        let entry = self
            .due
            .entry((d.room_id.clone(), d.host.clone()))
            .or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now + jittered(ceiling(entry.0));
        self.parked.remove(&(d.room_id.clone(), d.host.clone()));
    }

    /// Due again only after [`BACKOFF_CAP`], without jitter: a refusal no retry ends is
    /// not retried on the climb a transient one gets. True when the park begins here.
    fn park(&mut self, d: &OutstandingDelivery, now: Instant) -> bool {
        let key = (d.room_id.clone(), d.host.clone());
        let entry = self.due.entry(key.clone()).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        entry.1 = now + BACKOFF_CAP;
        self.parked.insert(key)
    }

    fn forget(&mut self, d: &OutstandingDelivery) {
        let key = (d.room_id.clone(), d.host.clone());
        self.due.remove(&key);
        self.parked.remove(&key);
    }
}

/// `min(cap, base * 2^(failures - 1))`, saturating.
fn ceiling(failures: u32) -> Duration {
    let factor = 1u32
        .checked_shl(failures.saturating_sub(1))
        .unwrap_or(u32::MAX);
    BACKOFF_BASE.saturating_mul(factor).min(BACKOFF_CAP)
}

/// Full jitter: uniform in `[0, ceiling]`, so deliveries to one host that failed together do
/// not retry together.
fn jittered(ceiling: Duration) -> Duration {
    let max_ms = u64::try_from(ceiling.as_millis()).unwrap_or(u64::MAX);
    if max_ms == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(rand::rng().random_range(0..=max_ms))
}

/// The sweeper's loop: every [`SWEEP_INTERVAL`], attempt every delivery that is due. Runs
/// until the task is dropped.
pub(crate) async fn redelivery_loop(state: AppState) {
    let mut schedule = Schedule::default();
    let mut deactivations = DeactivationSchedule::default();
    let mut tick = tokio::time::interval(SWEEP_INTERVAL);
    loop {
        tick.tick().await;
        if let Err(e) = redeliver_due(&state, &mut schedule, Instant::now()).await {
            tracing::warn!(error = %e,
                "could not read the outstanding revocation-list deliveries; retrying next sweep");
        }
        if let Err(e) = republish_due(&state, &mut deactivations, Instant::now()).await {
            tracing::warn!(error = %e,
                "could not read the retired rooms' unpublished deactivations; retrying next sweep");
        }
    }
}

/// When each retired room's unpublished deactivation is next due, and how many attempts it
/// has failed: the same capped, jittered backoff as a list's delivery.
#[derive(Default)]
pub(crate) struct DeactivationSchedule {
    due: HashMap<String, (u32, Instant)>,
}

/// `rooms/owner/retire/0.1` item 6: publish each retired room's deactivating entry to the
/// hosting service until it is accepted. This sweeper is the one retry owner for it as for
/// the final list's deliveries; the retire task makes one attempt and leaves the rest here.
/// Returns the rooms whose deactivation was accepted on this pass.
pub(crate) async fn republish_due(
    state: &AppState,
    schedule: &mut DeactivationSchedule,
    now: Instant,
) -> Result<Vec<String>, vti_common::error::AppError> {
    let unpublished =
        crate::operations::room_retirement::unpublished(&state.room_groups_ks).await?;
    let live: HashSet<&str> = unpublished.iter().map(|r| r.room_id.as_str()).collect();
    schedule.due.retain(|k, _| live.contains(k.as_str()));
    let Some(resolver) = state.did_resolver.clone() else {
        return Ok(Vec::new());
    };
    let mut accepted = Vec::new();
    for r in &unpublished {
        if schedule
            .due
            .get(&r.room_id)
            .is_some_and(|(_, at)| *at > now)
        {
            continue;
        }
        match super::room_owner_retire::publish(state, &resolver, &r.room_id).await {
            Ok(()) => {
                crate::operations::room_retirement::mark_published(
                    &state.room_groups_ks,
                    &r.room_id,
                )
                .await?;
                schedule.due.remove(&r.room_id);
                tracing::info!(room = %r.room_id,
                    "a retired room's deactivation was accepted by its hosting service");
                accepted.push(r.room_id.clone());
            }
            Err(e) => {
                let entry = schedule.due.entry(r.room_id.clone()).or_insert((0, now));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now + jittered(ceiling(entry.0));
                tracing::warn!(room = %r.room_id, error = %e,
                    "a retired room's deactivation is not yet published; retrying later");
            }
        }
    }
    Ok(accepted)
}

/// One sweep: attempt each outstanding delivery that is due, and schedule the ones still
/// pending. Returns what each attempt came to.
pub(crate) async fn redeliver_due(
    state: &AppState,
    schedule: &mut Schedule,
    now: Instant,
) -> Result<Vec<(OutstandingDelivery, Attempt)>, vti_common::error::AppError> {
    let mut out = Vec::new();
    let outstanding = room_revocation::outstanding_deliveries(
        &state.room_groups_ks,
        &state.audit_sink,
        &mut schedule.unreadable,
    )
    .await?;
    schedule.retain(&outstanding);
    for d in outstanding {
        if !schedule.is_due(&d, now) {
            continue;
        }
        let attempt = redeliver(state, &d).await;
        match &attempt {
            Attempt::Pending { why } => {
                schedule.failed(&d, now);
                tracing::info!(room = %d.room_id, host = %d.host, reason = %why,
                    "a room's revocation list is still pending at its host; retrying later");
            }
            Attempt::Unsignable { why } => {
                if schedule.park(&d, now) {
                    super::room_group::record(
                        state,
                        "rooms.owner.register.redelivery-parked",
                        &own_claims(),
                        &d.room_id,
                    )
                    .await;
                }
                tracing::warn!(room = %d.room_id, host = %d.host, persona = %d.persona,
                    reason = %why,
                    "a room's revocation list cannot be redelivered: this agent cannot sign a \
                     request as the persona it is delivered as. The host serves the room \
                     without its withdrawals until it can — the persona's DID document listing \
                     a key it holds under `authentication` — or until the owner delivers the \
                     list with rooms/owner/revoke; kept, retrying hourly");
            }
            _ => schedule.forget(&d),
        }
        out.push((d, attempt));
    }
    Ok(out)
}

/// One attempt at `d`: deliver the latest list held for the room to its host, as the persona
/// the record names, and settle the record by the host's answer.
pub(crate) async fn redeliver(state: &AppState, d: &OutstandingDelivery) -> Attempt {
    let room_id = d.room_id.as_str();
    let host = d.host.as_str();
    let groups = &state.room_groups_ks;
    let pending = |why: String| Attempt::Pending { why };

    let list = match room_revocation::held(groups, room_id).await {
        Ok(Some(l)) => l,
        Ok(None) => {
            if let Err(e) = room_revocation::drop_delivery(groups, room_id, host).await {
                return pending(format!("could not drop the delivery: {e}"));
            }
            return Attempt::Nothing;
        }
        Err(e) => return pending(e.to_string()),
    };
    let Some(resolver) = state.did_resolver.clone() else {
        return pending("this agent has no DID resolver configured".into());
    };
    let auth = match acting_as(state, &d.persona).await {
        Ok(a) => a,
        Err(Acting::Failed(why)) => return pending(why),
        // Never dropped on this: see the module docs.
        Err(Acting::Unheld(why)) => return Attempt::Unsignable { why },
    };
    let host_call =
        match HostCall::for_persona(state, &auth, &resolver, room_id, Some(&d.persona)).await {
            Ok(h) => h,
            Err(HostCallError::NoRequestKey(why)) => return Attempt::Unsignable { why },
            Err(HostCallError::Other(e)) => {
                return pending(format!("no `admin` grant to deliver with: {e}"));
            }
        };
    let presentation = match host_call.presentation_as_admin().await {
        Ok(p) => p,
        Err(e) => return pending(format!("could not present the `admin` grant: {e}")),
    };
    match host_call.deliver_list(host, &list, &presentation).await {
        // `deliver_list` settles the record when the host answers with this list's head.
        Delivery::Accepted { .. } => {
            super::room_group::record(state, "rooms.owner.register.redelivered", &auth, room_id)
                .await;
            tracing::info!(room = %room_id, %host, sequence = list.sequence(),
                "a room's revocation list is now in force at its host");
            Attempt::InForce {
                sequence: list.sequence(),
            }
        }
        Delivery::Refused { code, reason } => {
            // Item 5: never delivered again on its own. `deliver_list` has already surfaced
            // `stale` as the room's key possibly in more than one party's hands, when this
            // agent holds no later list of its own.
            if let Err(e) = room_revocation::drop_delivery(groups, room_id, host).await {
                return pending(format!(
                    "the host refused, and the delivery could not be dropped: {e}"
                ));
            }
            tracing::warn!(room = %room_id, %host, %code, %reason,
                "a host refused a room's revocation list on redelivery; it is not delivered \
                 again on its own, and the host serves the room without its withdrawals");
            super::room_group::record(
                state,
                "rooms.owner.register.redelivery-refused",
                &auth,
                room_id,
            )
            .await;
            Attempt::Refused { code }
        }
        Delivery::Unreachable(why) => pending(why),
    }
}

/// This agent's own authority: an unrestricted administrator, as [`ACTOR`].
fn own_claims() -> AuthClaims {
    AuthClaims {
        did: ACTOR.to_string(),
        role: Role::Admin,
        allowed_contexts: Vec::new(),
        session_id: ACTOR.to_string(),
        ..Default::default()
    }
}

/// Why a redelivery cannot act as the persona a record names.
enum Acting {
    /// No key of the persona is found held and active under either relationship. Not proof
    /// that the persona is gone — a record being rotated, migrated or restored, or a method
    /// this build does not resolve, reads the same — so it parks, and is never dropped.
    Unheld(String),
    /// A read that failed, or a record gone between two reads. Retried.
    Failed(String),
}

/// The authority a redelivery acts under: an administrator of exactly the context the
/// persona's key lives in — the persona's own scope and no wider. A key in no context is one
/// only an unrestricted administrator reaches, which is what this agent's own authority is.
async fn acting_as(state: &AppState, persona: &str) -> Result<AuthClaims, Acting> {
    use crate::operations::persona::{PersonaStores, Relationship, persona_key_for};
    let own = own_claims();
    let stores = PersonaStores::from_state(state);
    let failed = |e: vti_common::error::AppError| Acting::Failed(e.to_string());
    // Held is held under either relationship: a persona whose document lists its key under
    // `authentication` alone is still this agent's, and is the one that can deliver.
    let key = match persona_key_for(stores, &own, persona, Relationship::AssertionMethod)
        .await
        .map_err(failed)?
    {
        Some(k) => k,
        None => persona_key_for(stores, &own, persona, Relationship::Authentication)
            .await
            .map_err(failed)?
            .ok_or_else(|| {
                Acting::Unheld(format!("this agent finds no held key for `{persona}`"))
            })?,
    };
    let record = state
        .keys_ks
        .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&key.key_id))
        .await
        .map_err(|e| Acting::Failed(e.to_string()))?;
    let context = match record {
        Some(r) => r.context_id,
        // A `did:webvh` persona's key is named for its verification method, and its record
        // carries its context too; a key with no record here is not one to act as.
        // Found by the read before: a record renamed or moved since, which the next sweep
        // reads again.
        None => return Err(Acting::Failed(format!("no key record for `{persona}`"))),
    };
    Ok(AuthClaims {
        allowed_contexts: context.into_iter().collect(),
        ..own
    })
}
