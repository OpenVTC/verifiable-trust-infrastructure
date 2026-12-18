//! A key-role provisioning's admin rollover, owed once its answer is recorded
//! (#3387 review, S1, L1).
//!
//! With an `adminTemplate`, the holder's ephemeral `did:key` gives way to the
//! VTA-minted admin: by the granter's hand-off marker (VTI-ACL-054 – 056,
//! [`exercise_handoff`]), which writes the successor and removes the holder's
//! entry in one step, or, for a holder entry without one, by retiring the
//! holder after the successor was granted. Either way the holder stops
//! authenticating, so a key-role provisioning does it only **after** its
//! sealed answer is recorded: until then a lost response, or a process dying
//! between the grant and the seal, leaves the holder able to send the same
//! request again and be answered (R2.1: the hand-off is the local half that
//! follows the remote effect, the recorded bundle). The hand-off is checked
//! in full before anything is minted or sealed ([`check_handoff`]), so the
//! answer it follows names a successor the marker admits; the commit checks
//! everything again, and the VTI-ACL-055 cap holds there.
//!
//! What is owed is recorded in the same batch as the answer
//! (`rollover:<holder>\0<request id>`, [`PendingRollover`]) and removed once
//! done. It is settled by the request that recorded it, by a resubmission
//! answered with the recorded bundle, or — when neither did it — by the
//! reconciler ([`settle_pending`]): at once after a failed attempt (the holder
//! has its answer, so nothing waits), and [`ROLLOVER_GRACE_SECS`] after the
//! record when no attempt was made (a process that died before it, whose
//! holder may still resubmit for the answer). Every step is idempotent: an
//! entry already handed off or retired settles it.
//!
//! **Terminal failures** (#3388 review, L2): a hand-off whose marked entry
//! or whose granter's recorded authority has expired can never be exercised
//! again (VTI-ACL-055), and neither can one whose entry no longer carries the
//! marker the answer was checked against (L3: [`HandOffBinding`]) — a later
//! re-grant of the same holder DID is another operator decision, never this
//! answer's. Those are alerted and audited once, with the grant the operator
//! must make by hand, and the row is dropped; every other failure is retried.
//!
//! **The limit**: once the hand-off or the retirement has happened the holder
//! no longer authenticates, so a response lost **after** it cannot be fetched
//! again by that holder, though the bundle is kept for the hour. Keeping the
//! holder's entry past the hand-off would break the hand-off's single atomic
//! step (VTI-ACL-056), and leave a standing admin key with nothing to retire it.
//!
//! [`exercise_handoff`]: crate::operations::acl::exercise_handoff
//! [`check_handoff`]: crate::operations::acl::check_handoff

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::ProvisionIntegrationDeps;
use crate::acl::{AclEntry, Capability, Role, get_acl_entry};
use crate::audit;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::acl::HandOffSuccessor;
use crate::operations::did_webvh::key_roles::{ROLLOVER_PREFIX, rollover_key};
use vti_common::store::Batch;

/// How long after its answer is recorded a rollover nobody attempted waits
/// for a resubmission before the reconciler performs it: long enough for a
/// client to send the request again after a lost response, short against the
/// hand-off entry's own expiry (an hour, as granted), after which the hand-off
/// can no longer be exercised.
pub(crate) const ROLLOVER_GRACE_SECS: i64 = 300;

/// The audit channel of a rollover.
const CHANNEL: &str = "provision-integration";

/// An admin rollover still owed (`rollover:<holder>\0<request id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PendingRollover {
    /// The holder's ephemeral DID, which gives way.
    pub holder: String,
    /// The VTA-minted admin the bundle names.
    pub admin_did: String,
    /// The context provisioned into.
    pub context: String,
    /// The successor, when the holder hands off under the granter's marker;
    /// `None` when its entry is retired after the successor was granted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<HandOffSpec>,
    /// The hand-off marker the successor was checked against before the
    /// seal: only that marker is exercised (#3388 review, L3). `None` on a
    /// retirement, and on a row recorded before this member existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<HandOffBinding>,
    /// Unix seconds the answer was recorded.
    pub recorded_at: i64,
    /// Unix seconds of the last attempt that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempted_at: Option<i64>,
}

/// Which hand-off marker a rollover was checked against: its granter and
/// when it was set, and when the marked entry was created. A re-grant of the
/// same holder DID writes a new entry and a new marker, so a row still owed
/// never exercises it (#3388 review, L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HandOffBinding {
    pub granted_by: String,
    pub granted_at: u64,
    pub entry_created_at: u64,
}

impl HandOffBinding {
    /// The binding of `entry`'s marker; `None` when it carries none.
    pub(crate) fn of(entry: &AclEntry) -> Option<Self> {
        entry.handoff.as_ref().map(|m| Self {
            granted_by: m.granted_by.clone(),
            granted_at: m.granted_at,
            entry_created_at: entry.created_at,
        })
    }
}

/// What a hand-off's successor holds, as checked before the seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct HandOffSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub allowed_contexts: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

impl HandOffSpec {
    pub(crate) fn of(successor: &HandOffSuccessor) -> Self {
        Self {
            label: successor.label.clone(),
            allowed_contexts: successor.allowed_contexts.clone(),
            capabilities: successor.capabilities.clone(),
        }
    }

    fn successor(&self, admin_did: &str) -> HandOffSuccessor {
        HandOffSuccessor {
            did: admin_did.to_string(),
            role: Role::Admin,
            label: self.label.clone(),
            allowed_contexts: self.allowed_contexts.clone(),
            capabilities: self.capabilities.clone(),
        }
    }
}

/// Settle the rollover recorded for `holder`'s request `request_id`, now: the
/// request that recorded its answer, or a resubmission answered with it.
/// `auth` is the holder's own, as it authenticated. `false` when none is
/// recorded (none was owed, or it is done).
pub(super) async fn settle_now(
    state: &ProvisionIntegrationDeps,
    auth: &AuthClaims,
    holder: &str,
    request_id: &str,
) -> Result<bool, AppError> {
    let key = rollover_key(holder, request_id);
    let Some(raw) = state.dids_plans_ks.get_raw(key.clone()).await? else {
        return Ok(false);
    };
    let rollover = read(&raw)?;
    settle(state, Some(auth), key, raw, rollover).await;
    Ok(true)
}

/// Settle every rollover still owed that is due at `now`: one that failed
/// (retried on every pass, L1), or one recorded [`ROLLOVER_GRACE_SECS`] ago
/// that nobody attempted. Called by the reconciler on each pass. Returns how
/// many were settled.
pub async fn settle_pending(state: &ProvisionIntegrationDeps, now: i64) -> Result<usize, AppError> {
    let mut settled = 0;
    for (key, raw) in state.dids_plans_ks.prefix_iter_raw(ROLLOVER_PREFIX).await? {
        let rollover = match read(&raw) {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "an owed admin rollover cannot be read; it is kept");
                continue;
            }
        };
        let due = rollover.attempted_at.is_some()
            || now.saturating_sub(rollover.recorded_at) >= ROLLOVER_GRACE_SECS;
        if !due {
            continue;
        }
        let key = String::from_utf8_lossy(&key).into_owned();
        if settle(state, None, key, raw, rollover).await {
            settled += 1;
        }
    }
    Ok(settled)
}

fn read(raw: &[u8]) -> Result<PendingRollover, AppError> {
    serde_json::from_slice(raw)
        .map_err(|e| AppError::Internal(format!("an owed admin rollover: {e}")))
}

/// Perform `rollover` and drop its row; on failure, alert, audit and record
/// the attempt, so the reconciler retries it. `true` when done.
async fn settle(
    state: &ProvisionIntegrationDeps,
    auth: Option<&AuthClaims>,
    key: String,
    raw: Vec<u8>,
    rollover: PendingRollover,
) -> bool {
    match perform(state, auth, &rollover).await {
        Ok(Performed::Done) => {
            drop_row(state, key, raw).await;
            true
        }
        Ok(Performed::Never(reason)) => {
            let PendingRollover {
                holder,
                admin_did,
                context,
                ..
            } = &rollover;
            // Alerted once: the row goes, so no later pass repeats it.
            error!(
                security_alert = true,
                from = %holder,
                to = %admin_did,
                context = %context,
                reason = %reason,
                "the bundle is sealed, and the admin rollover can never be completed: \
                 {reason}. The bundle names {admin_did}, which has no entry here; grant it \
                 with `pnm acl create --did {admin_did} --role admin --contexts {context}` \
                 if it should administer, and remove {holder} with `pnm acl delete {holder}` \
                 if it still has an entry. It is not retried"
            );
            let detail = format!("never completed: {reason}");
            audit::record_with_detail_best_effort(
                &state.audit,
                "acl.handoff",
                holder,
                Some(admin_did),
                "failure",
                Some(CHANNEL),
                Some(context),
                Some(&detail),
            )
            .await;
            drop_row(state, key, raw).await;
            false
        }
        Err(e) => {
            let PendingRollover {
                holder,
                admin_did,
                context,
                ..
            } = &rollover;
            error!(
                security_alert = true,
                from = %holder,
                to = %admin_did,
                context = %context,
                error = %e,
                "the bundle is sealed, and the admin rollover could not be completed; it is \
                 retried on every reconciler pass. Until then {holder} keeps its entry: \
                 remove it with `pnm acl delete {holder}` if it must stop now"
            );
            let action = if rollover.handoff.is_some() {
                "acl.handoff"
            } else {
                "acl.swap"
            };
            audit::record_best_effort(
                &state.audit,
                action,
                holder,
                Some(admin_did),
                "failure",
                Some(CHANNEL),
                Some(context),
            )
            .await;
            let attempted = PendingRollover {
                attempted_at: Some(crate::clock::now_secs()),
                ..rollover
            };
            let mut batch = Batch::new();
            batch.require_unchanged(key.clone(), raw);
            match batch.insert(key, &attempted) {
                Ok(_) => {
                    if let Err(e) = state.dids_plans_ks.apply_batch(batch).await {
                        warn!(error = %e, "a failed admin rollover's attempt was not recorded; \
                             the reconciler performs it after its grace");
                    }
                }
                Err(e) => warn!(error = %e, "a failed admin rollover's attempt was not recorded"),
            }
            false
        }
    }
}

/// Drop a settled rollover's row, over the bytes it was read as.
async fn drop_row(state: &ProvisionIntegrationDeps, key: String, raw: Vec<u8>) {
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), raw);
    batch.remove(key);
    if let Err(e) = state.dids_plans_ks.apply_batch(batch).await {
        warn!(error = %e, "a settled admin rollover's record could not be dropped; the \
             next pass settles it again, which changes nothing");
    }
}

/// How a rollover ended.
#[derive(Debug)]
enum Performed {
    /// Done, now or earlier.
    Done,
    /// Can never succeed (#3388 review, L2, L3): why.
    Never(String),
}

/// Why the hand-off `binding` names can no longer be exercised from `entry`
/// at `now`, if it cannot: the entry carries another marker than the one the
/// answer was checked against, or the marked entry or the granter's recorded
/// authority expired (VTI-ACL-055). `None` for an entry with no marker. Pure.
pub(crate) fn never_exercisable(
    entry: &AclEntry,
    binding: Option<&HandOffBinding>,
    now: u64,
) -> Option<String> {
    let marker = entry.handoff.as_ref()?;
    if let Some(b) = binding
        && HandOffBinding::of(entry).as_ref() != Some(b)
    {
        return Some(format!(
            "the holder's entry carries a hand-off granted by {} at {}, not the one this \
             answer was checked against (granted by {} at {})",
            marker.granted_by, marker.granted_at, b.granted_by, b.granted_at
        ));
    }
    if entry.is_expired(now) {
        return Some("the holder's hand-off entry has expired".into());
    }
    if marker.bound.expires_at.is_some_and(|t| t <= now) {
        return Some("the granter's authority the hand-off is bounded by has expired".into());
    }
    None
}

/// The rollover itself, idempotently.
async fn perform(
    state: &ProvisionIntegrationDeps,
    auth: Option<&AuthClaims>,
    rollover: &PendingRollover,
) -> Result<Performed, AppError> {
    let PendingRollover {
        holder,
        admin_did,
        context,
        handoff,
        marker,
        ..
    } = rollover;
    if holder == admin_did {
        return Ok(Performed::Done);
    }
    let Some(spec) = handoff else {
        return super::retire_ephemeral_after_rollover(state, holder, admin_did, context)
            .await
            .map(|()| Performed::Done);
    };
    let Some(entry) = get_acl_entry(&state.acl_ks, holder).await? else {
        // Exercised already — by another settle — or the entry is gone.
        if get_acl_entry(&state.acl_ks, admin_did).await?.is_none() {
            error!(
                security_alert = true,
                from = %holder,
                to = %admin_did,
                context = %context,
                "the holder's hand-off entry is gone and its successor was never written: the \
                 bundle names an admin with no entry here. Grant it with `pnm acl create --did \
                 {admin_did} --role admin --contexts {context}`"
            );
        }
        return Ok(Performed::Done);
    };
    if entry.handoff.is_none() {
        error!(
            security_alert = true,
            from = %holder,
            to = %admin_did,
            context = %context,
            "the holder's entry no longer carries the hand-off marker it was provisioned under, \
             so its successor cannot be written from it; grant {admin_did} and remove {holder} \
             by hand"
        );
        return Ok(Performed::Done);
    }
    if let Some(reason) = never_exercisable(&entry, marker.as_ref(), crate::clock::now_secs_u64()) {
        return Ok(Performed::Never(reason));
    }
    let claims = match auth {
        Some(a) => a.clone(),
        None => claims_of(&entry),
    };
    match crate::operations::acl::exercise_handoff(
        &state.acl_ks,
        &state.audit,
        &state.keys_ks,
        &state.contexts_ks,
        &claims,
        spec.successor(admin_did),
        CHANNEL,
        Some(context),
    )
    .await
    {
        Ok(_) => {
            // The rollover carries the ephemeral's key namespace to its
            // successor (keys/_shared/0.2 CONVENTIONS §6.2 item 3).
            crate::operations::keys::owners::carry_owner_namespace(
                &state.keys_ks,
                holder,
                admin_did,
            )
            .await;
            info!(from = %holder, to = %admin_did, context = %context,
                "provision-integration handed the holder off to its successor after the answer");
            Ok(Performed::Done)
        }
        // A concurrent settle won: done.
        Err(e) => {
            if get_acl_entry(&state.acl_ks, holder).await?.is_none()
                && get_acl_entry(&state.acl_ks, admin_did).await?.is_some()
            {
                Ok(Performed::Done)
            } else {
                Err(e)
            }
        }
    }
}

/// The holder's authority as its stored entry gives it (as every bearer
/// request reads it, never a token's claims): for the reconciler, which acts
/// on the holder's recorded request with no session of its.
fn claims_of(entry: &AclEntry) -> AuthClaims {
    AuthClaims {
        did: entry.did.clone(),
        role: entry.role.clone(),
        allowed_contexts: entry.allowed_contexts.clone(),
        session_id: "system:provision-rollover".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: Vec::new(),
        acr: String::new(),
    }
}
