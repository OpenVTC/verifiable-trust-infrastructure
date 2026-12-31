//! A key-role provisioning's admin rollover, owed once its answer is recorded
//! (#3387 review, S1, L1).
//!
//! With an `adminTemplate`, the holder's ephemeral `did:key` gives way to the
//! VTA-minted admin: by rotating the holder's bootstrap entry (one with
//! `claimBy`, VTI-CLT-014) onto it and clearing `claimBy`
//! ([`rotate_claim_onto`], VTI-CLT-029), which moves the entry in one step,
//! or, where an operator asked on the holder's behalf, by retiring the holder
//! after the successor was granted. Either way the holder stops
//! authenticating, so a key-role provisioning does it only **after** its
//! sealed answer is recorded: until then a lost response, or a process dying
//! between the grant and the seal, leaves the holder able to send the same
//! request again and be answered (R2.1: the rotation is the local half that
//! follows the remote effect, the recorded bundle). The rotation is checked
//! in full before anything is minted or sealed ([`check_claim_rotation`]), so
//! the answer it follows names a successor the bootstrap entry admits; the
//! commit checks everything again.
//!
//! What is owed is recorded in the same batch as the answer
//! (`rollover:<holder>\0<request id>`, [`PendingRollover`]) and removed once
//! done. It is settled by the request that recorded it, by a resubmission
//! answered with the recorded bundle, or — when neither did it — by the
//! reconciler ([`settle_pending`]): at once after a failed attempt (the holder
//! has its answer, so nothing waits), and [`ROLLOVER_GRACE_SECS`] after the
//! record when no attempt was made (a process that died before it, whose
//! holder may still resubmit for the answer). Every step is idempotent: an
//! entry already rotated or retired settles it.
//!
//! **Terminal failures** (#3388 review, L2): a rotation whose bootstrap entry
//! has lapsed can never be made (VTI-ACL-004), and neither can one whose entry
//! is no longer the bootstrap entry the answer was checked against (L3:
//! [`ClaimBinding`]) — a later re-grant of the same holder DID is another
//! operator decision, never this answer's. Those are alerted and audited
//! once, with the grant the operator must make by hand, and the row is
//! dropped; every other failure is retried.
//!
//! **The limit**: once the rotation or the retirement has happened the holder
//! no longer authenticates, so a response lost **after** it cannot be fetched
//! again by that holder, though the bundle is kept for the hour. Keeping the
//! holder's entry past the rotation would break its single atomic step
//! (VTI-CLT-025), and leave a standing admin key with nothing to retire it.
//!
//! Rows recorded before the hand-off was withdrawn (VTI-ACL-054 – 058) keep
//! their stored shape: `handoff` now names the claim rotation's successor,
//! and `marker` the bootstrap entry it was checked against. The boot
//! migration turned every marked entry into a bootstrap entry, so an owed row
//! settles as a claim rotation.
//!
//! [`rotate_claim_onto`]: crate::operations::acl::rotate_claim_onto
//! [`check_claim_rotation`]: crate::operations::acl::check_claim_rotation

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use super::ProvisionIntegrationDeps;
use crate::acl::{AclEntry, Capability, Role, get_acl_entry};
use crate::audit;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::acl::ClaimSuccessor;
use crate::operations::did_webvh::key_roles::{ROLLOVER_PREFIX, rollover_key};
use vti_common::store::Batch;

/// How long after its answer is recorded a rollover nobody attempted waits
/// for a resubmission before the reconciler performs it: long enough for a
/// client to send the request again after a lost response, short against the
/// bootstrap entry's claim window (an hour, as granted), after which it can no
/// longer be claimed.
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
    /// The successor, when the holder's bootstrap entry is rotated onto it;
    /// `None` when its entry is retired after the successor was granted.
    /// Stored as `handoff`, its name before the hand-off was withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handoff: Option<ClaimSpec>,
    /// The bootstrap entry the successor was checked against before the seal:
    /// only that entry is claimed (#3388 review, L3). `None` on a retirement,
    /// and on a row recorded before this member existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marker: Option<ClaimBinding>,
    /// Unix seconds the answer was recorded.
    pub recorded_at: i64,
    /// Unix seconds of the last attempt that failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempted_at: Option<i64>,
}

/// Which bootstrap entry a rollover was checked against: its writer and when
/// it was created (`granted_by` / `granted_at`, the hand-off marker's names
/// for them before it was withdrawn), and its creation time. A re-grant of
/// the same holder DID writes a new entry, so a row still owed never claims
/// it (#3388 review, L3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClaimBinding {
    pub granted_by: String,
    pub granted_at: u64,
    pub entry_created_at: u64,
}

impl ClaimBinding {
    /// The binding of a bootstrap `entry`; `None` when it has no claim window.
    pub(crate) fn of(entry: &AclEntry) -> Option<Self> {
        entry.is_unclaimed().then(|| Self {
            granted_by: entry.created_by.clone(),
            granted_at: entry.created_at,
            entry_created_at: entry.created_at,
        })
    }
}

/// What a claim rotation's successor holds, as checked before the seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ClaimSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default)]
    pub allowed_contexts: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
}

impl ClaimSpec {
    pub(crate) fn of(successor: &ClaimSuccessor) -> Self {
        Self {
            label: successor.label.clone(),
            allowed_contexts: successor.allowed_contexts.clone(),
            capabilities: successor.capabilities.clone(),
        }
    }

    fn successor(&self, admin_did: &str) -> ClaimSuccessor {
        ClaimSuccessor {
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
                "acl.swap",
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
            let action = "acl.swap";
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

/// Why the claim `binding` names can no longer be made from `entry` at `now`,
/// if it cannot: the entry is not the bootstrap entry the answer was checked
/// against, or it has lapsed (VTI-ACL-004). `None` for an entry with no claim
/// window. Pure.
pub(crate) fn never_exercisable(
    entry: &AclEntry,
    binding: Option<&ClaimBinding>,
    now: u64,
) -> Option<String> {
    if !entry.is_unclaimed() {
        return None;
    }
    if let Some(b) = binding
        && b.entry_created_at != entry.created_at
    {
        return Some(format!(
            "the holder's entry was created at {}, not the bootstrap entry this answer was \
             checked against (created at {})",
            entry.created_at, b.entry_created_at
        ));
    }
    if entry.is_suspended() {
        return Some("the holder's bootstrap entry is suspended (VTI-ACL-075)".into());
    }
    if entry.is_expired(now) {
        return Some("the holder's bootstrap entry has lapsed".into());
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
        // Claimed already — by another settle — or the entry is gone.
        if get_acl_entry(&state.acl_ks, admin_did).await?.is_none() {
            error!(
                security_alert = true,
                from = %holder,
                to = %admin_did,
                context = %context,
                "the holder's bootstrap entry is gone and its successor was never written: the \
                 bundle names an admin with no entry here. Grant it with `pnm acl create --did \
                 {admin_did} --role admin --contexts {context}`"
            );
        }
        return Ok(Performed::Done);
    };
    if !entry.is_unclaimed() {
        error!(
            security_alert = true,
            from = %holder,
            to = %admin_did,
            context = %context,
            "the holder's entry no longer carries the claim window it was provisioned under, \
             so it cannot be rotated onto its successor; grant {admin_did} and remove {holder} \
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
    match crate::operations::acl::rotate_claim_onto(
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
                "provision-integration claimed the holder's bootstrap entry onto its successor \
                 after the answer");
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
