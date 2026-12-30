//! Completing a move to a new key that was interrupted.
//!
//! `acl/swap-key` and `vtc/members/rotate` move the ACL entry in one batch, and
//! then carry over what is kept elsewhere. A crash, or a caller who hangs up, in
//! between leaves the entry at the new DID and the rest at the old one, and a
//! rotation without its audit row. The move left a record of itself
//! ([`super::moves::Pending`]); this carries out what is missing. Every part can
//! be done twice.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::{info, warn};
use vtc_audit::{AuditEvent, DidRotatedData};

use super::moves::{self, Pending};
use crate::auth::session::now_epoch;
use crate::error::AppError;
use crate::server::AppState;

/// A move may still be under way for this long; the sweeper leaves it alone.
pub(crate) const UNDER_WAY: Duration = Duration::from_secs(120);

/// An audit row this near a move is that move's: a swap is audited just before
/// it is made, a rotation once it is done.
const SAME_MOVE_SECS: u64 = 120;

/// Complete every move that was interrupted at least `after` ago. One that
/// cannot be completed is logged and stays for the next pass.
pub(crate) async fn finish_moves(state: &AppState, after: Duration) -> Result<(), AppError> {
    let now = now_epoch();
    for (old, pending) in moves::pending(&state.acl_ks).await? {
        if now.abs_diff(pending.at) < after.as_secs() {
            continue;
        }
        match finish(state, &old, &pending).await {
            Ok(()) => info!(%old, new = %pending.to, "completed an interrupted move to a new key"),
            Err(e) => {
                warn!(%old, new = %pending.to, error = %e, "a move to a new key is not complete yet")
            }
        }
    }
    Ok(())
}

async fn finish(state: &AppState, old: &str, p: &Pending) -> Result<(), AppError> {
    // Where the entry is now: it may have moved on, or be gone.
    if let Some(now) = moves::moved_to(&state.acl_ks, old).await? {
        {
            let _admin_set = crate::ceremony::lock_admin_set().await;
            carry_membership(state, old, &now).await?;
        }
        super::delegation::repoint(state, old, &now).await?;
        crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, old).await?;
    }
    audit_if_missing(state, old, p).await?;
    moves::settle(&state.acl_ks, old, &p.to).await
}

/// Move what is the member's own, their record and directory card, from `old`
/// to `now`. The caller holds the admin set lock.
async fn carry_membership(state: &AppState, old: &str, now: &str) -> Result<(), AppError> {
    use crate::members::storage::{MemberMove, move_member};
    if move_member(&state.members_ks, old, now).await? == MemberMove::TargetExists {
        warn!(%old, new = %now, "the member record could not follow the entry: there is one already");
    }
    let dir = state.directory.ks();
    if crate::directory::cards::entry_of(dir, now).await?.is_some() {
        return Ok(());
    }
    crate::directory::cards::rotate(dir, old, now).await
}

/// Before `did`'s entry goes: what an interrupted move left under an earlier DID
/// is the same member's, and leaves with them. The caller holds the admin set
/// lock.
pub(crate) async fn carry_before_departure(state: &AppState, did: &str) -> Result<(), AppError> {
    for (old, _) in moves::pending(&state.acl_ks).await? {
        if moves::moved_to(&state.acl_ks, &old).await?.as_deref() == Some(did) {
            carry_membership(state, &old, did).await?;
        }
    }
    Ok(())
}

async fn audit_if_missing(state: &AppState, old: &str, p: &Pending) -> Result<(), AppError> {
    let near = |at: SystemTime| {
        at.duration_since(UNIX_EPOCH)
            .is_ok_and(|t| t.as_secs().abs_diff(p.at) <= SAME_MOVE_SECS)
    };
    let history =
        crate::audit_index::member_history(&state.audit_ks, &state.audit_index_ks).await?;
    if history
        .moves
        .iter()
        .any(|m| m.from == old && m.to == p.to && near(m.at))
    {
        return Ok(());
    }
    let Some(writer) = state.audit_writer.as_ref() else {
        return Err(AppError::Internal("the audit log is not available".into()));
    };
    let entry = super::get_acl_entry(&state.acl_ks, &p.to).await?;
    writer
        .write(
            &p.to,
            Some(old),
            AuditEvent::DidRotated(DidRotatedData {
                old_did: old.to_string(),
                new_did: p.to.clone(),
                method: p.to.splitn(3, ':').take(2).collect::<Vec<_>>().join(":"),
                vmc_id: None,
                role_vac_id: None,
                prior_role: entry.map(|e| e.role.to_string()),
                rotation_reason: None,
            }),
        )
        .await?;
    Ok(())
}
