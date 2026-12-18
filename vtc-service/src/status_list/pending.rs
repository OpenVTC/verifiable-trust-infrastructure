//! Reservations not yet settled (rev3397 L-B).
//!
//! [`super::reserve`] hands a slot out under the status-list lock and the
//! credential naming it is signed afterwards, outside the lock (S3). Until the
//! credential's owner is recorded ([`confirm_issued`]) or the failure settled
//! ([`super::settle_unissued`]), the reservation is written down here, at
//! `status_list_pending:<purpose>:<slot>` in the status-list keyspace.
//!
//! A process that dies in between leaves the row behind. At boot,
//! [`sweep`] settles each one before anything is served: a slot whose owner was
//! recorded (a member's `status_list_index`, an invitation's `slot`) was
//! issued, and only the row goes; any other slot is **kept** exactly as
//! `settle_unissued` keeps one after an ambiguous failure — its bit set,
//! counted in `keptSlots`, alerted — because whether the VTA signed a
//! credential naming it before the process died cannot be known. Without the
//! row such a slot stayed assigned with its bit clear, so a credential the VTA
//! may have signed for it would read valid and could never be revoked.
//!
//! The row is written before the list row marks the slot assigned, so a slot
//! is never assigned by a reservation with no row (a row whose slot is not
//! assigned is dropped by the sweep).

use std::collections::HashSet;

use affinidi_status_list::StatusPurpose;
use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// Prefix every pending-reservation row sits under. Distinct from
/// [`super::STATUS_LIST_PREFIX`] (`status_lists:`), so list iteration never
/// reads one.
pub const PENDING_PREFIX: &str = "status_list_pending:";

/// One reservation whose credential's issuance is not settled yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingReservation {
    purpose: StatusPurpose,
    slot: u32,
    /// The list [`super::reserve`] handed the slot out of.
    list_credential_id: String,
    /// Seconds since the epoch, for the operator reading an alert.
    reserved_at: u64,
}

fn key(purpose: &StatusPurpose, slot: u32) -> String {
    format!("{PENDING_PREFIX}{purpose}:{slot}")
}

/// Write the reservation down. Called by [`super::reserve`] under the
/// status-list lock, before the list row records the slot as assigned.
pub(super) async fn record(
    ks: &KeyspaceHandle,
    purpose: &StatusPurpose,
    slot: u32,
    list_credential_id: &str,
) -> Result<(), AppError> {
    let reserved_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ks.insert(
        key(purpose, slot),
        &PendingReservation {
            purpose: purpose.clone(),
            slot,
            list_credential_id: list_credential_id.to_string(),
            reserved_at,
        },
    )
    .await
}

/// Drop the row once the reservation is settled. A failure is logged: the
/// boot sweep finds the row again and settles it from what is recorded then.
pub(super) async fn forget(ks: &KeyspaceHandle, purpose: &StatusPurpose, slot: u32) {
    if let Err(e) = ks.remove(key(purpose, slot)).await {
        tracing::warn!(
            purpose = %purpose,
            slot,
            error = %e,
            "a settled status-list reservation's record could not be dropped; the boot \
             sweep will settle it again"
        );
    }
}

/// The credential naming `slot` was issued and its owner recorded (the
/// member's `status_list_index`, the invitation's `slot`): the reservation is
/// settled. Call it only **after** that record is written, so the boot sweep
/// never mistakes an issued slot for an abandoned one.
pub async fn confirm_issued(ks: &KeyspaceHandle, purpose: StatusPurpose, slot: u32) {
    forget(ks, &purpose, slot).await;
}

/// What the boot sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SweepOutcome {
    /// Rows whose slot was recorded as issued, or needed nothing; dropped.
    pub settled: usize,
    /// Slots kept: bit set, counted, alerted.
    pub kept: usize,
    /// Rows left for the next boot because a write failed.
    pub left: usize,
}

/// Settle every reservation a process left behind (rev3397 L-B). Run at boot,
/// after the lists are provisioned and before anything is served, so no
/// issuance is in flight. `members_ks` and `invitations_ks` say which slots
/// were issued: a member's `status_list_index` or an invitation's `slot` on the
/// revocation list (the only list [`super::reserve`]'s callers reserve from).
pub async fn sweep(
    ks: &KeyspaceHandle,
    members_ks: &KeyspaceHandle,
    invitations_ks: &KeyspaceHandle,
) -> Result<SweepOutcome, AppError> {
    let rows = ks
        .prefix_iter_raw(PENDING_PREFIX.as_bytes().to_vec())
        .await?;
    let mut outcome = SweepOutcome::default();
    if rows.is_empty() {
        return Ok(outcome);
    }
    let issued = issued_revocation_slots(members_ks, invitations_ks).await?;
    for (raw_key, value) in rows {
        let row: PendingReservation = match serde_json::from_slice(&value) {
            Ok(row) => row,
            Err(e) => {
                tracing::error!(
                    security_alert = true,
                    event = "status_list_pending_unreadable",
                    key = %String::from_utf8_lossy(&raw_key),
                    error = %e,
                    "a pending status-list reservation's record cannot be read; it is left \
                     in place for an operator"
                );
                outcome.left += 1;
                continue;
            }
        };
        let owned = row.purpose == StatusPurpose::Revocation && issued.contains(&row.slot);
        match settle(ks, &row, owned).await {
            Ok(Settled::Dropped) => {
                forget(ks, &row.purpose, row.slot).await;
                outcome.settled += 1;
            }
            Ok(Settled::Kept(kept_slots)) => {
                tracing::warn!(
                    security_alert = true,
                    event = "status_list_slot_kept",
                    purpose = %row.purpose,
                    slot = row.slot,
                    kept_slots,
                    reserved_at = row.reserved_at,
                    "a status-list slot was reserved for a credential and the process stopped \
                     before its issuance was settled: the VTA may have signed a credential \
                     naming it, so its bit is set and it is never handed out again"
                );
                forget(ks, &row.purpose, row.slot).await;
                outcome.kept += 1;
            }
            Err(e) => {
                tracing::error!(
                    security_alert = true,
                    event = "status_list_slot_kept",
                    purpose = %row.purpose,
                    slot = row.slot,
                    error = %e,
                    "a status-list slot left reserved by a stopped process could not be kept; \
                     its record stays for the next boot, and a credential naming it would \
                     read as not revoked until then"
                );
                outcome.left += 1;
            }
        }
    }
    Ok(outcome)
}

enum Settled {
    /// Nothing to change: issued, already set, never assigned, or another list.
    Dropped,
    /// Kept; the running count.
    Kept(usize),
}

async fn settle(
    ks: &KeyspaceHandle,
    row: &PendingReservation,
    owned: bool,
) -> Result<Settled, AppError> {
    let Some(state) = super::get_state(ks, row.purpose.clone()).await? else {
        return Ok(Settled::Dropped);
    };
    if state.list_credential_id != row.list_credential_id {
        tracing::warn!(
            security_alert = true,
            event = "status_list_slot_list_changed",
            purpose = %row.purpose,
            slot = row.slot,
            reserved_from = %row.list_credential_id,
            stored = %state.list_credential_id,
            "a status-list slot left reserved by a stopped process was reserved from a list \
             that is no longer the stored one; it is left as it is"
        );
        return Ok(Settled::Dropped);
    }
    if owned || !needs_keeping(&state, row.slot) {
        return Ok(Settled::Dropped);
    }
    super::with_locked(ks, row.purpose.clone(), |state| {
        if state.list_credential_id != row.list_credential_id || !needs_keeping(state, row.slot) {
            return Ok(Settled::Dropped);
        }
        super::flip(state, row.slot, true).map_err(|e| AppError::Internal(e.into()))?;
        state.kept_slots += 1;
        Ok(Settled::Kept(state.kept_slots))
    })
    .await
}

/// Assigned and not yet set: the shape a reservation leaves until it is
/// settled.
fn needs_keeping(state: &super::StatusListState, slot: u32) -> bool {
    let i = slot as usize;
    i < state.capacity && state.assigned[i] && !state.is_set(i)
}

async fn issued_revocation_slots(
    members_ks: &KeyspaceHandle,
    invitations_ks: &KeyspaceHandle,
) -> Result<HashSet<u32>, AppError> {
    let mut slots: HashSet<u32> = crate::members::storage::list_members(members_ks)
        .await?
        .into_iter()
        .filter_map(|m| m.status_list_index)
        .collect();
    slots.extend(
        crate::credentials::invitation_registry::list_invitations(invitations_ks)
            .await?
            .into_iter()
            .map(|i| i.slot),
    );
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::invitation_registry::{InvitationRecord, store_invitation};
    use crate::members::{Member, storage::store_member};
    use crate::status_list::{
        StatusListState, ensure_initial, get_state, reserve, settle_unissued, store_state,
    };
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    const LIST: &str = "https://vtc.example/v1/status-lists/revocation";

    struct Fixture {
        _dir: tempfile::TempDir,
        _store: Store,
        lists: KeyspaceHandle,
        members: KeyspaceHandle,
        invitations: KeyspaceHandle,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        let lists = store.keyspace("status_lists").expect("keyspace");
        let members = store.keyspace("members").expect("keyspace");
        let invitations = store.keyspace("invitations").expect("keyspace");
        store_state(
            &lists,
            &StatusListState::new(StatusPurpose::Revocation, LIST.into()),
        )
        .await
        .expect("seed list");
        Fixture {
            _dir: dir,
            _store: store,
            lists,
            members,
            invitations,
        }
    }

    async fn pending_count(ks: &KeyspaceHandle) -> usize {
        ks.prefix_iter_raw(PENDING_PREFIX.as_bytes().to_vec())
            .await
            .expect("iterate")
            .len()
    }

    async fn row(ks: &KeyspaceHandle) -> StatusListState {
        get_state(ks, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap()
    }

    async fn reserve_one(ks: &KeyspaceHandle) -> u32 {
        reserve(ks, StatusPurpose::Revocation).await.unwrap().0
    }

    /// rev3397 L-B: a reservation whose process stopped before it was settled
    /// is kept at boot (bit set, still assigned, counted) because the VTA may
    /// have signed a credential naming it; one whose owner was recorded is left
    /// alone; nothing is left pending; a second boot does nothing.
    #[tokio::test]
    async fn a_reservation_a_stopped_process_left_is_kept_at_boot() {
        let f = fixture().await;
        let abandoned = reserve_one(&f.lists).await;
        let member_slot = reserve_one(&f.lists).await;
        let invite_slot = reserve_one(&f.lists).await;
        assert_eq!(
            pending_count(&f.lists).await,
            3,
            "each reservation is recorded"
        );

        // Two owners were recorded; the process stopped before confirming.
        let mut member = Member::fresh("did:key:z6MkMember");
        member.status_list_index = Some(member_slot);
        store_member(&f.members, &member).await.unwrap();
        store_invitation(
            &f.invitations,
            &InvitationRecord {
                id: "urn:uuid:vic".into(),
                subject_did: "did:key:z6MkInvitee".into(),
                slot: invite_slot,
                role: None,
                issued_by: "did:key:z6MkAdmin".into(),
                issued_at: std::time::SystemTime::now(),
                valid_until: None,
                revoked_at: None,
                credential: None,
                offer_code: None,
            },
        )
        .await
        .unwrap();
        let before = row(&f.lists).await;

        let outcome = sweep(&f.lists, &f.members, &f.invitations).await.unwrap();
        assert_eq!((outcome.settled, outcome.kept, outcome.left), (2, 1, 0));

        let after = row(&f.lists).await;
        assert!(
            after.is_set(abandoned as usize),
            "the abandoned slot reads revoked"
        );
        assert!(
            after.assigned[abandoned as usize],
            "and is never handed out again"
        );
        assert_eq!(after.kept_slots, 1);
        for owned in [member_slot, invite_slot] {
            assert_eq!(
                after.is_set(owned as usize),
                before.is_set(owned as usize),
                "an issued slot is not touched"
            );
            assert!(after.assigned[owned as usize]);
        }
        assert_eq!(pending_count(&f.lists).await, 0, "nothing is left pending");

        let again = sweep(&f.lists, &f.members, &f.invitations).await.unwrap();
        assert_eq!(again, SweepOutcome::default());
        assert_eq!(row(&f.lists).await.kept_slots, 1);
    }

    /// A reservation settled in process leaves no record, whichever way it was
    /// settled, so the boot sweep never acts on it.
    #[tokio::test]
    async fn a_settled_reservation_leaves_no_record() {
        let f = fixture().await;
        let released = reserve_one(&f.lists).await;
        settle_unissued(&f.lists, StatusPurpose::Revocation, released, LIST, false).await;
        let kept = reserve_one(&f.lists).await;
        settle_unissued(&f.lists, StatusPurpose::Revocation, kept, LIST, true).await;
        let issued = reserve_one(&f.lists).await;
        confirm_issued(&f.lists, StatusPurpose::Revocation, issued).await;
        assert_eq!(pending_count(&f.lists).await, 0);

        let outcome = sweep(&f.lists, &f.members, &f.invitations).await.unwrap();
        assert_eq!(outcome, SweepOutcome::default());
        assert_eq!(
            row(&f.lists).await.kept_slots,
            1,
            "only the in-process keep"
        );
    }

    /// A reservation from a list since replaced (a `public_url` change) is
    /// dropped and its slot left as it is, as `settle_unissued` does.
    #[tokio::test]
    async fn a_reservation_from_a_replaced_list_is_dropped() {
        let f = fixture().await;
        let slot = reserve_one(&f.lists).await;
        ensure_initial(
            &f.lists,
            StatusPurpose::Revocation,
            "https://elsewhere.example/v1/status-lists/revocation".into(),
        )
        .await
        .unwrap();
        let before = row(&f.lists).await.is_set(slot as usize);

        let outcome = sweep(&f.lists, &f.members, &f.invitations).await.unwrap();
        assert_eq!((outcome.settled, outcome.kept), (1, 0));
        let after = row(&f.lists).await;
        assert_eq!(after.is_set(slot as usize), before);
        assert_eq!(after.kept_slots, 0);
        assert_eq!(pending_count(&f.lists).await, 0);
    }
}
