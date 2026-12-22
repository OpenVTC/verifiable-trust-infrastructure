//! Reservations not yet settled (rev3397 L-B).
//!
//! [`super::reserve`] hands a slot out under the status-list lock and the
//! credential naming it is signed afterwards, outside the lock (S3). Until the
//! credential's owner is stored ([`confirm_issued`]) or the failure settled
//! ([`super::settle_unissued`]), the slot is listed in its row's
//! [`StatusListState::pending`]. The set lives in the same row as `assigned`,
//! so every change to a reservation is one row write under the lock: a record
//! never outlives its slot (a slot freed and later taken by another allocator
//! is never mistaken for an abandoned reservation), and an assigned slot is
//! never missing its record.
//!
//! A process that dies before settling leaves the slot listed. At boot,
//! [`sweep`] settles each one before anything is served: a slot whose owner was
//! stored ([`SlotOwners`]: a member's `status_list_index`, an invitation's
//! `slot`, an endorsement or vetter grant row's, a group's or an event
//! identity's authority) was issued,
//! and only leaves the set; any other is **kept** exactly as
//! `settle_unissued` keeps one after an ambiguous failure — its bit set,
//! counted in `keptSlots`, alerted — because whether the VTA signed a
//! credential naming it before the process died cannot be known. Without this
//! such a slot stayed assigned with its bit clear, so a credential the VTA may
//! have signed for it would read valid and could never be revoked.

use std::collections::HashSet;

use affinidi_status_list::StatusPurpose;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::StatusListState;

/// The credential naming `slot` was issued and its owner stored (the member's
/// `status_list_index`, the invitation's `slot`): the reservation is settled.
/// Call it only **after** that record is written, so the boot sweep never
/// mistakes an issued slot for an abandoned one.
///
/// A failure is logged, not returned: the credential is issued, and the boot
/// sweep finds the slot's owner and settles it the same way.
pub async fn confirm_issued(ks: &KeyspaceHandle, purpose: StatusPurpose, slot: u32) {
    let confirmed = super::with_locked(ks, purpose.clone(), |row| {
        row.pending.retain(|p| *p != slot);
        Ok(())
    })
    .await;
    if let Err(e) = confirmed {
        tracing::warn!(
            purpose = %purpose,
            slot,
            error = %e,
            "an issued status-list slot could not be marked settled; the boot sweep will \
             find its owner and settle it"
        );
    }
}

/// A reservation an issuance holds until it settles it (rev3398 should-fix 1).
///
/// Settled with [`Self::settle`] (a failure), or handed over
/// ([`Self::hand_over`]) **before** the write that stores the slot's owner:
/// that write completes even if the request is cancelled while awaiting it, so
/// a cancel from then on must leave the slot pending for [`confirm_issued`] or
/// the boot sweep, which finds the owner, never keep it. Dropped unsettled
/// before that — the request was cancelled by a timeout or a client disconnect
/// while the credential was being signed — it keeps the slot at once, on a
/// spawned task, exactly as an ambiguous failure does: a signed credential may
/// already name it. Without this, a cancelled issuance left the slot's bit
/// clear until the next boot.
pub(crate) struct Reservation {
    ks: KeyspaceHandle,
    purpose: StatusPurpose,
    slot: u32,
    list_credential_id: String,
    armed: bool,
}

impl Reservation {
    /// Reserve a slot ([`super::reserve`]) and hold it.
    pub(crate) async fn take(
        ks: &KeyspaceHandle,
        purpose: StatusPurpose,
    ) -> Result<Self, AppError> {
        let (slot, list_credential_id) = super::reserve(ks, purpose.clone()).await?;
        Ok(Self {
            ks: ks.clone(),
            purpose,
            slot,
            list_credential_id,
            armed: true,
        })
    }

    /// [`Self::take`], answering `None` when the list has no free slot.
    pub(crate) async fn try_take(
        ks: &KeyspaceHandle,
        purpose: StatusPurpose,
    ) -> Result<Option<Self>, AppError> {
        let Some((slot, list_credential_id)) = super::try_reserve(ks, purpose.clone()).await?
        else {
            return Ok(None);
        };
        Ok(Some(Self {
            ks: ks.clone(),
            purpose,
            slot,
            list_credential_id,
            armed: true,
        }))
    }

    pub(crate) fn slot(&self) -> u32 {
        self.slot
    }

    pub(crate) fn list_credential_id(&self) -> &str {
        &self.list_credential_id
    }

    /// Leave the reservation pending without settling it: the caller that
    /// stores the owner settles it by slot ([`confirm_issued`] or
    /// [`super::settle_unissued`]); if that caller never does, the boot sweep
    /// does.
    pub(crate) fn hand_over(mut self) {
        self.armed = false;
    }

    /// The issuance failed: [`super::settle_unissued`].
    pub(crate) async fn settle(mut self, may_have_been_signed: bool) {
        self.armed = false;
        super::settle_unissued(
            &self.ks,
            self.purpose.clone(),
            self.slot,
            &self.list_credential_id,
            may_have_been_signed,
        )
        .await;
    }
}

impl std::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reservation")
            .field("purpose", &self.purpose)
            .field("slot", &self.slot)
            .field("armed", &self.armed)
            .finish_non_exhaustive()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            // No runtime to settle on: the boot sweep keeps it.
            return;
        };
        let ks = self.ks.clone();
        let purpose = self.purpose.clone();
        let slot = self.slot;
        let list = std::mem::take(&mut self.list_credential_id);
        tracing::warn!(
            purpose = %purpose,
            slot,
            "an issuance holding a status-list slot was cancelled before it settled; the \
             slot is kept"
        );
        runtime.spawn(async move {
            super::settle_unissued(&ks, purpose, slot, &list, true).await;
        });
    }
}

/// What the boot sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct SweepOutcome {
    /// Reservations whose slot an owner names, or that needed nothing.
    pub settled: usize,
    /// Slots kept: bit set, counted, alerted.
    pub kept: usize,
}

/// The records that own a revocation slot a reservation was made for: where the
/// boot sweep looks for a reserved slot's owner. Every caller of
/// [`super::reserve`] stores its slot's owner in one of these; a new caller
/// adds its record here, or a crash between its owner's write and
/// [`confirm_issued`] would revoke a credential that was issued.
#[derive(Clone, Copy)]
pub(crate) struct SlotOwners<'a> {
    /// Members' `status_list_index`.
    pub members: &'a KeyspaceHandle,
    /// Invitations' `slot`.
    pub invitations: &'a KeyspaceHandle,
    /// Endorsement and vetter-grant rows' `status_list_index`.
    pub endorsements: &'a KeyspaceHandle,
    /// Groups' `authority` (the directory keyspace).
    pub directory: &'a KeyspaceHandle,
    /// Event identities' `authority`, and registrations' `ticket_slot`.
    pub events: &'a KeyspaceHandle,
}

/// Settle every reservation a stopped process left (rev3397 L-B), on every
/// stored list. Run at boot before anything is served, so no issuance is in
/// flight. `owners` says which slots were issued (on the revocation list, the
/// only list [`super::reserve`]'s callers reserve from).
///
/// An error is returned, not swallowed: a boot that cannot settle these must
/// not issue more (the caller refuses to start).
pub(crate) async fn sweep(
    ks: &KeyspaceHandle,
    owners: SlotOwners<'_>,
) -> Result<SweepOutcome, AppError> {
    let mut outcome = SweepOutcome::default();
    let lists = super::list_states(ks).await?;
    if lists.iter().all(|l| l.pending.is_empty()) {
        return Ok(outcome);
    }
    let issued = issued_revocation_slots(owners).await?;
    for list in lists.into_iter().filter(|l| !l.pending.is_empty()) {
        let purpose = list.purpose.clone();
        let owned = |slot: u32| purpose == StatusPurpose::Revocation && issued.contains(&slot);
        let kept = super::with_locked(ks, purpose.clone(), |row| {
            let mut kept = Vec::new();
            let mut settled = 0;
            for slot in std::mem::take(&mut row.pending) {
                if owned(slot) || !needs_keeping(row, slot) {
                    settled += 1;
                    continue;
                }
                super::flip(row, slot, true).map_err(|e| AppError::Internal(e.into()))?;
                row.kept_slots += 1;
                kept.push(slot);
            }
            Ok((settled, kept, row.kept_slots))
        })
        .await?;
        let (settled, kept, kept_slots) = kept;
        outcome.settled += settled;
        outcome.kept += kept.len();
        for slot in kept {
            tracing::warn!(
                security_alert = true,
                event = "status_list_slot_kept",
                purpose = %purpose,
                slot,
                kept_slots,
                "a status-list slot was reserved for a credential and the process stopped \
                 before its issuance was settled: the VTA may have signed a credential \
                 naming it, so its bit is set and it is never handed out again"
            );
        }
    }
    Ok(outcome)
}

/// Assigned and not yet set: the shape a reservation leaves until it is
/// settled.
fn needs_keeping(state: &StatusListState, slot: u32) -> bool {
    let i = slot as usize;
    i < state.capacity && state.assigned[i] && !state.is_set(i)
}

async fn issued_revocation_slots(owners: SlotOwners<'_>) -> Result<HashSet<u32>, AppError> {
    let mut slots: HashSet<u32> = crate::members::storage::list_members(owners.members)
        .await?
        .into_iter()
        .filter_map(|m| m.status_list_index)
        .collect();
    slots.extend(
        crate::credentials::invitation_registry::list_invitations(owners.invitations)
            .await?
            .into_iter()
            .map(|i| i.slot),
    );
    slots.extend(crate::endorsements::storage::status_list_indexes(owners.endorsements).await?);
    slots.extend(
        crate::groups::all(owners.directory)
            .await?
            .into_iter()
            .filter_map(|g| g.authority.map(|a| a.status_list_index)),
    );
    for event in crate::community_events::events(owners.events).await? {
        if let Some(identity) = &event.identity {
            slots.insert(identity.authority.status_list_index);
        }
        // A ticket's slot is reserved and recorded on its registration before the
        // ticket is signed, and its owner moves to the stored ticket once the ticket
        // is kept (`tickets::keep` clears `ticket_slot`): either names it. Every
        // other owner keeps its slot in the one field it was stored in.
        for r in crate::community_events::registrations_of(owners.events, &event.event_id).await? {
            slots.extend(r.ticket_slot);
            slots.extend(r.ticket.map(|t| t.status_list_index));
        }
    }
    Ok(slots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::invitation_registry::{InvitationRecord, store_invitation};
    use crate::members::{Member, storage::store_member};
    use crate::status_list::{
        ensure_initial, get_state, release, reserve, settle_unissued, store_state, with_locked,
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
        endorsements: KeyspaceHandle,
        directory: KeyspaceHandle,
        events: KeyspaceHandle,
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
        let endorsements = store.keyspace("endorsements").expect("keyspace");
        let directory = store.keyspace("directory").expect("keyspace");
        let events = store.keyspace("events").expect("keyspace");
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
            endorsements,
            directory,
            events,
        }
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

    async fn sweep_of(f: &Fixture) -> SweepOutcome {
        sweep(
            &f.lists,
            SlotOwners {
                members: &f.members,
                invitations: &f.invitations,
                endorsements: &f.endorsements,
                directory: &f.directory,
                events: &f.events,
            },
        )
        .await
        .unwrap()
    }

    /// Services slice 5 (R2.1): a slot reserved for an endorsement row or a
    /// group's authority whose owner was stored before the process stopped
    /// was issued, so the boot sweep leaves it; it never revokes an issued
    /// credential because its owner is not a member or invitation.
    #[tokio::test]
    async fn an_endorsement_or_group_authority_owns_its_reserved_slot() {
        let f = fixture().await;
        let endorsement_slot = reserve_one(&f.lists).await;
        let group_slot = reserve_one(&f.lists).await;
        let now = std::time::SystemTime::now();
        crate::endorsements::storage::store_endorsement(
            &f.endorsements,
            &crate::endorsements::Endorsement {
                id: uuid::Uuid::new_v4(),
                endorsement_type: crate::endorsements::VETTER_GRANT_ROW_TYPE.into(),
                issuer_did: "did:key:z6MkCommunity".into(),
                subject_did: "did:key:z6MkMember".into(),
                claim: serde_json::json!({ "role": "vetter" }),
                status_list_index: endorsement_slot,
                credential_id: "urn:uuid:grant".into(),
                created_at: now,
                revoked_at: None,
                valid_until: None,
                auto_granted: false,
                credential: None,
            },
        )
        .await
        .unwrap();
        let group: crate::groups::Group = serde_json::from_value(serde_json::json!({
            "groupId": "grp_EngineeringGroup0001",
            "groupDid": "did:key:z6MkGroup",
            "signingKeyId": "k",
            "name": "Engineering",
            "joinPolicy": "closed",
            "visibility": "members",
            "showMembers": "members",
            "issuesCredentials": true,
            "authority": {
                "credentialId": "urn:uuid:authority",
                "validUntil": crate::clock::rfc3339(now),
                "statusListIndex": group_slot,
            },
            "createdAt": crate::clock::rfc3339(now),
            "updatedAt": crate::clock::rfc3339(now),
        }))
        .unwrap();
        crate::groups::put(&f.directory, &group).await.unwrap();

        let outcome = sweep_of(&f).await;
        assert_eq!((outcome.settled, outcome.kept), (2, 0));
        let after = row(&f.lists).await;
        for owned in [endorsement_slot, group_slot] {
            assert!(
                !after.is_set(owned as usize),
                "an issued slot is not revoked"
            );
            assert!(after.assigned[owned as usize]);
        }
        assert!(after.pending.is_empty());
    }

    /// A ticket's slot, reserved and recorded on its registration before signing, and an
    /// event identity's authority are owned: the boot sweep settles them as issued.
    #[tokio::test]
    async fn a_ticket_slot_or_event_identity_owns_its_reserved_slot() {
        use crate::community_events as ce;
        let f = fixture().await;
        let ticket_slot = reserve_one(&f.lists).await;
        let identity_slot = reserve_one(&f.lists).await;
        let now = std::time::SystemTime::now();
        let mut ev = ce::tests::event_with(serde_json::json!({ "mode": "open" }));
        ev.identity = Some(ce::EventIdentity {
            did: "did:key:z6MkEvent".into(),
            signing_key_id: "k".into(),
            did_log_path: None,
            authority: serde_json::from_value(serde_json::json!({
                "credentialId": "urn:uuid:authority",
                "validUntil": crate::clock::rfc3339(now),
                "statusListIndex": identity_slot,
            }))
            .unwrap(),
            revoked_at: None,
        });
        ce::put_event(&f.events, &ev).await.unwrap();
        let mut reg = ce::tests::reg("r1", ce::RegStatus::Going, 0, 0);
        reg.event_id = ev.event_id.clone();
        reg.ticket_slot = Some(ticket_slot);
        ce::put_registration(&f.events, &reg).await.unwrap();
        // A ticket stored before its slot was confirmed: the owner moved from
        // `ticketSlot` to the ticket.
        let stored_slot = reserve_one(&f.lists).await;
        let mut stored = ce::tests::reg("r2", ce::RegStatus::Going, 0, 0);
        stored.event_id = ev.event_id.clone();
        stored.ticket = Some(ce::Ticket {
            credential: serde_json::json!({}),
            valid_until: now,
            status_list_index: stored_slot,
            revoked: false,
        });
        ce::put_registration(&f.events, &stored).await.unwrap();

        let outcome = sweep_of(&f).await;
        assert_eq!((outcome.settled, outcome.kept), (3, 0));
        let after = row(&f.lists).await;
        for owned in [ticket_slot, identity_slot, stored_slot] {
            assert!(
                !after.is_set(owned as usize),
                "an owned slot is not revoked"
            );
            assert!(after.assigned[owned as usize]);
        }
        assert!(after.pending.is_empty());
    }

    /// rev3397 L-B: a reservation whose process stopped before it was settled
    /// is kept at boot (bit set, still assigned, counted) because the VTA may
    /// have signed a credential naming it; one whose owner was stored is left
    /// alone; nothing stays pending; a second boot does nothing.
    #[tokio::test]
    async fn a_reservation_a_stopped_process_left_is_kept_at_boot() {
        let f = fixture().await;
        let abandoned = reserve_one(&f.lists).await;
        let member_slot = reserve_one(&f.lists).await;
        let invite_slot = reserve_one(&f.lists).await;
        assert_eq!(row(&f.lists).await.pending.len(), 3, "each is recorded");

        // Two owners were stored; the process stopped before confirming.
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

        let outcome = sweep_of(&f).await;
        assert_eq!((outcome.settled, outcome.kept), (2, 1));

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
        assert!(after.pending.is_empty(), "nothing stays pending");

        assert_eq!(sweep_of(&f).await, SweepOutcome::default());
        assert_eq!(row(&f.lists).await.kept_slots, 1);
    }

    /// A reservation settled in process leaves nothing pending, whichever way
    /// it was settled, so the boot sweep never acts on it.
    #[tokio::test]
    async fn a_settled_reservation_leaves_nothing_pending() {
        let f = fixture().await;
        let released = reserve_one(&f.lists).await;
        settle_unissued(&f.lists, StatusPurpose::Revocation, released, LIST, false).await;
        let kept = reserve_one(&f.lists).await;
        settle_unissued(&f.lists, StatusPurpose::Revocation, kept, LIST, true).await;
        let issued = reserve_one(&f.lists).await;
        confirm_issued(&f.lists, StatusPurpose::Revocation, issued).await;
        assert!(row(&f.lists).await.pending.is_empty());

        assert_eq!(sweep_of(&f).await, SweepOutcome::default());
        assert_eq!(
            row(&f.lists).await.kept_slots,
            1,
            "only the in-process keep"
        );
    }

    /// rev3398 must-fix 1: a released slot taken again by another allocator
    /// (badges, tickets, endorsements call `allocate` directly) is never read
    /// as an abandoned reservation. Its record went in the same write as the
    /// release, so the sweep cannot revoke the new holder's credential.
    #[tokio::test]
    async fn a_released_slot_taken_by_another_allocator_is_not_kept() {
        let f = fixture().await;
        let slot = reserve_one(&f.lists).await;
        release(&f.lists, StatusPurpose::Revocation, slot).await;
        // Take that same slot as a direct allocator (`allocate`) leaves it:
        // assigned, bit clear, named by no member or invitation.
        with_locked(&f.lists, StatusPurpose::Revocation, |row| {
            assert!(!row.assigned[slot as usize], "released");
            row.assigned[slot as usize] = true;
            Ok(())
        })
        .await
        .unwrap();

        assert_eq!(sweep_of(&f).await.kept, 0);
        assert!(
            !row(&f.lists).await.is_set(slot as usize),
            "its holder stays valid"
        );
    }

    /// rev3398 should-fix 1: an issuance cancelled while holding its
    /// reservation (a request timeout, a client gone) keeps the slot at once —
    /// bit set, counted, nothing left pending — rather than leaving it clear
    /// until the next boot. One settled or handed over is not touched.
    #[tokio::test]
    async fn a_cancelled_issuance_keeps_its_slot_at_once() {
        let f = fixture().await;
        let cancelled = Reservation::take(&f.lists, StatusPurpose::Revocation)
            .await
            .unwrap();
        let slot = cancelled.slot();
        drop(cancelled);
        let kept = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                let r = row(&f.lists).await;
                if r.is_set(slot as usize) {
                    return r;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the dropped reservation is kept");
        assert_eq!(kept.kept_slots, 1);
        assert!(kept.pending.is_empty());

        let confirmed = Reservation::take(&f.lists, StatusPurpose::Revocation)
            .await
            .unwrap();
        let confirmed_slot = confirmed.slot();
        confirmed.hand_over();
        confirm_issued(&f.lists, StatusPurpose::Revocation, confirmed_slot).await;
        let handed = Reservation::take(&f.lists, StatusPurpose::Revocation)
            .await
            .unwrap();
        let handed_slot = handed.slot();
        handed.hand_over();
        tokio::task::yield_now().await;
        let after = row(&f.lists).await;
        assert!(!after.is_set(confirmed_slot as usize));
        assert!(!after.is_set(handed_slot as usize));
        assert_eq!(
            after.pending,
            vec![handed_slot],
            "handed over stays pending"
        );
        assert_eq!(after.kept_slots, 1);
    }

    /// rev3398 should-fix 3: a `public_url` change re-points the same row, so a
    /// reservation left from before is still kept — its bit is the same bit.
    #[tokio::test]
    async fn a_reservation_from_before_a_url_change_is_still_kept() {
        let f = fixture().await;
        let slot = reserve_one(&f.lists).await;
        ensure_initial(
            &f.lists,
            StatusPurpose::Revocation,
            "https://elsewhere.example/v1/status-lists/revocation".into(),
        )
        .await
        .unwrap();

        assert_eq!(sweep_of(&f).await.kept, 1);
        let after = row(&f.lists).await;
        assert!(after.is_set(slot as usize));
        assert_eq!(after.kept_slots, 1);
        assert!(after.pending.is_empty());
    }
}
