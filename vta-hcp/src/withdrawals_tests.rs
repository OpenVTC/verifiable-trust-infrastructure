//! Carrying through the withdrawals recorded before (HCP 5.2.5).

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use serde_json::json;

use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entries::provider_id;
use crate::entry_ops_tests::{disclose, person_creates};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::{EntryId, EntryStatus};
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, DeadSink, Harness, admin_origin, agent_origin, issue};
use crate::withdrawals::{Outcome, carry_through};
use crate::{Demand, VtaHcp};

const MINUTE: Duration = Duration::from_secs(60);

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

async fn set_status(h: &Harness, id: &EntryId, status: EntryStatus) {
    let read = h.stores.entry_for_update(id).await.unwrap().unwrap();
    let mut next = read.record.clone();
    next.status = status;
    assert!(h.stores.replace_entry(&read, &next).await.unwrap());
}

async fn status(h: &Harness, id: &EntryId) -> EntryStatus {
    h.stores.entry(id).await.unwrap().unwrap().status
}

/// The person withdraws `id` at `now`, and the entry stays `left`.
async fn withdrawn_but_left(h: &Harness, id: &EntryId, left: EntryStatus, now: SystemTime) {
    let o = admin_origin();
    let p = serde_json::from_value(json!({ "entryId": id.as_str(), "reason": "gone" })).unwrap();
    VtaHcp
        .withdraw_entry_managed(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap();
    set_status(h, id, left).await;
}

/// The person confirms version 1 of `id` in a request that started at `now`.
async fn confirm(h: &Harness, id: &EntryId, now: SystemTime) {
    let o = admin_origin();
    let p = serde_json::from_value(json!({
        "entryId": id.as_str(), "disposition": "confirmed", "expectedVersion": 1,
    }))
    .unwrap();
    VtaHcp
        .confirm_entry(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap();
}

/// The person revises version 1 of `id` in a request that started at `now`.
async fn revise(h: &Harness, id: &EntryId, now: SystemTime) {
    let o = admin_origin();
    let p = serde_json::from_value(json!({
        "entryId": id.as_str(), "expectedVersion": 1, "reason": "new",
        "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Aisle seat" },
    }))
    .unwrap();
    VtaHcp
        .revise_entry_managed(&h.ctx(&o, now), &by(&o), &p)
        .await
        .unwrap();
}

/// One run, in the provider's name as the sweep has it.
async fn run(h: &Harness, now: SystemTime) -> Option<Outcome> {
    let id = provider_id(&h.ctx(&admin_origin(), now));
    let origin = RequestOrigin::new(
        Vid::new(id.clone()),
        Some(Vid::new(id)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    );
    carry_through(&h.ctx(&origin, now)).await.unwrap()
}

/// The provider's own `context.withdrawn` events for `id`.
async fn ours(h: &Harness, id: &EntryId) -> Vec<IndexRow> {
    let mut rows = h.index().await;
    rows.retain(|r| {
        r.event.kind == HcpEventKind::ContextWithdrawn
            && r.event.outcome == EventOutcome::Success
            && r.event.entry_id.as_ref() == Some(id)
            && r.event.subject.is_none()
            && r.event.client.is_none()
    });
    rows
}

fn corrected(n: usize) -> Option<Outcome> {
    Some(Outcome {
        corrected: n,
        ..Outcome::default()
    })
}

#[tokio::test]
async fn a_recorded_withdrawal_is_carried_through_once() {
    let h = Harness::new();
    let t = crate::clock::now();
    let mut ids = Vec::new();
    for left in [
        EntryStatus::Suspended,
        EntryStatus::Revoked,
        EntryStatus::Active,
    ] {
        let id = person_creates(&h, "Window seat", &["preferences"], t).await;
        withdrawn_but_left(&h, &id, left, t + MINUTE).await;
        ids.push(id);
    }
    // Neither an entry nobody withdrew nor one that is deleted already.
    let kept = person_creates(&h, "Vegetarian", &["preferences"], t).await;
    let gone = person_creates(&h, "Aisle seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &gone, EntryStatus::Deleted, t + MINUTE).await;

    assert_eq!(run(&h, t + 2 * MINUTE).await, corrected(3));
    for id in &ids {
        assert_eq!(status(&h, id).await, EntryStatus::Deleted);
        let rows = ours(&h, id).await;
        assert_eq!(rows.len(), 1);
        let reason = rows[0].event.reason.as_deref().unwrap();
        let when = crate::entries::at(t + MINUTE);
        assert!(
            reason.starts_with("Corrected after the fact") && reason.contains(&when),
            "{reason}"
        );
    }
    assert_eq!(status(&h, &kept).await, EntryStatus::Active);
    assert!(ours(&h, &kept).await.is_empty());
    assert!(ours(&h, &gone).await.is_empty());

    // A second start does nothing, whatever it would find.
    set_status(&h, &ids[0], EntryStatus::Suspended).await;
    assert_eq!(run(&h, t + 3 * MINUTE).await, None);
    assert_eq!(status(&h, &ids[0]).await, EntryStatus::Suspended);
    assert_eq!(ours(&h, &ids[0]).await.len(), 1);
}

#[tokio::test]
async fn a_clients_withdrawal_is_carried_through_too() {
    let h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    let issued = issue(&h, "t-w", t).await;
    let r#ref = disclose(&h, &issued, "window", t).await.remove(0);
    let origin = agent_origin("t-w");
    let ctx = h.ctx(&origin, t + MINUTE);
    let grant = crate::check::verify_grant(&ctx, &issued.token, &Demand::write_any())
        .await
        .unwrap();
    let p = serde_json::from_value(json!({
        "ref": r#ref, "reason": "gone", "accessToken": issued.token.expose(),
    }))
    .unwrap();
    VtaHcp.withdraw_entry(&ctx, &grant, &p).await.unwrap();
    set_status(&h, &id, EntryStatus::Suspended).await;

    assert_eq!(run(&h, t + 2 * MINUTE).await, corrected(1));
    assert_eq!(status(&h, &id).await, EntryStatus::Deleted);
}

/// A run that stops after its event, or between two entries, has set no mark.
/// The next one finishes, and writes no second event.
#[tokio::test]
async fn a_run_that_stopped_is_finished_by_the_next() {
    let h = Harness::new();
    let t = crate::clock::now();
    let first = person_creates(&h, "Window seat", &["preferences"], t).await;
    let second = person_creates(&h, "Aisle seat", &["preferences"], t).await;
    for id in [&first, &second] {
        withdrawn_but_left(&h, id, EntryStatus::Suspended, t + MINUTE).await;
    }
    assert_eq!(run(&h, t + 2 * MINUTE).await, corrected(2));
    // As a stop between the second's event and its change leaves the store.
    set_status(&h, &second, EntryStatus::Suspended).await;
    h.stores.clear_withdrawals_done().await;

    assert_eq!(run(&h, t + 3 * MINUTE).await, corrected(1));
    for id in [&first, &second] {
        assert_eq!(status(&h, id).await, EntryStatus::Deleted);
        assert_eq!(ours(&h, id).await.len(), 1);
    }
    assert_eq!(run(&h, t + 4 * MINUTE).await, None);
}

#[tokio::test]
async fn nothing_changes_and_no_mark_is_set_while_the_event_cannot_be_recorded() {
    let mut h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &id, EntryStatus::Suspended, t + MINUTE).await;
    let audit = std::mem::replace(&mut h.audit, Arc::new(DeadSink));
    assert_eq!(run(&h, t + 2 * MINUTE).await.unwrap().unsettled, 1);
    assert_eq!(status(&h, &id).await, EntryStatus::Suspended);

    h.audit = audit;
    assert_eq!(run(&h, t + 3 * MINUTE).await, corrected(1));
}

#[tokio::test]
async fn an_entry_confirmed_since_stays() {
    let h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &id, EntryStatus::Suspended, t + MINUTE).await;
    confirm(&h, &id, t + 2 * MINUTE).await;
    assert_eq!(run(&h, t + 3 * MINUTE).await, corrected(0));
    assert_eq!(status(&h, &id).await, EntryStatus::Active);

    // A confirmation that a later withdrawal ended does not keep it.
    withdrawn_but_left(&h, &id, EntryStatus::Suspended, t + 4 * MINUTE).await;
    h.stores.clear_withdrawals_done().await;
    assert_eq!(run(&h, t + 5 * MINUTE).await, corrected(1));
    assert_eq!(status(&h, &id).await, EntryStatus::Deleted);
}

#[tokio::test]
async fn an_entry_revised_since_stays_and_is_named() {
    let h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &id, EntryStatus::Active, t + MINUTE).await;
    revise(&h, &id, t + 2 * MINUTE).await;
    // A version that came without an event, as `vta/memory` writes one.
    let other = person_creates(&h, "Vegetarian", &["preferences"], t).await;
    withdrawn_but_left(&h, &other, EntryStatus::Active, t + MINUTE).await;
    let read = h.stores.entry_for_update(&other).await.unwrap().unwrap();
    let mut next = read.record.clone();
    next.version_recorded_at = Some(t + 2 * MINUTE);
    assert!(h.stores.replace_entry(&read, &next).await.unwrap());

    let outcome = run(&h, t + 3 * MINUTE).await.unwrap();
    assert_eq!((outcome.corrected, outcome.unsettled), (0, 0));
    let mut named = [id.clone(), other.clone()];
    named.sort();
    assert_eq!(outcome.revised_since, named);
    for id in [&id, &other] {
        assert_eq!(status(&h, id).await, EntryStatus::Active);
        assert!(ours(&h, id).await.is_empty());
    }
    assert_eq!(run(&h, t + 4 * MINUTE).await, None);
}

/// A withdrawal is recorded before its change: one of this minute is left to
/// its own request, and no mark is set before it is settled.
#[tokio::test]
async fn a_withdrawal_under_way_is_left_to_its_request() {
    let h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &id, EntryStatus::Active, t + MINUTE).await;
    // Also one that started after the run did.
    for now in [t + MINUTE, t + MINUTE - Duration::from_secs(5)] {
        assert_eq!(run(&h, now).await.unwrap().unsettled, 1);
    }
    assert!(ours(&h, &id).await.is_empty());
    assert_eq!(run(&h, t + 2 * MINUTE).await, corrected(1));
}

/// A request that started before the provider's own event was recorded, and
/// finished after it, still counts: that event is not the withdrawal.
#[tokio::test]
async fn an_act_begun_before_the_providers_own_event_stands() {
    let h = Harness::new();
    let t = crate::clock::now();
    let confirmed = person_creates(&h, "Window seat", &["preferences"], t).await;
    let revised = person_creates(&h, "Vegetarian", &["preferences"], t).await;
    let stopped = person_creates(&h, "Quiet car", &["preferences"], t).await;
    let all = [&confirmed, &revised, &stopped];
    for id in all {
        withdrawn_but_left(&h, id, EntryStatus::Active, t + MINUTE).await;
    }
    // The events of a run that stopped before its changes.
    assert_eq!(run(&h, t + 3 * MINUTE).await, corrected(3));
    for id in all {
        set_status(&h, id, EntryStatus::Active).await;
    }
    h.stores.clear_withdrawals_done().await;
    let just_before = t + 3 * MINUTE - Duration::from_secs(1);
    confirm(&h, &confirmed, just_before).await;
    revise(&h, &revised, just_before).await;

    let outcome = run(&h, t + 4 * MINUTE).await.unwrap();
    assert_eq!((outcome.corrected, outcome.unsettled), (1, 0));
    assert_eq!(outcome.revised_since, std::slice::from_ref(&revised));
    assert_eq!(status(&h, &confirmed).await, EntryStatus::Active);
    assert_eq!(status(&h, &revised).await, EntryStatus::Active);
    assert_eq!(status(&h, &stopped).await, EntryStatus::Deleted);
}

/// The entry's own record of its confirmation counts, whether or not its event
/// is in the index.
#[tokio::test]
async fn a_confirmation_missing_from_the_index_stands() {
    let h = Harness::new();
    let t = crate::clock::now();
    let id = person_creates(&h, "Window seat", &["preferences"], t).await;
    withdrawn_but_left(&h, &id, EntryStatus::Suspended, t + MINUTE).await;
    confirm(&h, &id, t + 2 * MINUTE).await;
    let index = h.stores.audit_index();
    for (key, raw) in index.prefix_iter_raw("ev:").await.unwrap() {
        let row: IndexRow = serde_json::from_slice(&raw).unwrap();
        if row.event.kind == HcpEventKind::ContextConfirmed {
            index.remove(key).await.unwrap();
        }
    }
    assert_eq!(run(&h, t + 3 * MINUTE).await, corrected(0));
    assert_eq!(status(&h, &id).await, EntryStatus::Active);
}
