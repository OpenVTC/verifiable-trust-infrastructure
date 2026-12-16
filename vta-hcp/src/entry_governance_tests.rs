//! The Management Client's governance over one entry:
//! `hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes}` 0.1
//! (HCP 5.4.2, 3.8, 4.2.1, 4.2.6). Every refusal asserts the typed error, the
//! wire answer and the audit row; every response is validated against its
//! pinned schema.

use serde_json::{Value, json};

use crate::VtaHcp;
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::entry_ops_tests::{assert_valid, disclose, person_creates};
use crate::error::{HcpError, NotPermittedCause, OutsideGrantCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind};
use crate::model::{EntryId, EntryStatus};
use crate::provider::HcpProvider;
use crate::tests::{ADMIN, Harness, PURPOSE, assert_permission_denied, issue};
use crate::wire::{
    entries_confirm, entries_get_0_3, entries_hard_delete, entries_restrict_purposes,
    entries_set_categories, export,
};

fn admin_origin() -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(ADMIN),
        Some(Vid::new(ADMIN)),
        Transport::Didcomm,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

fn body<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

async fn hard_delete(h: &Harness, id: &EntryId) -> Result<entries_hard_delete::Response, HcpError> {
    let o = admin_origin();
    VtaHcp
        .hard_delete_entry(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({ "entryId": id.as_str() })),
        )
        .await
}

async fn confirm(
    h: &Harness,
    id: &EntryId,
    disposition: &str,
    expected: u64,
) -> Result<entries_confirm::Response, HcpError> {
    let o = admin_origin();
    VtaHcp
        .confirm_entry(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "disposition": disposition, "expectedVersion": expected,
            })),
        )
        .await
}

async fn set_categories(
    h: &Harness,
    id: &EntryId,
    categories: &[&str],
    expected: u64,
) -> Result<entries_set_categories::Response, HcpError> {
    let o = admin_origin();
    VtaHcp
        .set_entry_categories(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "categories": categories, "expectedVersion": expected,
            })),
        )
        .await
}

async fn restrict(
    h: &Harness,
    id: &EntryId,
    purposes: Value,
    expected: u64,
) -> Result<entries_restrict_purposes::Response, HcpError> {
    let o = admin_origin();
    VtaHcp
        .restrict_entry_purposes(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "permittedPurposes": purposes, "expectedVersion": expected,
            })),
        )
        .await
}

async fn managed_get(h: &Harness, id: &EntryId) -> Result<entries_get_0_3::Response, HcpError> {
    let o = admin_origin();
    VtaHcp
        .get_entry_managed(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({ "entryId": id.as_str() })),
        )
        .await
}

async fn export_all(h: &Harness) -> Value {
    let o = admin_origin();
    let r = VtaHcp
        .export(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body::<export::Payload>(json!({ "includeVersions": true })),
        )
        .await
        .unwrap();
    serde_json::to_value(r).unwrap()["export"].clone()
}

/// The last event of `kind` in the person's log.
async fn last(h: &Harness, kind: HcpEventKind) -> crate::events::HcpEvent {
    h.index()
        .await
        .into_iter()
        .rev()
        .find(|r| r.event.kind == kind)
        .unwrap_or_else(|| panic!("no {kind:?} row"))
        .event
}

fn version_conflict(err: &HcpError) {
    assert!(matches!(err, HcpError::VersionConflict), "{err:?}");
    let uri = <entries_confirm::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let RefusalCode::Declared(code) = err.refusal(uri).code() else {
        panic!("hcp:versionConflict is declared, got {err:?}");
    };
    assert_eq!(code.code, "hcp:versionConflict");
}

// ---- hard-delete --------------------------------------------------------------

#[tokio::test]
async fn hcp_5_4_2_a_hard_delete_erases_the_entry_and_every_version() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    // A second version, so there is a superseded one to erase too.
    let o = admin_origin();
    VtaHcp
        .revise_entry_managed(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "expectedVersion": 1, "reason": "Pescatarian now.",
                "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Pescatarian" },
            })),
        )
        .await
        .unwrap();
    assert_eq!(h.stores.entry_versions(&id).await.unwrap().len(), 1);

    let r = hard_delete(&h, &id).await.unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entryId"], id.as_str());
    assert_eq!(v["hardDeleted"], true);

    // Nothing holds it: not the current row, not a version, not export, not get.
    assert!(h.stores.entry(&id).await.unwrap().is_none());
    assert!(h.stores.entry_versions(&id).await.unwrap().is_empty());
    let ex = export_all(&h).await;
    assert!(ex["entries"].as_array().unwrap().is_empty());
    assert!(ex["versions"].as_array().unwrap().is_empty());
    let err = managed_get(&h, &id).await.unwrap_err();
    assert_permission_denied(&err);

    // `context.hardDeleted` names the entry by id and carries none of its content.
    let ev = last(&h, HcpEventKind::ContextHardDeleted).await;
    assert_eq!(ev.outcome, EventOutcome::Success);
    assert_eq!(ev.entry_id.as_ref(), Some(&id));
    let row = serde_json::to_string(&ev).unwrap();
    assert!(!row.contains("Vegetarian") && !row.contains("Pescatarian"));
}

#[tokio::test]
async fn hcp_5_4_2_a_withdrawn_entry_may_be_hard_deleted() {
    let h = Harness::new();
    let id = person_creates(&h, "Old address", &["preferences"], crate::clock::now()).await;
    let o = admin_origin();
    VtaHcp
        .withdraw_entry_managed(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({ "entryId": id.as_str(), "reason": "Moved." })),
        )
        .await
        .unwrap();
    hard_delete(&h, &id).await.unwrap();
    assert!(h.stores.entry(&id).await.unwrap().is_none());
}

#[tokio::test]
async fn hcp_5_5_a_second_hard_delete_is_permission_denied_like_an_unknown_entry() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    hard_delete(&h, &id).await.unwrap();
    let again = hard_delete(&h, &id).await.unwrap_err();
    assert!(matches!(
        again,
        HcpError::OutsideGrant(OutsideGrantCause::UnknownEntry)
    ));
    assert_permission_denied(&again);
    let never = hard_delete(
        &h,
        &EntryId::new("urn:uuid:00000000-0000-4000-8000-000000000999"),
    )
    .await
    .unwrap_err();
    // One answer for both: an erased entry reads as one that never existed.
    assert_eq!(
        format!(
            "{:?}",
            again
                .refusal(<entries_hard_delete::Payload as trust_tasks_rs::Payload>::TYPE_URI)
                .code()
        ),
        format!(
            "{:?}",
            never
                .refusal(<entries_hard_delete::Payload as trust_tasks_rs::Payload>::TYPE_URI)
                .code()
        ),
    );
    assert_eq!(
        last(&h, HcpEventKind::ContextHardDeleted).await.outcome,
        EventOutcome::Denied
    );
}

#[tokio::test]
async fn hcp_6_1_9_a_context_client_token_never_governs() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    let o = admin_origin();
    // A token presented on the proof-only path is not a management token.
    let err = VtaHcp
        .hard_delete_entry(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({ "entryId": id.as_str(), "accessToken": "u6Lq0n9yR3bN8h1sQ2pV4wX7zA5cD0eF3gH6jK9mP2s" })),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::ContextClientOnGovernance)
    ));
    assert_permission_denied(&err);
    assert!(
        h.stores.entry(&id).await.unwrap().is_some(),
        "nothing erased"
    );
}

// ---- confirm ------------------------------------------------------------------

#[tokio::test]
async fn hcp_3_8_a_confirmation_is_recorded_on_the_version_and_sets_standing() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Vegetarian", &["preferences"], now).await;
    let r = confirm(&h, &id, "confirmed", 1).await.unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["record"]["status"], "active");
    assert_eq!(v["entry"]["record"]["version"], 1, "no new version");
    let c = &v["entry"]["record"]["provenance"]["confirmations"][0];
    assert_eq!(c["disposition"], "confirmed");
    // `confirmedBy` is the person's own subject id, never the admin DID.
    assert_eq!(c["confirmedBy"]["id"], v["entry"]["subject"]["id"]);
    assert_ne!(c["confirmedBy"]["id"], ADMIN);

    // A Context Client sees the standing it now has.
    let issued = issue(&h, "t-confirm", now).await;
    let _ = disclose(&h, &issued, "Vegetarian", now).await;
    let stored = h.stores.entry(&id).await.unwrap().unwrap();
    assert!(stored.is_confirmed());

    let ev = last(&h, HcpEventKind::ContextConfirmed).await;
    assert_eq!(ev.disposition.as_deref(), Some("confirmed"));
    assert_eq!(ev.version, Some(1));
}

#[tokio::test]
async fn hcp_4_7_3_a_rejection_sets_the_entry_deleted() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    let r = confirm(&h, &id, "rejected", 1).await.unwrap();
    assert_valid(&r);
    let stored = h.stores.entry(&id).await.unwrap().unwrap();
    assert_eq!(stored.status, EntryStatus::Deleted);
    assert!(!stored.is_confirmed());
}

#[tokio::test]
async fn hcp_3_8_a_revision_starts_with_no_confirmations_and_keeps_the_old_ones() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    confirm(&h, &id, "confirmed", 1).await.unwrap();
    let o = admin_origin();
    VtaHcp
        .revise_entry_managed(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "expectedVersion": 1, "reason": "Changed.",
                "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            })),
        )
        .await
        .unwrap();
    let current = h.stores.entry(&id).await.unwrap().unwrap();
    assert!(current.confirmations.is_empty());
    let prior = h.stores.entry_version(&id, 1).await.unwrap().unwrap();
    assert_eq!(prior.confirmations.len(), 1);
}

#[tokio::test]
async fn hcp_5_4_a_stale_expected_version_is_a_version_conflict_and_changes_nothing() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    version_conflict(&confirm(&h, &id, "confirmed", 2).await.unwrap_err());
    version_conflict(&set_categories(&h, &id, &["health"], 2).await.unwrap_err());
    version_conflict(&restrict(&h, &id, json!([PURPOSE]), 2).await.unwrap_err());
    let stored = h.stores.entry(&id).await.unwrap().unwrap();
    assert!(stored.confirmations.is_empty());
    assert_eq!(stored.categories(), vec!["preferences".to_string()]);
    assert!(stored.restricted_purposes.is_none());
}

#[tokio::test]
async fn hcp_5_5_an_unknown_entry_is_permission_denied_before_its_version_is_read() {
    let h = Harness::new();
    let unknown = EntryId::new("urn:uuid:00000000-0000-4000-8000-000000000998");
    for err in [
        confirm(&h, &unknown, "confirmed", 1).await.unwrap_err(),
        set_categories(&h, &unknown, &["health"], 1)
            .await
            .unwrap_err(),
        restrict(&h, &unknown, Value::Null, 1).await.unwrap_err(),
    ] {
        assert_permission_denied(&err);
    }
}

// ---- set-categories -------------------------------------------------------------

#[tokio::test]
async fn hcp_4_2_1_new_categories_decide_which_grants_reach_the_entry() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Vegetarian", &["preferences"], now).await;
    let issued = issue(&h, "t-cats", now).await;
    assert_eq!(disclose(&h, &issued, "Vegetarian", now).await.len(), 1);

    let r = set_categories(&h, &id, &["health"], 1).await.unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(
        v["entry"]["classification"]["categories"],
        json!(["health"])
    );
    assert_eq!(v["entry"]["record"]["version"], 1, "no new version");
    // The grant covers `preferences` only: the entry is out of its reach now.
    assert!(disclose(&h, &issued, "Vegetarian", now).await.is_empty());

    let ev = last(&h, HcpEventKind::ContextRecategorized).await;
    let change = ev.change.unwrap();
    assert_eq!(change.from, Some(vec!["preferences".to_string()]));
    assert_eq!(change.to, Some(vec!["health".to_string()]));
}

// ---- restrict-purposes ------------------------------------------------------------

#[tokio::test]
async fn hcp_4_2_6_a_narrowing_withholds_the_entry_and_null_removes_it() {
    let h = Harness::new();
    let now = crate::clock::now();
    let id = person_creates(&h, "Vegetarian", &["preferences"], now).await;
    let issued = issue(&h, "t-purposes", now).await;

    // An empty list permits no purpose, distinct from null.
    let r = restrict(&h, &id, json!([]), 1).await.unwrap();
    assert_valid(&r);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["entry"]["classification"]["permittedPurposes"], json!([]));
    assert!(disclose(&h, &issued, "Vegetarian", now).await.is_empty());

    // Listing the grant's purpose lets it through again.
    restrict(&h, &id, json!([PURPOSE]), 1).await.unwrap();
    assert_eq!(disclose(&h, &issued, "Vegetarian", now).await.len(), 1);

    // Null removes the narrowing: the member is absent (question 14).
    let r = restrict(&h, &id, Value::Null, 1).await.unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert!(
        v["entry"]["classification"]
            .get("permittedPurposes")
            .is_none()
    );
    assert!(
        h.stores
            .entry(&id)
            .await
            .unwrap()
            .unwrap()
            .restricted_purposes
            .is_none()
    );

    let ev = last(&h, HcpEventKind::ContextRestricted).await;
    let change = ev.change.unwrap();
    assert_eq!(change.from, Some(vec![PURPOSE.to_string()]));
    assert_eq!(change.to, None);
}

#[tokio::test]
async fn hcp_4_2_1_a_revision_keeps_the_persons_narrowing() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    restrict(&h, &id, json!([]), 1).await.unwrap();
    let o = admin_origin();
    VtaHcp
        .revise_entry_managed(
            &h.ctx(&o, crate::clock::now()),
            &by(&o),
            &body(json!({
                "entryId": id.as_str(), "expectedVersion": 1, "reason": "Changed.",
                "content": { "profile": crate::stub::fixtures::TEXT_PROFILE, "value": "Vegan" },
            })),
        )
        .await
        .unwrap();
    let current = h.stores.entry(&id).await.unwrap().unwrap();
    assert_eq!(current.version.get(), 2);
    assert_eq!(current.restricted_purposes, Some(Vec::new()));
}

// ---- a hard delete survives a restore (hcp.md §10, HCP 5.4.2) ----------------

#[tokio::test]
async fn hcp_5_4_2_a_restore_cannot_bring_a_hard_deleted_entry_back() {
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    // What a backup taken before the delete would hold.
    let backed_up = h.stores.entry(&id).await.unwrap().unwrap();

    hard_delete(&h, &id).await.unwrap();
    // The marker is the id alone.
    assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id.clone()]);

    // A restore of that backup writes the entry back.
    assert!(h.stores.insert_entry(&backed_up).await.unwrap());
    assert!(h.stores.entry(&id).await.unwrap().is_some());

    // The restore's step erases it again, and leaves the marker.
    let ids = h.stores.erased_ids().await.unwrap();
    assert_eq!(h.stores.erase_restored(&ids).await.unwrap(), 1);
    assert!(h.stores.entry(&id).await.unwrap().is_none());
    assert!(h.stores.entry_versions(&id).await.unwrap().is_empty());
    assert!(
        export_all(&h).await["entries"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id.clone()]);

    // Idempotent: a re-run finds nothing to drop.
    assert_eq!(h.stores.erase_restored(&ids).await.unwrap(), 0);
}

#[tokio::test]
async fn hcp_5_4_2_a_carried_id_erases_an_entry_whose_marker_the_backup_lacks() {
    // A backup older than the delete holds the entry and no marker: the id
    // reaches the restore only by the carry, and that is enough.
    let h = Harness::new();
    let id = person_creates(&h, "Vegetarian", &["preferences"], crate::clock::now()).await;
    assert!(h.stores.erased_ids().await.unwrap().is_empty());
    assert_eq!(
        h.stores
            .erase_restored(std::slice::from_ref(&id))
            .await
            .unwrap(),
        1
    );
    assert!(h.stores.entry(&id).await.unwrap().is_none());
    assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id]);
}

/// Governance names its entry by `entryId`, a segment of the entry's store
/// keys. The pinned schema holds it to `urn:uuid:`, so NUL or another control
/// character never parses into the generated payload; `entry_governance`
/// refuses one again before any read (defence in depth).
#[test]
fn a_control_character_in_a_governance_entry_id_never_parses() {
    for bad in [
        "urn:uuid:00000000-0000-4000-8000-000000000000\0",
        "urn:uuid:00000000-0000-4000-8000-00000000000\n",
    ] {
        assert!(
            serde_json::from_value::<entries_hard_delete::Payload>(json!({ "entryId": bad }))
                .is_err()
        );
    }
}
