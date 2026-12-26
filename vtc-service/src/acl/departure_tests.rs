//! The departure batch, at the store (VTI-ACL-074 – 079, VTI-VTC-055).

use super::*;
use crate::acl::capability::{AdminRole, CapRef};
use crate::acl::resource_grant::ResourceGrant;
use crate::acl::storage::{get_acl_entry, get_acl_entry_with_bytes, store_acl_entry};
use crate::acl::{AdminAuthority, VtcRole};
use std::time::SystemTime;
use vti_common::config::StoreConfig;
use vti_common::store::Store;

const A: &str = "did:key:zWriterA";
const B: &str = "did:key:zAdopterB";
const D: &str = "did:key:zDependantD";
const M: &str = "did:key:zModeratorM";

async fn temp_ks() -> (KeyspaceHandle, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .expect("store");
    (store.keyspace("acl").expect("ks"), dir)
}

fn admin(did: &str, authority: AdminAuthority, by: Option<&str>) -> VtcAclEntry {
    let mut e = VtcAclEntry::new(did, VtcRole::Member, authority, "did:key:vtc-install");
    e.delegated_by = by.map(str::to_string);
    e
}

async fn put(ks: &KeyspaceHandle, e: &VtcAclEntry) {
    store_acl_entry(ks, e).await.unwrap();
}

async fn read(ks: &KeyspaceHandle, did: &str) -> VtcAclEntry {
    get_acl_entry(ks, did).await.unwrap().expect("stored")
}

async fn bytes(ks: &KeyspaceHandle, did: &str) -> Vec<u8> {
    get_acl_entry_with_bytes(ks, did).await.unwrap().unwrap().1
}

async fn events(ks: &KeyspaceHandle) -> usize {
    ks.prefix_iter_raw(DEPARTURE_EVENT_PREFIX.as_bytes().to_vec())
        .await
        .unwrap()
        .len()
}

/// A writes D (a moderator); B is another community administrator.
async fn seeded() -> (KeyspaceHandle, tempfile::TempDir) {
    let (ks, dir) = temp_ks().await;
    put(&ks, &admin(A, AdminAuthority::community_admin(), None)).await;
    put(&ks, &admin(B, AdminAuthority::community_admin(), None)).await;
    put(
        &ks,
        &admin(D, AdminAuthority::for_role(AdminRole::Moderator), Some(A)),
    )
    .await;
    (ks, dir)
}

fn appointment(granter: &str, granter_entry: Option<String>) -> ResourceGrant {
    let mut g: ResourceGrant = serde_json::from_value(serde_json::json!({
        "capability": "vtc.groups.manage",
        "resource": "group:grp_x",
        "delegatedBy": granter,
        "grantedAt": affinidi_time::format_rfc3339(SystemTime::now()).unwrap(),
    }))
    .unwrap();
    g.delegator_entry = granter_entry;
    g
}

fn revocation(compromised: bool) -> DepartureKind {
    DepartureKind::Revocation { compromised }
}

/// VTI-ACL-074: every stored entry has an id, its writer is recorded by that
/// id, and a rewrite keeps both and counts up the version.
#[tokio::test]
async fn vti_acl_074_the_writer_is_recorded_by_entry_id() {
    let (ks, _d) = seeded().await;
    let a = read(&ks, A).await;
    let d = read(&ks, D).await;
    assert!(a.lineage.entry_id.is_some());
    assert_eq!(d.lineage.writer_entry, a.lineage.entry_id);
    assert_eq!(d.lineage.version, 1);
    let id = d.lineage.entry_id.clone();
    let mut again = d.clone();
    again.label = Some("relabelled".into());
    put(&ks, &again).await;
    let d2 = read(&ks, D).await;
    assert_eq!(d2.lineage.entry_id, id);
    assert_eq!(d2.lineage.writer_entry, a.lineage.entry_id);
    assert_eq!(d2.lineage.version, 2);
}

/// A row written before lineage was recorded reads, confers as before, and is
/// given an id and its writer by the boot pass.
#[tokio::test]
async fn a_legacy_row_reads_and_is_assigned_at_boot() {
    let (ks, _d) = temp_ks().await;
    put(&ks, &admin(A, AdminAuthority::community_admin(), None)).await;
    let mut legacy = serde_json::to_value(admin(
        D,
        AdminAuthority::for_role(AdminRole::Moderator),
        Some(A),
    ))
    .unwrap();
    for k in ["entryId", "writerEntry", "version", "dependantSuspension"] {
        legacy.as_object_mut().unwrap().remove(k);
    }
    ks.insert_raw(
        acl_key(D).into_bytes(),
        serde_json::to_vec(&legacy).unwrap(),
    )
    .await
    .unwrap();
    let d = read(&ks, D).await;
    assert!(d.lineage.entry_id.is_none() && d.lineage.writer_entry.is_none());
    assert!(d.lineage.confers());
    assert!(d.can_any(Capability::JoinDecide) || d.is_administrator());
    assert!(assign_entry_ids(&ks).await.unwrap() >= 1);
    let d = read(&ks, D).await;
    assert!(d.lineage.entry_id.is_some());
    assert_eq!(d.lineage.writer_entry, read(&ks, A).await.lineage.entry_id);
    assert_eq!(assign_entry_ids(&ks).await.unwrap(), 0, "idempotent");
}

/// VTI-ACL-075 item 1: a revocation naming an eligible adopter transfers the
/// dependant to it, unchanged but for its writer, in the batch that removes
/// the departing entry — with an event row for the audit log.
#[tokio::test]
async fn vti_acl_075_a_dependant_is_transferred_to_an_eligible_adopter() {
    let (ks, _d) = seeded().await;
    let before = read(&ks, D).await;
    let b = get_acl_entry_with_bytes(&ks, B).await.unwrap();
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, revocation(false), B).with_adopter(b),
    )
    .await
    .unwrap()
    .expect("applied");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Transferred);
    assert!(get_acl_entry(&ks, A).await.unwrap().is_none());
    let d = read(&ks, D).await;
    assert_eq!(d.lineage.writer_entry, read(&ks, B).await.lineage.entry_id);
    assert_eq!(d.delegated_by.as_deref(), Some(B));
    assert_eq!(d.admin, before.admin, "nothing else changes");
    assert!(d.lineage.suspension.is_none());
    assert!(d.is_administrator());
    assert_eq!(events(&ks).await, 1);
}

/// An adopter that could not itself write the dependant does not take it: it
/// is suspended `adopterIneligible`, and confers nothing.
#[tokio::test]
async fn an_ineligible_adopter_leaves_the_dependant_suspended() {
    let (ks, _d) = seeded().await;
    // An auditor holds no role that could write a moderator.
    put(
        &ks,
        &admin(M, AdminAuthority::for_role(AdminRole::Auditor), None),
    )
    .await;
    let m = get_acl_entry_with_bytes(&ks, M).await.unwrap();
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, revocation(false), B).with_adopter(m),
    )
    .await
    .unwrap()
    .unwrap();
    match &out[0].outcome {
        Outcome::Suspended(s) => assert_eq!(s.cause, SuspensionCause::AdopterIneligible),
        o => panic!("{o:?}"),
    }
    let d = read(&ks, D).await;
    assert!(d.lineage.suspension.is_some());
    assert!(!d.is_administrator());
}

/// A dependant named as the adopter of its own writer's departure does not
/// adopt itself.
#[tokio::test]
async fn a_dependant_cannot_adopt_itself() {
    let (ks, _d) = seeded().await;
    let mut d = read(&ks, D).await;
    d.admin = AdminAuthority::community_admin();
    put(&ks, &d).await;
    let d = get_acl_entry_with_bytes(&ks, D).await.unwrap();
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, revocation(false), B).with_adopter(d),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(matches!(out[0].outcome, Outcome::Suspended(_)));
    assert!(read(&ks, D).await.lineage.suspension.is_some());
}

/// VTI-ACL-076: stated compromised, nothing is transferred.
#[tokio::test]
async fn vti_acl_076_compromised_suspends_everything() {
    let (ks, _d) = seeded().await;
    let b = get_acl_entry_with_bytes(&ks, B).await.unwrap();
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, revocation(true), B).with_adopter(b),
    )
    .await
    .unwrap()
    .unwrap();
    match &out[0].outcome {
        Outcome::Suspended(s) => assert_eq!(s.cause, SuspensionCause::Compromised),
        o => panic!("{o:?}"),
    }
}

/// VTI-ACL-075 item 2: a suspended entry confers nothing — no capability, no
/// approval, no sign-in — and keeps what it holds.
#[tokio::test]
async fn vti_acl_075_a_suspended_entry_confers_nothing() {
    let (ks, _d) = seeded().await;
    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    let d = read(&ks, D).await;
    assert_eq!(d.admin, AdminAuthority::for_role(AdminRole::Moderator));
    for c in Capability::ALL {
        assert!(!d.can(c, None), "{c:?}");
        assert!(!d.can_any(c), "{c:?}");
        assert!(!d.can_approve(&CapRef::all(c)), "{c:?}");
    }
    assert!(!d.is_administrator());
    assert!(crate::acl::auth_role_for(&d).is_err());
    assert!(d.capability_list().is_empty());
    assert!(
        crate::acl::require_any_capability(&ks, D, Capability::JoinDecide)
            .await
            .is_err()
    );
}

/// Atomicity: a departure decided on a row that changed since writes nothing.
#[tokio::test]
async fn a_stale_row_writes_nothing() {
    let (ks, _d) = seeded().await;
    let stale = bytes(&ks, A).await;
    let mut a = read(&ks, A).await;
    a.label = Some("changed meanwhile".into());
    put(&ks, &a).await;
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, stale, DepartureKind::Removal, B),
    )
    .await
    .unwrap();
    assert!(out.is_none());
    assert!(get_acl_entry(&ks, A).await.unwrap().is_some());
    assert!(read(&ks, D).await.lineage.suspension.is_none());
    assert_eq!(events(&ks).await, 0);

    // And a bound row (the caller's) that changed refuses it too.
    let b_stale = bytes(&ks, B).await;
    let mut b = read(&ks, B).await;
    b.label = Some("narrowed meanwhile".into());
    put(&ks, &b).await;
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B)
            .with_bound(Some((B, b_stale))),
    )
    .await
    .unwrap();
    assert!(out.is_none());
    assert!(get_acl_entry(&ks, A).await.unwrap().is_some());
    assert!(read(&ks, D).await.lineage.suspension.is_none());
    assert_eq!(events(&ks).await, 0);
}

/// A lapse keeps the lapsed entry and suspends what it wrote.
#[tokio::test]
async fn a_lapse_suspends_and_keeps_the_entry() {
    let (ks, _d) = seeded().await;
    let mut a = read(&ks, A).await;
    a.expires_at = Some(1);
    put(&ks, &a).await;
    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Lapse, "sweep"),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(get_acl_entry(&ks, A).await.unwrap().is_some());
    let s = read(&ks, D).await.lineage.suspension.expect("suspended");
    assert_eq!(s.cause, SuspensionCause::Expired);
    assert_eq!(s.departed, A);
}

/// The check-time backstop: before any departure is carried out, an entry
/// whose writer has expired, or is no longer stored, confers nothing.
#[tokio::test]
async fn vti_acl_075_an_unswept_departed_writer_confers_nothing() {
    let (ks, _d) = seeded().await;
    assert!(read(&ks, D).await.is_administrator());
    let mut a = read(&ks, A).await;
    a.expires_at = Some(1);
    put(&ks, &a).await;
    let d = read(&ks, D).await;
    assert!(d.lineage.writer_departed);
    assert!(!d.is_administrator());

    let (ks, _d) = seeded().await;
    crate::acl::delete_acl_entry(&ks, A).await.unwrap();
    assert!(read(&ks, D).await.lineage.writer_departed);
    let listed = crate::acl::list_acl_entries(&ks).await.unwrap();
    assert!(
        listed
            .iter()
            .find(|e| e.did == D)
            .unwrap()
            .lineage
            .writer_departed
    );
}

/// VTI-VTC-055: an appointer's departure makes the appointment a dependant,
/// suspended without an adopter; while suspended it confers nothing.
#[tokio::test]
async fn vti_vtc_055_an_appointers_departure_suspends_the_appointment() {
    let (ks, _d) = seeded().await;
    let a_id = read(&ks, A).await.lineage.entry_id;
    let mut member = admin(M, AdminAuthority::none(), None);
    member.resource_grants = vec![appointment(A, a_id)];
    put(&ks, &member).await;
    let q = ResourceQualifier::Group("grp_x".into());
    assert!(read(&ks, M).await.can(Capability::GroupsManage, Some(&q)));
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        out.iter()
            .any(|o| o.dependant.kind == DependantKind::Appointment)
    );
    let m = read(&ks, M).await;
    assert!(m.resource_grants[0].suspension.is_some());
    assert!(!m.can(Capability::GroupsManage, Some(&q)));
}

/// VTI-VTC-055: an appointment under review for its appointer's loss of
/// covering authority confers nothing.
#[test]
fn vti_vtc_055_an_appointment_under_review_confers_nothing() {
    let mut g = appointment(A, None);
    let now = SystemTime::now();
    assert!(g.stands(now));
    g.review = Some(crate::acl::resource_grant::GrantReview {
        granter: A.into(),
        raised_at: now,
        deadline: now,
    });
    assert!(!g.stands(now));
}

/// VTI-ACL-078: a withdrawn suspended entry is itself departing, so what it
/// wrote is suspended in turn; a member's entry keeps its membership.
#[tokio::test]
async fn vti_acl_078_a_withdrawal_cascades() {
    let (ks, _d) = seeded().await;
    let e_did = "did:key:zSecondLevel";
    let mut d = read(&ks, D).await;
    d.admin = AdminAuthority::community_admin();
    put(&ks, &d).await;
    put(
        &ks,
        &admin(e_did, AdminAuthority::for_role(AdminRole::Auditor), Some(D)),
    )
    .await;
    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    // One level at a time: E still stands while D is merely suspended.
    assert!(read(&ks, e_did).await.lineage.suspension.is_none());
    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(
            D,
            bytes(&ks, D).await,
            DepartureKind::Withdrawal {
                keep_membership: true,
            },
            "sweep",
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let d = read(&ks, D).await;
    assert_eq!(d.admin, AdminAuthority::none());
    assert!(d.lineage.suspension.is_none());
    let s = read(&ks, e_did).await.lineage.suspension.expect("cascaded");
    assert_eq!(s.cause, SuspensionCause::Withdrawn);
    assert_eq!(s.departed, D);
}

/// VTI-ACL-074: "An amendment by another writer MUST NOT change that record."
/// Another administrator's write moves `delegated_by` but not the writer.
#[tokio::test]
async fn vti_acl_074_another_writers_amendment_keeps_the_writer_record() {
    let (ks, _d) = seeded().await;
    let a_id = read(&ks, A).await.lineage.entry_id;
    let mut d = read(&ks, D).await;
    d.delegated_by = Some(B.into());
    d.lineage.writer_entry = read(&ks, B).await.lineage.entry_id;
    d.label = Some("amended by B".into());
    put(&ks, &d).await;
    let d = read(&ks, D).await;
    assert_eq!(d.delegated_by.as_deref(), Some(B));
    assert_eq!(d.lineage.writer_entry, a_id, "the record is A's");
    // So A's departure still reaches it.
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(out.len(), 1);
}

/// A write never lifts a suspension: only a re-establishment does
/// (VTI-ACL-077).
#[tokio::test]
async fn vti_acl_077_a_write_keeps_a_suspension() {
    let (ks, _d) = seeded().await;
    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    let mut d = read(&ks, D).await;
    d.lineage.suspension = None;
    d.delegated_by = Some(B.into());
    put(&ks, &d).await;
    let d = read(&ks, D).await;
    assert!(d.lineage.suspension.is_some());
    assert!(!d.is_administrator());
}

/// VTI-ACL-074: a lapse is a departure, so renewing a lapsed writer does not
/// revive what it wrote. The store refuses the renewal while the lapse is not
/// carried out; once it is, the renewal lands and the dependants stay
/// suspended.
#[tokio::test]
async fn vti_acl_074_a_renewal_after_lapse_does_not_revive_dependants() {
    let (ks, _d) = seeded().await;
    let mut a = read(&ks, A).await;
    a.expires_at = Some(1);
    put(&ks, &a).await;
    let mut renewed = read(&ks, A).await;
    renewed.expires_at = None;
    let refused = store_acl_entry(&ks, &renewed).await;
    assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
    assert!(read(&ks, A).await.is_expired(now_epoch()));

    depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Lapse, "sweep"),
    )
    .await
    .unwrap()
    .unwrap();
    put(&ks, &renewed).await;
    assert!(!read(&ks, A).await.is_expired(now_epoch()));
    let d = read(&ks, D).await;
    assert!(d.lineage.suspension.is_some(), "still suspended");
    assert!(!d.is_administrator());
}

/// An entry holding no administrative authority is no dependant, and its
/// writer's departure leaves its membership alone.
#[tokio::test]
async fn a_member_entry_without_authority_is_unaffected() {
    let (ks, _d) = seeded().await;
    let mut d = read(&ks, D).await;
    d.admin = AdminAuthority::none();
    put(&ks, &d).await;
    crate::acl::delete_acl_entry(&ks, A).await.unwrap();
    let d = read(&ks, D).await;
    assert!(d.departure_refusal().is_none());
    assert!(!d.confers_nothing_by_departure());
}

/// Every departure event row in the keyspace.
async fn event_rows(ks: &KeyspaceHandle) -> Vec<DepartureEvent> {
    ks.prefix_iter_raw(DEPARTURE_EVENT_PREFIX.as_bytes().to_vec())
        .await
        .unwrap()
        .into_iter()
        .map(|(_, v)| serde_json::from_slice(&v).unwrap())
        .collect()
}

/// VTI-ACL-078, CONVENTIONS §15 item 8: the community's one mapping from a
/// departure to its cause. Only a revocation states `revoked`.
#[test]
fn vti_acl_078_each_departure_states_its_own_cause() {
    let cases = [
        (
            DepartureKind::Revocation { compromised: false },
            false,
            SuspensionCause::Revoked,
        ),
        (
            DepartureKind::Revocation { compromised: false },
            true,
            SuspensionCause::AdopterIneligible,
        ),
        (
            DepartureKind::Revocation { compromised: true },
            true,
            SuspensionCause::Compromised,
        ),
        (DepartureKind::Removal, false, SuspensionCause::Removed),
        (DepartureKind::Lapse, false, SuspensionCause::Expired),
        (
            DepartureKind::Withdrawal {
                keep_membership: true,
            },
            false,
            SuspensionCause::Withdrawn,
        ),
    ];
    for (kind, adopter_named, cause) in cases {
        assert_eq!(kind.suspension_cause(adopter_named), cause, "{kind:?}");
    }
}

/// VTI-ACL-074, VTI-ACL-078: a removal that is not a revocation — a member's
/// removal, an invitation's withdrawal — suspends every dependant `removed`,
/// and the event the audit log receives says the same.
#[tokio::test]
async fn vti_acl_078_a_removal_suspends_removed_not_revoked() {
    let (ks, _d) = seeded().await;
    let out = depart_if_unchanged(
        &ks,
        &[],
        Departure::new(A, bytes(&ks, A).await, DepartureKind::Removal, B),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!out.is_empty());
    for o in &out {
        match &o.outcome {
            Outcome::Suspended(s) => assert_eq!(s.cause, SuspensionCause::Removed),
            other => panic!("suspended, got {other:?}"),
        }
    }
    let s = read(&ks, D).await.lineage.suspension.expect("suspended");
    assert_eq!(s.cause, SuspensionCause::Removed);
    let events = event_rows(&ks).await;
    assert!(events.iter().any(|e| e.event == "suspend"), "{events:?}");
    assert!(
        events
            .iter()
            .filter(|e| e.event == "suspend")
            .all(|e| e.cause == Some(SuspensionCause::Removed)),
        "{events:?}"
    );
}

/// An operator's offline removal (`vtc acl remove`) is a removal too.
#[tokio::test]
async fn vti_acl_078_an_offline_removal_suspends_removed() {
    let (ks, _d) = seeded().await;
    let out = remove_offline(&ks, A, "vtc:acl-cli").await.unwrap();
    assert!(!out.is_empty());
    let s = read(&ks, D).await.lineage.suspension.expect("suspended");
    assert_eq!(s.cause, SuspensionCause::Removed);
}

/// A suspension stored before AclEntry 0.6 — a removal recorded `revoked` —
/// still reads, under the cause it was stored with.
#[tokio::test]
async fn a_suspension_stored_before_0_6_still_reads() {
    let (ks, _d) = seeded().await;
    // Written as the row was stored, not through a write path (which keeps
    // the prior row's suspension).
    let mut row: serde_json::Value = serde_json::from_slice(&bytes(&ks, D).await).unwrap();
    row["dependantSuspension"] = serde_json::json!({
        "departed": A,
        "cause": "revoked",
        "suspendedAt": 1,
        "withdrawAfter": 4_000_000_000u64,
    });
    ks.insert_raw(acl_key(D).into_bytes(), serde_json::to_vec(&row).unwrap())
        .await
        .unwrap();
    let s = read(&ks, D).await.lineage.suspension.expect("suspended");
    assert_eq!(s.cause, SuspensionCause::Revoked);
}
