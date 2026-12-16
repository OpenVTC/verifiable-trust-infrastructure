//! The public projection of `vta/dids/keys/list` (CONVENTIONS §8, §11), named
//! by the requirement each test holds.

use serde_json::{Value, json};
use vta_sdk::key_assurance::RecoveryCommitment;
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};

use super::*;
use crate::{Assurance, RevokedKey, RoleKey, fragment_for, render};

const DID: &str = "did:webvh:QmScid:vtc.example";

fn key(role: IdentityKeyRole, key_type: KeyType, fill: u8) -> RoleKey {
    RoleKey {
        role,
        key_type,
        public_key: vec![fill; 32],
    }
}

fn base() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
    })
}

fn vm(key_type: KeyType, fill: u8) -> String {
    format!("{DID}#{}", fragment_for(key_type, &[fill; 32]).unwrap())
}

fn layout(attestation_fill: u8) -> Vec<RoleKey> {
    vec![
        key(
            IdentityKeyRole::Attestation,
            KeyType::Ed25519,
            attestation_fill,
        ),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 3),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 4),
    ]
}

fn level2(attestation_fill: u8, revoked: &[RevokedKey]) -> Value {
    render(
        &base(),
        &layout(attestation_fill),
        revoked,
        &Assurance::RoleSeparated,
    )
    .unwrap()
}

fn uk(mb: &str) -> UpdateKey {
    UpdateKey {
        public_key_multibase: mb.into(),
        commitment: format!("hash-of-{mb}"),
    }
}

/// An Ed25519 multikey a test can name: `0xed01` and 32 bytes of `fill`.
fn ed_mb(fill: u8) -> String {
    let mut mc = vec![0xed, 0x01];
    mc.extend_from_slice(&[fill; 32]);
    multibase::encode(multibase::Base::Base58Btc, mc)
}

fn version<'a>(id: &'a str, doc: &'a Value, update: &str, next: &[&str]) -> Version<'a> {
    Version {
        version_id: id,
        document: doc,
        update_keys: vec![uk(update)],
        next_key_hashes: next.iter().map(|s| s.to_string()).collect(),
    }
}

fn role(listing: &[RoleListing], r: IdentityKeyRole) -> &RoleListing {
    listing.iter().find(|l| l.role == r).unwrap()
}

#[test]
fn a_level_one_identity_is_refused_not_guessed_conventions_3_1() {
    let doc = json!({
        "id": DID,
        "verificationMethod": [{ "id": "#key-0", "type": "Multikey", "publicKeyMultibase": ed_mb(1) }],
        "authentication": ["#key-0"],
        "assertionMethod": ["#key-0"],
    });
    let h = [version("1-Qm", &doc, &ed_mb(9), &["n"])];
    let err = list(&h, &roles_asked(None), false, KeyType::Ed25519).unwrap_err();
    assert!(
        matches!(
            err,
            ListingError::NotKeyRoleIdentity(NotKeyRoleIdentity::SingleKey)
        ),
        "{err:?}"
    );
}

#[test]
fn every_role_asked_is_answered_including_an_empty_one() {
    let doc = level2(1, &[]);
    let up = ed_mb(9);
    let h = [version("1-Qm", &doc, &up, &["hash-next"])];
    let listing = list(&h, &roles_asked(None), false, KeyType::Ed25519).unwrap();
    assert_eq!(listing.len(), 5);
    assert!(
        role(&listing, IdentityKeyRole::Authenticator)
            .keys
            .is_empty()
    );

    let attestation = role(&listing, IdentityKeyRole::Attestation);
    assert_eq!(attestation.relationships, vec!["assertionMethod"]);
    let k = &attestation.keys[0];
    assert_eq!(
        k.verification_method.as_deref(),
        Some(vm(KeyType::Ed25519, 1).as_str())
    );
    assert_eq!(k.state, ListedState::Active);
    assert_eq!(k.relationships, vec!["assertionMethod"]);
    assert_eq!(k.published_in_version_id.as_deref(), Some("1-Qm"));
    assert!(attestation.recovery_committed.is_none());

    let messaging = role(&listing, IdentityKeyRole::Messaging);
    assert_eq!(messaging.keys[0].key_type, KeyType::X25519);
}

#[test]
fn the_update_role_states_the_authority_and_its_commitment_vti_key_093() {
    let doc = level2(1, &[]);
    let up = ed_mb(9);
    let h = [version("1-Qm", &doc, &up, &["hash-next"])];
    let listing = list(&h, &[IdentityKeyRole::Update], false, KeyType::Ed25519).unwrap();
    assert_eq!(listing.len(), 1);
    let update = &listing[0];
    assert!(update.relationships.is_empty());
    // Level 2 commits no recovery key (CONVENTIONS §3.4.1).
    assert_eq!(update.recovery_committed, Some(false));
    let active = &update.keys[0];
    assert_eq!(active.state, ListedState::Active);
    assert!(active.verification_method.is_none());
    assert_eq!(active.public_key_multibase.as_deref(), Some(up.as_str()));
    assert_eq!(active.update_key_class, Some(UpdateKeyClass::Routine));
    let committed = &update.keys[1];
    assert_eq!(committed.state, ListedState::Committed);
    // A commitment does not reveal its key (keys/list: absent while committed).
    assert!(committed.public_key_multibase.is_none());
    assert_eq!(committed.commitment.as_deref(), Some("hash-next"));
}

#[test]
fn a_recovery_commitment_is_reported_truthfully_conventions_5_3() {
    let doc = render(
        &base(),
        &layout(1),
        &[],
        &Assurance::Recoverable(RecoveryCommitment::Single("hash-recovery".into())),
    )
    .unwrap();
    let h = [version(
        "1-Qm",
        &doc,
        &ed_mb(9),
        &["hash-next", "hash-recovery"],
    )];
    let listing = list(&h, &[IdentityKeyRole::Update], false, KeyType::Ed25519).unwrap();
    assert_eq!(listing[0].recovery_committed, Some(true));
    let classes: Vec<_> = listing[0]
        .keys
        .iter()
        .filter(|k| k.state == ListedState::Committed)
        .map(|k| (k.commitment.clone().unwrap(), k.update_key_class.unwrap()))
        .collect();
    assert_eq!(
        classes,
        vec![
            ("hash-next".to_string(), UpdateKeyClass::Routine),
            ("hash-recovery".to_string(), UpdateKeyClass::Recovery),
        ]
    );

    // Declared but not among the commitments: `false`, the defect reported
    // rather than hidden.
    let h = [version("1-Qm", &doc, &ed_mb(9), &["hash-next"])];
    let listing = list(&h, &[IdentityKeyRole::Update], false, KeyType::Ed25519).unwrap();
    assert_eq!(listing[0].recovery_committed, Some(false));
}

#[test]
fn a_retired_key_is_listed_only_when_asked_conventions_8() {
    let v1 = level2(1, &[]);
    let v2 = level2(2, &[]);
    let (a, b) = (ed_mb(9), ed_mb(8));
    let h = [
        version("1-Qa", &v1, &a, &["hash-of-b"]),
        Version {
            update_keys: vec![uk(&b)],
            ..version("2-Qb", &v2, &b, &["hash-c"])
        },
    ];
    let without = list(&h, &roles_asked(None), false, KeyType::Ed25519).unwrap();
    let attestation = role(&without, IdentityKeyRole::Attestation);
    assert_eq!(attestation.keys.len(), 1);
    assert_eq!(
        attestation.keys[0].verification_method.as_deref(),
        Some(vm(KeyType::Ed25519, 2).as_str())
    );
    assert_eq!(
        attestation.keys[0].published_in_version_id.as_deref(),
        Some("2-Qb")
    );
    // The operational key carried over keeps the version that first published it.
    assert_eq!(
        role(&without, IdentityKeyRole::Operational).keys[0]
            .published_in_version_id
            .as_deref(),
        Some("1-Qa")
    );
    assert_eq!(role(&without, IdentityKeyRole::Update).keys.len(), 2);

    let with = list(&h, &roles_asked(None), true, KeyType::Ed25519).unwrap();
    let attestation = role(&with, IdentityKeyRole::Attestation);
    let retired = &attestation.keys[1];
    assert_eq!(retired.state, ListedState::Retired);
    assert!(retired.relationships.is_empty());
    assert_eq!(retired.removed_in_version_id.as_deref(), Some("2-Qb"));
    let update = role(&with, IdentityKeyRole::Update);
    let old = update
        .keys
        .iter()
        .find(|k| k.state == ListedState::Retired)
        .unwrap();
    assert_eq!(old.public_key_multibase.as_deref(), Some(a.as_str()));
    assert_eq!(old.removed_in_version_id.as_deref(), Some("2-Qb"));
}

#[test]
fn a_revoked_key_the_document_lists_is_always_included_keys_list_item_4() {
    let since = affinidi_time::parse_rfc3339("2026-12-01T00:00:00Z").unwrap();
    let v1 = level2(1, &[]);
    let v2 = level2(
        2,
        &[RevokedKey {
            key_type: KeyType::Ed25519,
            public_key: vec![1; 32],
            compromised_since: since,
        }],
    );
    let h = [
        version("1-Qa", &v1, &ed_mb(9), &["n"]),
        version("2-Qb", &v2, &ed_mb(8), &["m"]),
    ];
    let listing = list(&h, &[IdentityKeyRole::Attestation], false, KeyType::Ed25519).unwrap();
    let keys = &listing[0].keys;
    assert_eq!(keys.len(), 2, "{keys:?}");
    let revoked = &keys[1];
    assert_eq!(revoked.state, ListedState::Revoked);
    assert!(revoked.relationships.is_empty());
    assert!(revoked.compromised_since.is_some());
    assert_eq!(revoked.removed_in_version_id.as_deref(), Some("2-Qb"));
}

#[test]
fn a_role_asked_twice_is_answered_once() {
    let asked = roles_asked(Some(&[
        IdentityKeyRole::Update,
        IdentityKeyRole::Attestation,
        IdentityKeyRole::Update,
    ]));
    assert_eq!(
        asked,
        vec![IdentityKeyRole::Update, IdentityKeyRole::Attestation]
    );
}

#[test]
fn the_public_projection_states_no_custody_conventions_11() {
    let doc = level2(1, &[]);
    let h = [version("1-Qm", &doc, &ed_mb(9), &["n"])];
    let listing = list(&h, &roles_asked(None), true, KeyType::Ed25519).unwrap();
    let text = serde_json::to_string(&listing).unwrap();
    for member in [
        "custody",
        "label",
        "retireAfter",
        "activatesAt",
        "\"pending\"",
        "\"staged\"",
        "\"retiring\"",
    ] {
        assert!(!text.contains(member), "{member} in {text}");
    }
}

/// CONVENTIONS §11: `includeHistory` states each change's kind, state and
/// version identifiers — an addition, a revocation and every movement of the
/// update authority — newest first.
#[test]
fn rotations_read_from_the_history_conventions_11() {
    let created = level2(1, &[]);
    // A second operational key joins (keys/add).
    let mut keys = layout(1);
    keys.push(key(IdentityKeyRole::Operational, KeyType::Ed25519, 5));
    let added = render(&base(), &keys, &[], &Assurance::RoleSeparated).unwrap();
    // The attestation key is replaced, and the old one revoked.
    let revoked = RevokedKey {
        key_type: KeyType::Ed25519,
        public_key: vec![1; 32],
        compromised_since: affinidi_time::parse_rfc3339("2026-12-01T00:00:00Z").unwrap(),
    };
    keys[0] = key(IdentityKeyRole::Attestation, KeyType::Ed25519, 2);
    let replaced = render(&base(), &keys, &[revoked], &Assurance::RoleSeparated).unwrap();
    let (u1, u2, u3) = (ed_mb(9), ed_mb(10), ed_mb(11));
    let h = [
        version("1-Qa", &created, &u1, &["n1"]),
        version("2-Qb", &added, &u2, &["n2"]),
        version("3-Qc", &replaced, &u3, &["n3"]),
    ];
    let records = rotations(&h, &roles_asked(None));
    let summary: Vec<(&str, IdentityKeyRole, ChangeKind)> = records
        .iter()
        .map(|r| (r.started_in_version_id.as_str(), r.role, r.kind))
        .collect();
    assert_eq!(
        summary,
        [
            ("3-Qc", IdentityKeyRole::Update, ChangeKind::Planned),
            ("3-Qc", IdentityKeyRole::Attestation, ChangeKind::Compromise),
            ("2-Qb", IdentityKeyRole::Update, ChangeKind::Planned),
            ("2-Qb", IdentityKeyRole::Operational, ChangeKind::Addition),
        ]
    );
    let add = &records[3];
    assert_eq!(add.successors, vec![vm(KeyType::Ed25519, 5)]);
    assert!(add.predecessors.is_empty());
    assert_eq!(add.state, ChangeState::Completed);
    assert_eq!(add.rotation_id, "2-Qb/operational");
    let update = &records[2];
    assert_eq!(update.predecessors, vec![u1]);
    assert_eq!(update.successors, vec![u2]);
    let json = serde_json::to_value(&records[1]).unwrap();
    assert_eq!(json["kind"], "compromise");
    assert_eq!(json["state"], "completed");
}

#[test]
fn a_history_of_one_version_has_no_rotation() {
    let doc = level2(1, &[]);
    let h = [version("1-Qa", &doc, &ed_mb(9), &["n"])];
    assert!(rotations(&h, &roles_asked(None)).is_empty());
}

/// The two rows a planned rotation of `role` writes (`role_schedule:`), one
/// per side, as the activation of its phase-1 entry writes them: the switch
/// at `switch_at`, the overlap ending 100 s later.
fn rotation_rows(
    rotation_id: &str,
    role: IdentityKeyRole,
    predecessor: &str,
    successor: &str,
    started: &str,
    switch_at: i64,
) -> Vec<KeySchedule> {
    vec![
        schedule_row(
            rotation_id,
            role,
            successor,
            ScheduleSide::Successor,
            predecessor,
            started,
            switch_at,
        ),
        schedule_row(
            rotation_id,
            role,
            predecessor,
            ScheduleSide::Predecessor,
            successor,
            started,
            switch_at,
        ),
    ]
}

fn schedule_row(
    rotation_id: &str,
    role: IdentityKeyRole,
    key_id: &str,
    side: ScheduleSide,
    counterpart: &str,
    started: &str,
    switch_at: i64,
) -> KeySchedule {
    KeySchedule {
        key_id: key_id.into(),
        did: DID.into(),
        role: role.to_string(),
        rotation_id: rotation_id.into(),
        side,
        counterpart: counterpart.into(),
        started_in_version_id: started.into(),
        cache_horizon_at: switch_at - 10,
        switch_at,
        overlap_until: switch_at + 100,
        auto_retire: true,
        initiated_by: Some("did:key:zInitiator".into()),
    }
}

/// A level-2 document whose operational keys are those of `fills`.
fn operational(fills: &[u8]) -> Value {
    let mut keys = layout(1);
    keys.remove(1);
    for f in fills {
        keys.push(key(IdentityKeyRole::Operational, KeyType::Ed25519, *f));
    }
    render(&base(), &keys, &[], &Assurance::RoleSeparated).unwrap()
}

/// The operational key 3 replaced by 5 under a planned rotation: created,
/// phase 1 (both published), and phase 4 (the predecessor retired).
fn operational_rotation_docs() -> (Value, Value, Value) {
    (operational(&[3]), operational(&[3, 5]), operational(&[5]))
}

const SWITCH: i64 = 1_000;
const OVERLAP_END: i64 = SWITCH + 100;

/// CONVENTIONS §10.2, §11; VTI-KEY-122: a planned rotation the schedules
/// record is one change record — `planned`, `staged` before the switch and
/// `overlapping` from it, with its times, keys and initiator — and it stands
/// in place of the phase-1 entry the history alone reads as an addition.
#[test]
fn vti_key_122_a_planned_rotation_is_read_from_its_schedules_conventions_10_2() {
    let (created, staged, _) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
    ];
    let times = [0, 500];
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    let asked = roles_asked(None);

    let before = planned_rotations(&h, &times, &asked, &rows, SWITCH - 1).unwrap();
    assert_eq!(before.len(), 1);
    let r = &before[0];
    assert_eq!(r.rotation_id, "prv-1");
    assert_eq!(r.role, IdentityKeyRole::Operational);
    assert_eq!(r.kind, ChangeKind::Planned);
    assert_eq!(r.state, ChangeState::Staged);
    assert_eq!(r.predecessors, vec![old.clone()]);
    assert_eq!(r.successors, vec![new.clone()]);
    assert_eq!(r.ended_in_version_id, None);
    let json = serde_json::to_value(r).unwrap();
    assert_eq!(json["state"], "staged");
    assert_eq!(json["activatesAt"], "1970-01-01T00:16:40Z");
    assert_eq!(json["cacheHorizonAt"], "1970-01-01T00:16:30Z");
    assert_eq!(json["overlapUntil"], "1970-01-01T00:18:20Z");
    assert_eq!(json["autoRetire"], true);
    assert_eq!(json["initiatedBy"], "did:key:zInitiator");
    assert!(json.get("endedInVersionId").is_none());
    assert!(json.get("endedAt").is_none());

    let after = planned_rotations(&h, &times, &asked, &rows, SWITCH).unwrap();
    assert_eq!(after[0].state, ChangeState::Overlapping);

    // The history alone reads phase 1 as an addition; the rotation stands in
    // its place, and in no other record's.
    let history = rotations(&h, &asked);
    let superseded: Vec<&RotationRecord> = history.iter().filter(|x| r.supersedes(x)).collect();
    assert_eq!(superseded.len(), 1);
    assert_eq!(superseded[0].kind, ChangeKind::Addition);
    assert_eq!(superseded[0].role, IdentityKeyRole::Operational);

    // A role not asked is not answered.
    assert!(
        planned_rotations(&h, &times, &[IdentityKeyRole::Messaging], &rows, 999)
            .unwrap()
            .is_empty()
    );
}

/// `KeyChangeState`'s `completed` is "every predecessor retired, or the
/// change is published and any overlap it began has ended": past
/// `overlapUntil` a rotation is `completed` even while its predecessor is
/// still published (`autoRetire: false`, not yet retired by request), ended
/// at `overlapUntil`; never `overlapping` for ever.
#[test]
fn past_overlap_until_a_rotation_is_completed_by_the_schemas_definition() {
    let (created, staged, _) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
    ];
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    let r = &planned_rotations(&h, &[0, 500], &roles_asked(None), &rows, OVERLAP_END).unwrap()[0];
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.ended_in_version_id, None, "no version ended it");
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:18:20Z"));
}

/// CONVENTIONS §6.4, §10.2: where the history shows a rotation ended, its
/// state and ending version are the history's: every predecessor out of the
/// role is `completed`; a successor out of it before the overlap ended
/// (retired instead), or a revoked predecessor (VTI-KEY-182: a revocation
/// supersedes it), `aborted`.
#[test]
fn a_planned_rotation_ends_where_the_history_shows_it_conventions_6_4() {
    let (created, staged, retired) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let asked = roles_asked(None);
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    let three =
        |third: &Value| -> Vec<Value> { vec![created.clone(), staged.clone(), third.clone()] };
    let read = |docs: &[Value], at: i64| {
        let h = [
            version("1-Qa", &docs[0], &ed_mb(9), &["n1"]),
            version("2-Qb", &docs[1], &ed_mb(10), &["n2"]),
            version("3-Qc", &docs[2], &ed_mb(11), &["n3"]),
        ];
        planned_rotations(&h, &[0, 500, at], &asked, &rows, 5_000)
            .unwrap()
            .remove(0)
    };

    // Retired by request after the switch, inside the overlap.
    let r = read(&three(&retired), SWITCH + 50);
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:17:30Z"));

    // Retired at `overlapUntil` (auto-retire): ended by the overlap, the
    // retirement entry named.
    let r = read(&three(&retired), OVERLAP_END + 5);
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:18:20Z"));

    // The successor retired instead, before the switch: back to the created
    // layout.
    let r = read(&three(&created), SWITCH - 100);
    assert_eq!(r.state, ChangeState::Aborted);
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));

    // Retired instead after the switch, inside the overlap: still the
    // successor retired instead of the predecessor (`keys/retire` answers
    // this abort the same way, 10a), the predecessor never used again.
    let r = read(&three(&created), SWITCH + 50);
    assert_eq!(r.state, ChangeState::Aborted);
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));

    // The predecessor revoked for compromise.
    let mut keys = layout(1);
    keys.remove(1);
    keys.push(key(IdentityKeyRole::Operational, KeyType::Ed25519, 5));
    let revoked = render(
        &base(),
        &keys,
        &[RevokedKey {
            key_type: KeyType::Ed25519,
            public_key: vec![3; 32],
            compromised_since: affinidi_time::parse_rfc3339("2026-12-01T00:00:00Z").unwrap(),
        }],
        &Assurance::RoleSeparated,
    )
    .unwrap();
    let r = read(&three(&revoked), SWITCH - 100);
    assert_eq!(r.state, ChangeState::Aborted);
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));
}

/// #3290 review S1: rotation A (3 → 5, `autoRetire: false`) leaves its
/// predecessor's row behind, 3 never retired; after A's overlap, rotation B
/// (5 → 7) replaces A's successor and completes. A is not `aborted` — its
/// successor was the key in use for the whole overlap — and it does not read
/// `overlapping` for ever: it completed when its overlap ended.
#[test]
fn a_successor_replaced_by_a_later_rotation_does_not_abort_the_first() {
    let (old, mid, newest) = (
        vm(KeyType::Ed25519, 3),
        vm(KeyType::Ed25519, 5),
        vm(KeyType::Ed25519, 7),
    );
    let (created, a_staged, b_staged, b_done) = (
        operational(&[3]),
        operational(&[3, 5]),
        operational(&[3, 5, 7]),
        operational(&[3, 7]),
    );
    // Only A's predecessor row is left: B overwrote 5's row with its own,
    // and B's end removed it.
    let a_rows = [schedule_row(
        "prv-a",
        IdentityKeyRole::Operational,
        &old,
        ScheduleSide::Predecessor,
        &mid,
        "2-Qb",
        SWITCH,
    )];
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &a_staged, &ed_mb(10), &["n2"]),
        version("3-Qc", &b_staged, &ed_mb(11), &["n3"]),
        version("4-Qd", &b_done, &ed_mb(12), &["n4"]),
    ];
    let times = [0, 500, OVERLAP_END + 10, OVERLAP_END + 200];
    let r = &planned_rotations(&h, &times, &roles_asked(None), &a_rows, 10_000).unwrap()[0];
    assert_eq!(r.rotation_id, "prv-a");
    assert_eq!(r.successors, vec![mid.clone()]);
    assert_eq!(r.state, ChangeState::Completed, "{r:?}");
    assert_eq!(r.ended_in_version_id, None, "3 was never retired");
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:18:20Z"));
    assert!(!r.successors.contains(&newest));
}

/// #3290 review L2: a version after the start that is not a key-role
/// identity binds no key to any role; it is skipped, never read as every key
/// having left (no `aborted` the history does not show).
#[test]
fn a_version_that_is_not_a_key_role_identity_ends_nothing() {
    let (created, staged, _) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let broken = json!({ "id": DID, "keyRoles": { "operational": ["#nowhere"] } });
    assert!(check_key_role_identity(&broken).is_err());
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
        version("3-Qc", &broken, &ed_mb(11), &["n3"]),
        version("4-Qd", &staged, &ed_mb(12), &["n4"]),
    ];
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    let r = &planned_rotations(
        &h,
        &[0, 500, 600, 700],
        &roles_asked(None),
        &rows,
        SWITCH - 1,
    )
    .unwrap()[0];
    assert_eq!(r.state, ChangeState::Staged);
    assert_eq!(r.ended_in_version_id, None);
}

/// #3290 review L4: a rotation whose start the history does not hold (a log
/// rewritten past it, a restore) is read from the latest version alone, and
/// names no ending version — the latest may not be the first to show it.
#[test]
fn a_rotation_whose_start_is_not_in_the_history_is_read_from_the_latest() {
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "9-Qgone",
        SWITCH,
    );
    let asked = roles_asked(None);
    let both = operational(&[3, 5]);
    let h = [version("1-Qa", &both, &ed_mb(9), &["n1"])];
    let r = &planned_rotations(&h, &[500], &asked, &rows, SWITCH - 1).unwrap()[0];
    assert_eq!(r.state, ChangeState::Staged);
    assert_eq!(r.started_in_version_id, "9-Qgone");

    let done = operational(&[5]);
    let h = [version("1-Qa", &done, &ed_mb(9), &["n1"])];
    let r = &planned_rotations(&h, &[SWITCH + 10], &asked, &rows, SWITCH + 20).unwrap()[0];
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.ended_in_version_id, None);
}

/// #3290 review N3: a time no date can state is refused, never stated as
/// 1970; and the times must be one per version.
#[test]
fn an_out_of_range_time_or_misaligned_times_are_refused() {
    let (created, staged, _) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
    ];
    let asked = roles_asked(None);
    let mut rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    for row in &mut rows {
        row.cache_horizon_at = i64::MAX;
    }
    assert_eq!(
        planned_rotations(&h, &[0, 500], &asked, &rows, 0).unwrap_err(),
        ListingError::TimeOutOfRange(i64::MAX)
    );
    assert!(matches!(
        planned_rotations(&h, &[0], &asked, &rows, 0).unwrap_err(),
        ListingError::VersionTimesMisaligned {
            versions: 2,
            times: 1
        }
    ));
}

/// Step 10f: an ended rotation the VTA recorded is one change record, its
/// sides paired and its times exact, even with no schedule row left — and
/// the retirement that ended it is not stated beside it. A revocation for
/// compromise stays its own record (VTI-KEY-120).
#[test]
fn an_ended_rotation_is_read_from_its_record_as_one_change() {
    use crate::rotation_record::{EndCause, KeyRotationRecord, RotationEnd};
    let (created, staged, retired) = operational_rotation_docs();
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
        version("3-Qc", &retired, &ed_mb(11), &["n3"]),
    ];
    let times = [0, 500, SWITCH + 50];
    let asked = roles_asked(None);
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "2-Qb",
        SWITCH,
    );
    let mut record = KeyRotationRecord::from_rows(&rows, Some(500)).unwrap();
    record.close(RotationEnd::new(
        SWITCH + 50,
        Some("3-Qc".into()),
        "prv-retire".into(),
        EndCause::PredecessorsRetired,
    ));

    // No row left: read from the record alone.
    let read = planned_rotations_recorded(
        &h,
        &times,
        &asked,
        &[],
        std::slice::from_ref(&record),
        5_000,
    )
    .unwrap();
    assert_eq!(read.len(), 1);
    let r = &read[0];
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.predecessors, vec![old.clone()]);
    assert_eq!(r.successors, vec![new.clone()]);
    assert_eq!(r.started_at.as_deref(), Some("1970-01-01T00:08:20Z"));
    assert_eq!(r.ended_in_version_id.as_deref(), Some("3-Qc"));
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:17:30Z"));
    let json = serde_json::to_value(r).unwrap();
    assert_eq!(json["startedAt"], "1970-01-01T00:08:20Z");
    assert!(json.get("recordedEnd").is_none(), "{json}");

    // The phase-1 addition and the retirement are both its own.
    let history = rotations(&h, &asked);
    let ops: Vec<&RotationRecord> = history
        .iter()
        .filter(|x| x.role == IdentityKeyRole::Operational)
        .collect();
    assert_eq!(ops.len(), 2);
    assert!(ops.iter().any(|x| r.supersedes(x)));
    assert!(ops.iter().any(|x| r.absorbs(x)));
    // The update role's movement in the same entries is not.
    assert!(
        history
            .iter()
            .filter(|x| x.role == IdentityKeyRole::Update)
            .all(|x| !r.absorbs(x) && !r.supersedes(x))
    );

    // A record wins over rows still standing (here, a row left past the
    // end): its exact end, never the history's reading of the rows.
    let with_rows = planned_rotations_recorded(
        &h,
        &times,
        &asked,
        &rows,
        std::slice::from_ref(&record),
        5_000,
    )
    .unwrap();
    assert_eq!(with_rows, read);

    // The same end read from the rows alone (an existing VTA, no record):
    // the history's reading, no `startedAt`, and the retirement is not
    // absorbed — its ending version may not be the first to show it.
    let fallback = planned_rotations(&h, &times, &asked, &rows, 5_000).unwrap();
    let f = &fallback[0];
    assert_eq!(f.state, ChangeState::Completed);
    assert_eq!(f.ended_in_version_id.as_deref(), Some("3-Qc"));
    assert_eq!(f.started_at, None);
    assert!(ops.iter().all(|x| !f.absorbs(x)));

    // A compromise end stays beside it.
    let mut keys = layout(1);
    keys.remove(1);
    keys.push(key(IdentityKeyRole::Operational, KeyType::Ed25519, 5));
    let revoked = render(
        &base(),
        &keys,
        &[RevokedKey {
            key_type: KeyType::Ed25519,
            public_key: vec![3; 32],
            compromised_since: affinidi_time::parse_rfc3339("2026-12-01T00:00:00Z").unwrap(),
        }],
        &Assurance::RoleSeparated,
    )
    .unwrap();
    let h = [
        version("1-Qa", &created, &ed_mb(9), &["n1"]),
        version("2-Qb", &staged, &ed_mb(10), &["n2"]),
        version("3-Qc", &revoked, &ed_mb(11), &["n3"]),
    ];
    let mut aborted = KeyRotationRecord::from_rows(&rows, Some(500)).unwrap();
    aborted.close(RotationEnd::new(
        SWITCH - 100,
        Some("3-Qc".into()),
        "prv-revoke".into(),
        EndCause::PredecessorRevoked,
    ));
    let r = &planned_rotations_recorded(&h, &times, &asked, &[], &[aborted], 5_000).unwrap()[0];
    assert_eq!(r.state, ChangeState::Aborted);
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:15:00Z"));
    let compromise: Vec<RotationRecord> = rotations(&h, &asked)
        .into_iter()
        .filter(|x| x.kind == ChangeKind::Compromise)
        .collect();
    assert_eq!(compromise.len(), 1);
    assert!(!r.absorbs(&compromise[0]));
}

/// Step 10f, #3290 review L5: a rotation whose start the log does not hold
/// is stated from its record with its exact start and end, where the rows
/// could give only an upper bound read from the latest version.
#[test]
fn a_record_states_exact_times_when_the_start_is_not_in_the_history() {
    use crate::rotation_record::{EndCause, KeyRotationRecord, RotationEnd};
    let (old, new) = (vm(KeyType::Ed25519, 3), vm(KeyType::Ed25519, 5));
    let rows = rotation_rows(
        "prv-1",
        IdentityKeyRole::Operational,
        &old,
        &new,
        "9-Qgone",
        SWITCH,
    );
    let mut record = KeyRotationRecord::from_rows(&rows, Some(400)).unwrap();
    record.close(RotationEnd::new(
        SWITCH + 20,
        Some("10-Qgone".into()),
        "prv-retire".into(),
        EndCause::PredecessorsRetired,
    ));
    let done = operational(&[5]);
    let h = [version("1-Qa", &done, &ed_mb(9), &["n1"])];
    let asked = roles_asked(None);
    let r =
        &planned_rotations_recorded(&h, &[SWITCH + 90], &asked, &[], &[record], 9_000).unwrap()[0];
    assert_eq!(r.state, ChangeState::Completed);
    assert_eq!(r.started_at.as_deref(), Some("1970-01-01T00:06:40Z"));
    assert_eq!(r.ended_at.as_deref(), Some("1970-01-01T00:17:00Z"));
    assert_eq!(r.ended_in_version_id.as_deref(), Some("10-Qgone"));
    // From the rows the end is the latest version's time, an upper bound.
    let f = &planned_rotations(&h, &[SWITCH + 90], &asked, &rows, 9_000).unwrap()[0];
    assert_eq!(f.ended_at.as_deref(), Some("1970-01-01T00:18:10Z"));
    assert_eq!(f.ended_in_version_id, None);
}
