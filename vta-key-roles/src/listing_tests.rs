//! The public projection of `vta/dids/keys/list` (CONVENTIONS §8, §11), named
//! by the requirement each test holds.

use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use vta_sdk::key_assurance::RecoveryCommitment;
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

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
    let since = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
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
        compromised_since: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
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
