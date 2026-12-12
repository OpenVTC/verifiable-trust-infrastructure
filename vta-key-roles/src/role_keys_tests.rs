use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use super::*;
use crate::registry::Origin;

fn req(role: IdentityKeyRole, key_type: KeyType) -> RoleKeyRequest {
    RoleKeyRequest {
        role,
        key_type,
        slot: KeySlot::Current,
    }
}

/// The keys a level-2 service identity holds: one per role, and the update
/// key's committed successor.
fn level_2_set() -> Vec<RoleKeyRequest> {
    vec![
        req(IdentityKeyRole::Attestation, KeyType::Ed25519),
        req(IdentityKeyRole::Operational, KeyType::Ed25519),
        req(IdentityKeyRole::Messaging, KeyType::X25519),
        req(IdentityKeyRole::Update, KeyType::Ed25519),
        RoleKeyRequest {
            role: IdentityKeyRole::Update,
            key_type: KeyType::Ed25519,
            slot: KeySlot::Successor,
        },
    ]
}

/// VTI-KEY-110, VTI-KEY-116, CONVENTIONS §5.1: at level 2 every role this VTA
/// mints is derived — `attestation` and `update` (and the successor) by the
/// VTA's choice, `operational` and `messaging` because they must be.
#[test]
fn vti_key_110_116_level_2_derives_every_role() {
    let planned = plan_mint(KeyAssuranceLevel::RoleSeparated, &level_2_set()).unwrap();
    assert_eq!(planned.len(), 5);
    assert!(planned.iter().all(|(_, origin)| *origin == Origin::Derived));
}

/// VTI-KEY-118: level 3 keys are generated under a role-key KEK this build
/// does not hold. Refused, never minted derived in their place.
#[test]
fn vti_key_118_level_3_is_refused_rather_than_derived() {
    let err = plan_mint(KeyAssuranceLevel::Recoverable, &level_2_set()).unwrap_err();
    assert_eq!(err, RoleKeyRefusal::LevelNotMintable);
    assert_eq!(err.code(), crate::UNSUPPORTED_KEY_TYPE);
}

/// VTI-KEY-070: level 1 binds no role, so it has no role keys.
#[test]
fn vti_key_070_level_1_has_no_role_keys() {
    let err = plan_mint(KeyAssuranceLevel::SingleKey, &level_2_set()).unwrap_err();
    assert_eq!(err, RoleKeyRefusal::LevelBindsNoRole);
    assert_eq!(err.code(), ASSURANCE_LEVEL_MISMATCH);
}

/// CONVENTIONS §2.2: an algorithm that does not suit the role is refused —
/// a messaging key that signs, a signing key that agrees keys.
#[test]
fn conventions_2_2_an_unsuitable_algorithm_is_refused() {
    for bad in [
        req(IdentityKeyRole::Messaging, KeyType::Ed25519),
        req(IdentityKeyRole::Attestation, KeyType::X25519),
        req(IdentityKeyRole::Update, KeyType::X25519),
    ] {
        let err = plan_mint(KeyAssuranceLevel::RoleSeparated, &[bad]).unwrap_err();
        assert!(
            matches!(err, RoleKeyRefusal::UnsupportedKeyType { .. }),
            "{bad:?}: {err:?}"
        );
        assert_eq!(err.code(), crate::UNSUPPORTED_KEY_TYPE);
    }
}

/// VTI-KEY-184: no substitution — one unsuitable key refuses the whole change,
/// and nothing of the rest is minted.
#[test]
fn vti_key_184_one_unsuitable_key_refuses_the_whole_change() {
    let mut set = level_2_set();
    set.push(req(IdentityKeyRole::Messaging, KeyType::P256));
    assert!(plan_mint(KeyAssuranceLevel::RoleSeparated, &set).is_err());
}

/// CONVENTIONS §2.3: the VTA never mints an `authenticator` key.
#[test]
fn conventions_2_3_authenticator_keys_are_never_minted() {
    let err = plan_mint(
        KeyAssuranceLevel::RoleSeparated,
        &[req(IdentityKeyRole::Authenticator, KeyType::Ed25519)],
    )
    .unwrap_err();
    assert!(matches!(err, RoleKeyRefusal::NotMinted(_)));
    assert_eq!(err.code(), NOT_APPLICABLE_TO_ROLE);
}

/// VTI-KEY-116: only `update` commits to a successor.
#[test]
fn vti_key_116_only_update_has_a_successor() {
    let err = plan_mint(
        KeyAssuranceLevel::RoleSeparated,
        &[RoleKeyRequest {
            role: IdentityKeyRole::Attestation,
            key_type: KeyType::Ed25519,
            slot: KeySlot::Successor,
        }],
    )
    .unwrap_err();
    assert!(matches!(err, RoleKeyRefusal::NoSuccessor(_)));
}

/// CONVENTIONS §5.5 item 1, VTI-KEY-110, VTI-KEY-112, VTI-KEY-113:
/// `attestation` and `update` keys are never exportable; at level 2 every key
/// is in the VTA's own backup, at level 3 none is.
#[test]
fn conventions_5_5_export_policy_by_role_and_level() {
    let l2 = KeyAssuranceLevel::RoleSeparated;
    let l3 = KeyAssuranceLevel::Recoverable;
    for role in [IdentityKeyRole::Attestation, IdentityKeyRole::Update] {
        assert!(ExportPolicy::of(role, l2).never_exportable, "{role}");
        assert!(ExportPolicy::of(role, l2).in_backups, "{role}");
        assert!(!ExportPolicy::of(role, l3).in_backups, "{role}");
    }
    for role in [IdentityKeyRole::Operational, IdentityKeyRole::Messaging] {
        assert!(!ExportPolicy::of(role, l2).never_exportable, "{role}");
    }
}

/// VTI-KEY-150: a pending key's fragment is derived from its public key, the
/// same as the renderer derives it.
#[test]
fn vti_key_150_a_pending_keys_fragment_is_the_keys() {
    let raw = [7u8; 32];
    let multibase = crate::public_key_multibase(KeyType::Ed25519, &raw).unwrap();
    let key = PendingKey {
        role: "operational".into(),
        slot: KeySlot::Current,
        key_type: KeyType::Ed25519,
        public_key_multibase: multibase.clone(),
        material: PendingMaterial::Derived {
            context_id: "ctx".into(),
            derivation_path: "m/26'/2'/0'/5'".into(),
            seed_id: 0,
        },
        label: None,
        switch: None,
    };
    assert_eq!(key.raw_public_key().unwrap(), raw);
    assert_eq!(
        key.fragment().unwrap(),
        crate::fragment_for(KeyType::Ed25519, &raw).unwrap()
    );
    // A public key under another algorithm's codec is refused, not reread.
    assert!(raw_public_key(KeyType::X25519, &multibase).is_err());
}

/// Absence is most restrictive: a pending key or a custodian record carrying a
/// member this build does not know is refused, not read past.
#[test]
fn records_refuse_unknown_members() {
    let binding = serde_json::json!({
        "keyId": "did:example:1#z6Mk",
        "did": "did:example:1",
        "role": "attestation",
        "slot": "current",
        "assuranceLevel": 2,
        "export": { "neverExportable": true, "inBackups": true },
        "previewId": "p",
        "boundAt": 0,
        "exportable": true,
    });
    assert!(serde_json::from_value::<RoleBinding>(binding).is_err());
    let export = serde_json::json!({ "neverExportable": false, "inBackups": true, "x": 1 });
    assert!(serde_json::from_value::<ExportPolicy>(export).is_err());
}
