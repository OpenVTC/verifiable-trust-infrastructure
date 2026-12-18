//! The pure half of `vta/dids/keys/revoke` (VTI-KEY-120, VTI-KEY-121,
//! VTI-KEY-123, VTI-KEY-126; CONVENTIONS §9).

use serde_json::{Value, json};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::*;
use crate::{Assurance, RoleKey, check_key_role_identity, render};

const DID: &str = "did:webvh:QmScid:vtc.example";

fn key(role: IdentityKeyRole, key_type: KeyType, fill: u8) -> RoleKey {
    RoleKey {
        role,
        key_type,
        public_key: vec![fill; 32],
    }
}

fn rendered(keys: &[RoleKey]) -> Value {
    render(
        &json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": DID }),
        keys,
        &[],
        &Assurance::RoleSeparated,
    )
    .unwrap()
}

fn vm_of(k: &RoleKey) -> String {
    format!("{DID}#{}", fragment_for(k.key_type, &k.public_key).unwrap())
}

fn keys() -> [RoleKey; 4] {
    [
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 5),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
    ]
}

fn method<'a>(doc: &'a Value, id: &str) -> Option<&'a Value> {
    doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
}

/// CONVENTIONS §9.1, VTI-KEY-126: the revoked method leaves its relationship
/// and `keyRoles` and stays in `verificationMethod` with `revoked`; the
/// document stays one this VTA renders, so a later change keeps it.
#[test]
fn vti_key_126_a_revoked_key_stays_listed_with_revoked() {
    let k = keys();
    let doc = rendered(&k);
    let at = affinidi_time::parse_rfc3339("2026-11-19T00:00:00Z").unwrap();
    let vm = vm_of(&k[1]);
    let after = revoke_key(&doc, &vm, at, None, None).unwrap();
    let m = method(&after, &vm).expect("kept in verificationMethod");
    assert_eq!(m["revoked"], "2026-11-19T00:00:00Z");
    assert!(!after["assertionMethod"].to_string().contains(&vm));
    assert!(!after["keyRoles"].to_string().contains(&vm));
    assert!(
        after["keyRoles"]["operational"]
            .to_string()
            .contains(&vm_of(&k[2]))
    );
    assert!(check_key_role_identity(&after).is_ok());
    // Kept in every later version: a second revocation keeps the first.
    let second = revoke_key(
        &after,
        &vm_of(&k[2]),
        at,
        None,
        Some(key(IdentityKeyRole::Operational, KeyType::Ed25519, 9)),
    )
    .unwrap();
    assert_eq!(
        method(&second, &vm).unwrap()["revoked"],
        "2026-11-19T00:00:00Z"
    );
    assert!(
        method(&second, &vm_of(&k[2]))
            .unwrap()
            .get("revoked")
            .is_some()
    );
    // Revoked, it is in no role: not found a second time.
    assert_eq!(
        revoke_key(&after, &vm, at, None, None).unwrap_err().code(),
        Some(crate::rotate::KEY_NOT_FOUND)
    );
}

/// §9.3: a replacement joins the role in the same change, active at once;
/// an aborted rotation's staged successor leaves the document, never to
/// activate (VTI-KEY-182, §6.4).
#[test]
fn conventions_9_3_replacement_and_the_staged_successor() {
    let k = keys();
    let doc = rendered(&k);
    let at = affinidi_time::parse_rfc3339("2026-11-19T00:00:00Z").unwrap();
    let r = key(IdentityKeyRole::Operational, KeyType::Ed25519, 7);
    let after = revoke_key(
        &doc,
        &vm_of(&k[1]),
        at,
        Some(&vm_of(&k[2])),
        Some(r.clone()),
    )
    .unwrap();
    assert!(method(&after, &vm_of(&k[2])).is_none(), "retired: removed");
    assert_eq!(
        after["keyRoles"]["operational"],
        json!([vm_of(&r)]),
        "the replacement is the role's key"
    );
    assert!(
        method(&after, &vm_of(&k[1]))
            .unwrap()
            .get("revoked")
            .is_some()
    );
}

#[test]
fn members_follow_the_role() {
    let ok = Members {
        verification_method: true,
        ..Members::default()
    };
    for role in [
        IdentityKeyRole::Attestation,
        IdentityKeyRole::Operational,
        IdentityKeyRole::Messaging,
    ] {
        assert!(check_members(role, ok).is_ok());
        for bad in [
            Members { scope: true, ..ok },
            Members {
                recovery: true,
                ..ok
            },
        ] {
            assert_eq!(
                check_members(role, bad).unwrap_err().code(),
                Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE)
            );
        }
        assert_eq!(
            check_members(role, Members::default()).unwrap_err().code(),
            None
        );
    }
    let update = Members {
        scope: true,
        ..Members::default()
    };
    assert!(check_members(IdentityKeyRole::Update, update).is_ok());
    for bad in [
        Members {
            verification_method: true,
            ..update
        },
        Members {
            replacement: true,
            ..update
        },
    ] {
        assert_eq!(
            check_members(IdentityKeyRole::Update, bad)
                .unwrap_err()
                .code(),
            Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE)
        );
    }
    assert_eq!(
        check_members(IdentityKeyRole::Update, Members::default())
            .unwrap_err()
            .code(),
        None,
        "scope is required for update"
    );
    assert!(check_members(IdentityKeyRole::Authenticator, ok).is_err());
}

#[test]
fn conventions_9_2_a_compromise_time_after_issued_at_is_refused() {
    let issued = affinidi_time::parse_rfc3339("2026-11-20T14:00:00Z").unwrap();
    assert!(check_compromise_time(issued, issued).is_ok());
    assert!(check_compromise_time(issued - std::time::Duration::from_secs(86_400), issued).is_ok());
    assert_eq!(
        check_compromise_time(issued + std::time::Duration::from_secs(1), issued)
            .unwrap_err()
            .code(),
        Some(COMPROMISE_TIME_IN_FUTURE)
    );
}

#[test]
fn conventions_9_4_boundary_is_level_3_only() {
    assert!(check_scope(Scope::Key, KeyAssuranceLevel::RoleSeparated).is_ok());
    let e = check_scope(Scope::Boundary, KeyAssuranceLevel::RoleSeparated).unwrap_err();
    assert_eq!(e.code(), Some(crate::role_keys::ASSURANCE_LEVEL_MISMATCH));
    assert!(e.to_string().contains("deactivate"));
    assert!(check_scope(Scope::Boundary, KeyAssuranceLevel::Recoverable).is_ok());
}

#[test]
fn conventions_9_3_a_replacement_when_asked_or_the_role_would_be_empty() {
    assert!(needs_replacement(false, 0));
    assert!(needs_replacement(true, 2));
    assert!(!needs_replacement(false, 1));
    assert_eq!(replacement_type(None, KeyType::P256), KeyType::P256);
    assert_eq!(
        replacement_type(Some(KeyType::Ed25519), KeyType::P256),
        KeyType::Ed25519
    );
}

/// §9.4 (#3279 review, L6): a recovery member beside `scope: key` is refused,
/// never dropped — `assuranceLevelMismatch` below level 3, where there is no
/// recovery key, and `notApplicableToRole` at level 3; beside `boundary`, or
/// absent, it passes this check.
#[test]
fn a_recovery_member_beside_scope_key_is_refused() {
    let e = check_recovery_members(Scope::Key, true, KeyAssuranceLevel::RoleSeparated).unwrap_err();
    assert_eq!(e.code(), Some(crate::role_keys::ASSURANCE_LEVEL_MISMATCH));
    let e = check_recovery_members(Scope::Key, true, KeyAssuranceLevel::Recoverable).unwrap_err();
    assert_eq!(e.code(), Some(crate::role_keys::NOT_APPLICABLE_TO_ROLE));
    assert!(check_recovery_members(Scope::Key, false, KeyAssuranceLevel::RoleSeparated).is_ok());
    assert!(check_recovery_members(Scope::Boundary, true, KeyAssuranceLevel::Recoverable).is_ok());
}

fn ml_kem(fill: u8) -> RoleKey {
    RoleKey {
        role: IdentityKeyRole::Messaging,
        key_type: KeyType::Mlkem1024,
        public_key: vec![fill; 1568],
    }
}

fn with_pq_service(mut doc: Value) -> Value {
    doc["service"] = json!([{
        "id": format!("{DID}#didcomm"),
        "type": "DIDCommMessaging",
        "serviceEndpoint": [{
            "uri": "did:webvh:QmMediator:mediator.example",
            "accept": ["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT],
        }],
    }]);
    doc
}

/// CONVENTIONS 0.4 §14 item 7: a revoked ML-KEM key is replaced only by an
/// ML-KEM key of the same or a higher parameter set; X25519 and ML-KEM never
/// replace each other; other algorithms are judged as before.
#[test]
fn an_ml_kem_replacement_keeps_its_family_and_floor() {
    use KeyType::*;
    assert!(replacement_keeps_family(Mlkem1024, Mlkem1024));
    assert!(replacement_keeps_family(Mlkem768, Mlkem768));
    assert!(replacement_keeps_family(Mlkem768, Mlkem1024));
    assert!(!replacement_keeps_family(Mlkem1024, Mlkem768));
    assert!(!replacement_keeps_family(Mlkem1024, X25519));
    assert!(!replacement_keeps_family(X25519, Mlkem1024));
    assert!(replacement_keeps_family(X25519, X25519));
    assert!(replacement_keeps_family(Ed25519, Mldsa87));
}

/// CONVENTIONS 0.4 §14 item 8: revoking the last ML-KEM key without an
/// ML-KEM replacement drops the post-quantum `accept` profile; with one, it
/// stays. The revoked method stays listed with `revoked` either way (§9.1).
#[test]
fn revoking_the_last_ml_kem_key_drops_the_pq_accept_profile_unless_replaced() {
    let kem = ml_kem(9);
    let doc = with_pq_service(rendered(&[
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        kem.clone(),
    ]));
    let at = affinidi_time::parse_rfc3339("2026-12-13T00:00:00Z").unwrap();
    let bare = revoke_key(&doc, &vm_of(&kem), at, None, None).unwrap();
    assert_eq!(
        bare["service"][0]["serviceEndpoint"][0]["accept"],
        json!(["didcomm/v2"])
    );
    assert!(!bare["keyAgreement"].to_string().contains(&vm_of(&kem)));
    assert!(bare["verificationMethod"].to_string().contains("revoked"));

    let replaced = revoke_key(&doc, &vm_of(&kem), at, None, Some(ml_kem(11))).unwrap();
    assert_eq!(replaced["service"], doc["service"]);
    assert!(
        replaced["keyAgreement"]
            .to_string()
            .contains(&vm_of(&ml_kem(11)))
    );
}
