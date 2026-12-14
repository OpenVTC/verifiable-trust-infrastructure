//! What `vta/dids/keys/add` writes into a document (`vta/dids/keys/add/1.2`
//! items 1 – 3; CONVENTIONS §2.1, §2.2, §14; VTI-KEY-071, VTI-KEY-150).

use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};

use super::*;
use crate::{RevokedKey, RoleKey, check_key_role_identity, fragment_for, render};

const DID: &str = "did:webvh:QmScid:vtc.example";

fn key(role: IdentityKeyRole, key_type: KeyType, fill: u8) -> RoleKey {
    let len = match key_type {
        KeyType::P256 => 33,
        KeyType::Mldsa44 => 1312,
        KeyType::Mldsa65 => 1952,
        KeyType::Mldsa87 => 2592,
        KeyType::Mlkem1024 => 1568,
        _ => 32,
    };
    let mut public_key = vec![fill; len];
    if key_type == KeyType::P256 {
        public_key[0] = 0x02;
    }
    RoleKey {
        role,
        key_type,
        public_key,
    }
}

fn layout() -> Vec<RoleKey> {
    vec![
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
    ]
}

fn rendered_with(keys: &[RoleKey], revoked: &[RevokedKey]) -> Value {
    render(
        &json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "service": [{ "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "did:example:m" }],
        }),
        keys,
        revoked,
        &Assurance::RoleSeparated,
    )
    .expect("renders")
}

fn rendered() -> Value {
    rendered_with(&layout(), &[])
}

#[test]
fn a_rendered_document_reads_back_as_its_keys() {
    let (keys, revoked) = held_keys(&rendered()).unwrap();
    assert_eq!(keys, layout());
    assert!(revoked.is_empty());
}

/// VTI-KEY-103, CONVENTIONS §14: a post-quantum attestation key beside the
/// classical one — and an ML-DSA-87 one, which CONVENTIONS §2.2 (0.3) admits
/// for the signing roles.
#[test]
fn vti_key_103_a_post_quantum_attestation_key_joins_beside_the_classical_one() {
    for key_type in [KeyType::Mldsa44, KeyType::Mldsa65, KeyType::Mldsa87] {
        let pq = key(IdentityKeyRole::Attestation, key_type, 9);
        let doc = add_key(
            &rendered(),
            IdentityKeyRole::Attestation,
            key_type,
            &pq.public_key,
        )
        .unwrap();
        let identity = check_key_role_identity(&doc).unwrap();
        let fragment = fragment_for(key_type, &pq.public_key).unwrap();
        let id = format!("{DID}#{fragment}");
        assert_eq!(identity.methods("attestation").len(), 2);
        assert_eq!(identity.methods("attestation")[1], id);
        assert!(
            doc["assertionMethod"]
                .as_array()
                .unwrap()
                .contains(&json!(id))
        );
        // Nothing else moved: the other roles and the services are as they were.
        let before = rendered();
        assert_eq!(doc["authentication"], before["authentication"]);
        assert_eq!(doc["keyAgreement"], before["keyAgreement"]);
        assert_eq!(doc["service"], before["service"]);
        assert_eq!(doc["keyAssurance"], before["keyAssurance"]);
    }
}

/// `vta/dids/_shared/0.4` CONVENTIONS §2.2: an ML-KEM-1024 messaging key
/// joins `keyAgreement` beside the X25519 one, as a `Multikey` under its codec.
#[test]
fn an_ml_kem_1024_messaging_key_joins_beside_the_x25519_one() {
    let kem = key(IdentityKeyRole::Messaging, KeyType::Mlkem1024, 9);
    let doc = add_key(
        &rendered(),
        IdentityKeyRole::Messaging,
        KeyType::Mlkem1024,
        &kem.public_key,
    )
    .unwrap();
    let identity = check_key_role_identity(&doc).unwrap();
    let id = format!(
        "{DID}#{}",
        fragment_for(KeyType::Mlkem1024, &kem.public_key).unwrap()
    );
    assert_eq!(identity.methods("messaging").len(), 2);
    assert_eq!(identity.methods("messaging")[1], id);
    assert_eq!(doc["keyAgreement"].as_array().unwrap().len(), 2);
    let vm = doc["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == json!(id))
        .unwrap();
    assert_eq!(vm["type"], "Multikey");
    assert_eq!(
        key_type_of_multikey(vm["publicKeyMultibase"].as_str().unwrap()),
        Some(KeyType::Mlkem1024)
    );
    let (keys, _) = held_keys(&doc).unwrap();
    assert!(keys.contains(&kem));
}

#[test]
fn a_second_operational_key_follows_the_first() {
    let op = key(IdentityKeyRole::Operational, KeyType::P256, 7);
    let doc = add_key(
        &rendered(),
        IdentityKeyRole::Operational,
        KeyType::P256,
        &op.public_key,
    )
    .unwrap();
    let (keys, _) = held_keys(&doc).unwrap();
    let roles: Vec<_> = keys.iter().map(|k| k.role).collect();
    assert_eq!(
        roles,
        [
            IdentityKeyRole::Attestation,
            IdentityKeyRole::Operational,
            IdentityKeyRole::Operational,
            IdentityKeyRole::Messaging,
        ]
    );
}

#[test]
fn update_and_authenticator_are_not_added_not_applicable_to_role() {
    for role in [IdentityKeyRole::Update, IdentityKeyRole::Authenticator] {
        let e = add_key(&rendered(), role, KeyType::Ed25519, &[5; 32]).unwrap_err();
        assert_eq!(e.code(), Some("vta/dids:notApplicableToRole"), "{role}");
    }
}

/// CONVENTIONS §2.2: messaging keys are X25519 and the signing roles never are.
#[test]
fn an_algorithm_that_does_not_suit_the_role_is_unsupported_key_type() {
    for (role, key_type) in [
        (IdentityKeyRole::Messaging, KeyType::Mldsa44),
        (IdentityKeyRole::Messaging, KeyType::Ed25519),
        (IdentityKeyRole::Attestation, KeyType::X25519),
    ] {
        let raw = key(role, key_type, 6).public_key;
        let e = add_key(&rendered(), role, key_type, &raw).unwrap_err();
        assert_eq!(
            e.code(),
            Some("vta/dids:unsupportedKeyType"),
            "{role} {key_type}"
        );
    }
}

/// VTI-KEY-071: a key the identity already publishes, in any role, is never
/// added again.
#[test]
fn vti_key_071_a_key_already_held_is_not_added_again() {
    let e = add_key(
        &rendered(),
        IdentityKeyRole::Operational,
        KeyType::Ed25519,
        &[1; 32],
    )
    .unwrap_err();
    assert_eq!(e, AddKeyError::Render(RenderError::KeyReused));
}

#[test]
fn a_revoked_key_stays_revoked_and_last() {
    let revoked = RevokedKey {
        key_type: KeyType::Ed25519,
        public_key: vec![8; 32],
        compromised_since: Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap(),
    };
    let doc = rendered_with(&layout(), std::slice::from_ref(&revoked));
    let added = add_key(
        &doc,
        IdentityKeyRole::Operational,
        KeyType::Ed25519,
        &[4; 32],
    )
    .unwrap();
    let methods = added["verificationMethod"].as_array().unwrap();
    assert!(methods.last().unwrap()["revoked"].is_string());
    let (_, still) = held_keys(&added).unwrap();
    assert_eq!(still, vec![revoked]);
}

/// CONVENTIONS §3.1: a document this VTA did not render is refused, never
/// normalised under the cover of an addition.
#[test]
fn a_document_that_does_not_re_render_is_refused() {
    let mut doc = rendered();
    doc["verificationMethod"][0]["extra"] = json!(true);
    let e = add_key(
        &doc,
        IdentityKeyRole::Operational,
        KeyType::Ed25519,
        &[4; 32],
    )
    .unwrap_err();
    assert!(matches!(e, AddKeyError::NotRenderedHere(_)), "{e}");
}

#[test]
fn a_level_one_document_is_not_a_key_role_identity() {
    let doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
        "verificationMethod": [{ "id": "#key-0", "type": "Multikey", "controller": DID, "publicKeyMultibase": "z6MkOld" }],
        "authentication": ["#key-0"],
    });
    let e = add_key(
        &doc,
        IdentityKeyRole::Operational,
        KeyType::Ed25519,
        &[4; 32],
    )
    .unwrap_err();
    assert_eq!(e.code(), Some("vta/dids:notKeyRoleIdentity"));
}
