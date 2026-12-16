//! The pure half of `vta/dids/keys/retire` (VTI-KEY-120, VTI-KEY-122;
//! CONVENTIONS §9.1, §10.2).

use serde_json::{Value, json};
use vta_sdk::specs::vta::dids::create::v1_4::{IdentityKeyRole, KeyType};

use super::*;
use crate::rotate::KeySchedule;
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

fn two_operational() -> Value {
    rendered(&[
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 5),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
    ])
}

fn vm_of(k: &RoleKey) -> String {
    format!("{DID}#{}", fragment_for(k.key_type, &k.public_key).unwrap())
}

fn schedule(side: ScheduleSide) -> KeySchedule {
    KeySchedule {
        key_id: format!("{DID}#k"),
        did: DID.into(),
        role: "operational".into(),
        rotation_id: "pv_rotation".into(),
        side,
        counterpart: format!("{DID}#other"),
        started_in_version_id: "2-Qm".into(),
        cache_horizon_at: 1_000,
        switch_at: 2_000,
        overlap_until: 3_000,
        auto_retire: true,
        initiated_by: Some("did:key:z6MkInitiator".into()),
    }
}

#[test]
fn update_and_authenticator_keys_are_not_retired() {
    for role in [IdentityKeyRole::Update, IdentityKeyRole::Authenticator] {
        assert_eq!(
            retirable(role).unwrap_err().code(),
            Some("vta/dids:notApplicableToRole")
        );
    }
    for role in [
        IdentityKeyRole::Attestation,
        IdentityKeyRole::Operational,
        IdentityKeyRole::Messaging,
    ] {
        assert!(retirable(role).is_ok());
    }
}

/// CONVENTIONS §9.1: a retired method leaves its relationship, `keyRoles` and
/// `verificationMethod`, and `revoked` is never set; nothing else changes.
#[test]
fn conventions_9_1_a_retired_key_leaves_the_document_without_revoked() {
    let doc = two_operational();
    let gone = vm_of(&key(IdentityKeyRole::Operational, KeyType::Ed25519, 5));
    let after = retire_key(&doc, &gone).unwrap();
    let text = after.to_string();
    assert!(!text.contains(gone.split('#').nth(1).unwrap()), "{after:#}");
    assert!(!text.contains("revoked"));
    let identity = check_key_role_identity(&after).unwrap();
    assert_eq!(identity.methods("operational").len(), 1);
    assert_eq!(identity.methods("attestation").len(), 1);
    // Relative form names the same key.
    let rel = format!("#{}", gone.split('#').nth(1).unwrap());
    assert_eq!(retire_key(&doc, &rel).unwrap(), after);
}

#[test]
fn a_key_the_document_does_not_bind_is_key_not_found() {
    let doc = two_operational();
    let e = retire_key(&doc, &format!("{DID}#z6MkNotHere")).unwrap_err();
    assert_eq!(e.code(), Some("vta/dids:keyNotFound"));
    assert!(published_key(&doc, "#z6MkNotHere").unwrap().is_none());
}

#[test]
fn a_published_key_is_found_with_its_role_and_public_half() {
    let doc = two_operational();
    let k = key(IdentityKeyRole::Messaging, KeyType::X25519, 3);
    let found = published_key(&doc, &vm_of(&k)).unwrap().unwrap();
    assert_eq!(found.role, IdentityKeyRole::Messaging);
    assert_eq!(found.key_type, KeyType::X25519);
    assert_eq!(found.verification_method, vm_of(&k));
    assert!(found.public_key_multibase.starts_with('z'));
}

/// A document this VTA would not render is refused, never normalised.
#[test]
fn a_document_not_rendered_here_is_refused() {
    let mut doc = two_operational();
    doc["service"] = json!([{ "id": "#x", "type": "X", "serviceEndpoint": "https://x" }]);
    doc["keyRoles"]["operational"]
        .as_array_mut()
        .unwrap()
        .reverse();
    let gone = vm_of(&key(IdentityKeyRole::Operational, KeyType::Ed25519, 5));
    assert!(retire_key(&doc, &gone).is_err());
}

/// CONVENTIONS §10.2: the predecessor is retired no earlier than the switch
/// (`notYetActive`); the successor may be retired at any phase (abort).
#[test]
fn conventions_10_2_a_predecessor_waits_for_the_switch_a_successor_aborts() {
    let pre = schedule(ScheduleSide::Predecessor);
    let e = decide(Some(&pre), None, 1_999).unwrap_err();
    assert_eq!(e.code(), Some("vta/dids/keys/retire:notYetActive"));
    assert_eq!(decide(Some(&pre), None, 2_000), Ok(Retirement::Completes));
    assert_eq!(decide(Some(&pre), None, 9_000), Ok(Retirement::Completes));

    let suc = schedule(ScheduleSide::Successor);
    assert_eq!(
        decide(Some(&suc), None, 0),
        Ok(Retirement::Aborts {
            before_switch: true
        })
    );
    assert_eq!(
        decide(Some(&suc), None, 2_500),
        Ok(Retirement::Aborts {
            before_switch: false
        })
    );
    assert_eq!(decide(Some(&suc), None, 3_000), Ok(Retirement::Plain));
    assert_eq!(decide(None, None, 0), Ok(Retirement::Plain));
}

#[test]
fn a_key_not_in_the_named_rotation_is_key_not_found() {
    let pre = schedule(ScheduleSide::Predecessor);
    assert_eq!(
        decide(Some(&pre), Some("pv_rotation"), 2_000),
        Ok(Retirement::Completes)
    );
    for s in [Some(&pre), None] {
        assert_eq!(
            decide(s, Some("pv_other"), 2_000).unwrap_err().code(),
            Some("vta/dids:keyNotFound")
        );
    }
}

/// Every code a retirement refuses with is declared by both pinned versions
/// of `vta/dids/keys/retire` (CONVENTIONS §17).
#[test]
#[allow(deprecated)] // 1.1 is still pinned
fn the_retire_codes_are_declared_by_the_pinned_tasks() {
    use trust_tasks_rs::Payload;
    for uri in [
        <vti_specs::vta::dids::keys::retire::v1_1::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::keys::retire::v1_2::Payload as Payload>::TYPE_URI,
    ] {
        let declared = vti_specs::schema_index::error_codes_for(uri).expect(uri);
        for code in [
            WOULD_EMPTY_ROLE,
            NOT_YET_ACTIVE,
            crate::rotate::KEY_NOT_FOUND,
            crate::role_keys::NOT_APPLICABLE_TO_ROLE,
            crate::NOT_KEY_ROLE_IDENTITY,
        ] {
            assert!(declared.iter().any(|d| d.code == code), "{uri}: {code}");
        }
    }
}

#[test]
fn a_role_left_with_no_key_in_use_is_would_empty_role() {
    assert_eq!(
        would_empty(IdentityKeyRole::Operational, 0)
            .unwrap_err()
            .code(),
        Some("vta/dids:wouldEmptyRole")
    );
    assert!(would_empty(IdentityKeyRole::Operational, 1).is_ok());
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

fn ml_kem(fill: u8) -> RoleKey {
    RoleKey {
        role: IdentityKeyRole::Messaging,
        key_type: KeyType::Mlkem1024,
        public_key: vec![fill; 1568],
    }
}

/// CONVENTIONS 0.4 §14 item 8: retiring the identity's last ML-KEM key takes
/// the post-quantum `accept` profile off the DIDComm service in the same
/// document; plain `didcomm/v2` stays.
#[test]
fn retiring_the_last_ml_kem_key_drops_the_pq_accept_profile() {
    let kem = ml_kem(9);
    let doc = with_pq_service(rendered(&[
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        kem.clone(),
    ]));
    let after = retire_key(&doc, &vm_of(&kem)).unwrap();
    assert!(!after["keyAgreement"].to_string().contains(&vm_of(&kem)));
    assert!(
        !after["verificationMethod"]
            .to_string()
            .contains(&vm_of(&kem))
    );
    assert_eq!(
        after["service"][0]["serviceEndpoint"][0]["accept"],
        json!(["didcomm/v2"])
    );
    // The next change re-renders the published document to itself.
    let x = key(IdentityKeyRole::Messaging, KeyType::X25519, 3);
    assert!(retire_key(&after, &vm_of(&x)).is_ok());
}

/// Another ML-KEM key still bound keeps the profile, and retiring a
/// classical key never touches it.
#[test]
fn the_pq_accept_profile_stays_while_an_ml_kem_key_remains() {
    let (a, b) = (ml_kem(9), ml_kem(10));
    let x = key(IdentityKeyRole::Messaging, KeyType::X25519, 3);
    let doc = with_pq_service(rendered(&[
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        x.clone(),
        a.clone(),
        b,
    ]));
    let after = retire_key(&doc, &vm_of(&a)).unwrap();
    assert_eq!(after["service"], doc["service"]);
    let after = retire_key(&doc, &vm_of(&x)).unwrap();
    assert_eq!(after["service"], doc["service"]);
}
