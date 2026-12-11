//! What `vta/dids/update` may change (`vta/dids/update/1.2` items 1 – 2),
//! over a document the renderer produced.

use serde_json::{Value, json};
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use super::*;
use crate::{Assurance, RoleKey, render};

const DID: &str = "did:webvh:QmScid:vtc.example";

fn rendered() -> Value {
    let key = |role, key_type, fill: u8| RoleKey {
        role,
        key_type,
        public_key: vec![fill; 32],
    };
    render(
        &json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "service": [{ "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "did:example:m" }],
        }),
        &[
            key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
            key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
            key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        ],
        &[],
        &Assurance::RoleSeparated,
    )
    .expect("renders")
}

#[test]
fn services_and_aliases_change_freely_update_1_2_item_2() {
    let current = rendered();
    let mut proposed = current.clone();
    proposed["service"] = json!([{ "id": "#web", "type": "LinkedDomains", "serviceEndpoint": "https://vtc.example" }]);
    proposed["alsoKnownAs"] = json!(["did:web:vtc.example"]);
    assert_eq!(check_non_key_change(&current, &proposed), Ok(()));
    // An unchanged document changes nothing it may not.
    assert_eq!(check_non_key_change(&current, &current), Ok(()));
}

#[test]
fn every_key_member_is_managed_and_each_is_named_update_1_2_item_2() {
    let current = rendered();
    for member in KEY_MEMBERS {
        let mut proposed = current.clone();
        proposed[member] = json!(["#added"]);
        let refused = check_non_key_change(&current, &proposed).unwrap_err();
        assert_eq!(refused.changed, vec![member.to_string()], "{member}");
        assert_eq!(refused.code(), "vta/dids/update:keyMembersManaged");
    }
    // Removing one is changing it.
    let mut proposed = current.clone();
    proposed.as_object_mut().unwrap().remove("keyRoles");
    proposed.as_object_mut().unwrap().remove("assertionMethod");
    assert_eq!(
        check_non_key_change(&current, &proposed)
            .unwrap_err()
            .changed,
        vec!["assertionMethod".to_string(), "keyRoles".to_string()]
    );
}

#[test]
fn a_key_role_term_dropped_from_the_context_is_a_managed_change() {
    let current = rendered();
    let mut proposed = current.clone();
    proposed["@context"] = json!(["https://www.w3.org/ns/did/v1"]);
    assert_eq!(
        check_non_key_change(&current, &proposed)
            .unwrap_err()
            .changed,
        vec!["@context".to_string()]
    );
    // A context entry added beside them is not.
    let mut proposed = current.clone();
    proposed["@context"]
        .as_array_mut()
        .unwrap()
        .push(json!("https://identity.foundation/linked-vp/contexts/v1"));
    assert_eq!(check_non_key_change(&current, &proposed), Ok(()));
}
