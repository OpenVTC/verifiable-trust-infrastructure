use super::*;
use crate::role_keys::{ExportPolicy, KeySlot};

const DID: &str = "did:webvh:Qm:example.com:node";
const OTHER: &str = "did:webvh:Qm:example.com:other";

fn bound(role: &str) -> RoleBinding {
    RoleBinding {
        key_id: "k".into(),
        did: DID.into(),
        role: role.into(),
        slot: KeySlot::Current,
        assurance_level: 2,
        export: ExportPolicy {
            never_exportable: true,
            in_backups: true,
        },
        preview_id: "p".into(),
        bound_at: 0,
    }
}

const ALL_USES: [KeyUse<'static>; 11] = [
    KeyUse::GeneralSigning,
    KeyUse::OperationalMaterial { did: DID },
    KeyUse::OperationalMaterial { did: OTHER },
    KeyUse::IdentityMessaging { did: DID },
    KeyUse::IdentityMessaging { did: OTHER },
    KeyUse::HistoryEntry { did: DID },
    KeyUse::HistoryEntry { did: OTHER },
    KeyUse::AttestationArtefact { did: DID },
    KeyUse::AttestationArtefact { did: OTHER },
    KeyUse::RaiseEntry { did: DID },
    KeyUse::RaiseEntry { did: OTHER },
];

/// CONVENTIONS §3.5: a raise is signed by the level-1 key no role holds, so
/// no bound key serves it — its own identity's `update` key neither.
#[test]
fn no_role_serves_a_raise() {
    for role in [
        "attestation",
        "update",
        "operational",
        "messaging",
        "authenticator",
    ] {
        for did in [DID, OTHER] {
            assert!(
                check_use(&bound(role), KeyUse::RaiseEntry { did }).is_err(),
                "{role} served a raise of {did}"
            );
        }
    }
}

#[test]
fn vti_vta_009_an_attestation_key_signs_only_its_own_identitys_artefacts() {
    let b = bound("attestation");
    assert_eq!(
        check_use(&b, KeyUse::AttestationArtefact { did: DID }),
        Ok(())
    );
    assert!(matches!(
        check_use(&b, KeyUse::GeneralSigning),
        Err(KeyUseRefusal::WrongRole { .. })
    ));
    assert!(matches!(
        check_use(&b, KeyUse::HistoryEntry { did: DID }),
        Err(KeyUseRefusal::WrongRole { .. })
    ));
    assert!(matches!(
        check_use(&b, KeyUse::AttestationArtefact { did: OTHER }),
        Err(KeyUseRefusal::OtherIdentity { .. })
    ));
}

#[test]
fn vti_key_113_an_update_key_signs_only_its_own_identitys_history() {
    let b = bound("update");
    assert_eq!(check_use(&b, KeyUse::HistoryEntry { did: DID }), Ok(()));
    assert!(matches!(
        check_use(&b, KeyUse::HistoryEntry { did: OTHER }),
        Err(KeyUseRefusal::OtherIdentity { .. })
    ));
    assert!(matches!(
        check_use(&b, KeyUse::GeneralSigning),
        Err(KeyUseRefusal::WrongRole { .. })
    ));
    assert!(matches!(
        check_use(&b, KeyUse::AttestationArtefact { did: DID }),
        Err(KeyUseRefusal::WrongRole { .. })
    ));
}

/// VTI-KEY-082, VTI-VTA-009: a node's own operational material (a
/// sealed-transfer producer assertion) is served by its own `operational` key
/// alone: an `attestation` key, an `update` key and a `messaging` key are
/// refused it, and so is another identity's `operational` key.
#[test]
fn vti_vta_009_only_its_own_operational_key_signs_a_nodes_operational_material() {
    assert_eq!(
        check_use(
            &bound("operational"),
            KeyUse::OperationalMaterial { did: DID }
        ),
        Ok(())
    );
    assert!(matches!(
        check_use(
            &bound("operational"),
            KeyUse::OperationalMaterial { did: OTHER }
        ),
        Err(KeyUseRefusal::OtherIdentity { .. })
    ));
    for role in ["attestation", "update", "messaging"] {
        assert!(
            matches!(
                check_use(&bound(role), KeyUse::OperationalMaterial { did: DID }),
                Err(KeyUseRefusal::WrongRole { .. })
            ),
            "{role}"
        );
    }
}

#[test]
fn vti_key_116_an_update_successor_is_held_to_its_own_identity_too() {
    let mut b = bound("update");
    b.slot = KeySlot::Successor;
    assert_eq!(check_use(&b, KeyUse::HistoryEntry { did: DID }), Ok(()));
    assert!(check_use(&b, KeyUse::HistoryEntry { did: OTHER }).is_err());
    assert!(check_use(&b, KeyUse::GeneralSigning).is_err());
}

#[test]
fn vti_key_113_vti_vta_009_an_operational_key_signs_only_general_material() {
    let b = bound("operational");
    assert_eq!(check_use(&b, KeyUse::GeneralSigning), Ok(()));
    assert!(check_use(&b, KeyUse::HistoryEntry { did: DID }).is_err());
    assert!(check_use(&b, KeyUse::AttestationArtefact { did: DID }).is_err());
}

#[test]
fn vti_key_072_a_messaging_key_serves_only_its_own_identitys_messaging() {
    let b = bound("messaging");
    for u in ALL_USES {
        let expected = u == KeyUse::IdentityMessaging { did: DID };
        assert_eq!(check_use(&b, u).is_ok(), expected, "{u}");
    }
}

#[test]
fn vti_key_114_an_operational_key_serves_its_own_identitys_messaging() {
    let b = bound("operational");
    assert_eq!(
        check_use(&b, KeyUse::IdentityMessaging { did: DID }),
        Ok(())
    );
    assert!(matches!(
        check_use(&b, KeyUse::IdentityMessaging { did: OTHER }),
        Err(KeyUseRefusal::OtherIdentity { .. })
    ));
}

#[test]
fn vti_vta_009_vti_key_113_attestation_and_update_keys_never_load_for_messaging() {
    for role in ["attestation", "update"] {
        assert!(matches!(
            check_use(&bound(role), KeyUse::IdentityMessaging { did: DID }),
            Err(KeyUseRefusal::WrongRole { .. })
        ));
    }
}

#[test]
fn vti_key_154_an_authenticator_key_is_used_for_nothing_at_a_vta() {
    for u in ALL_USES {
        assert!(check_use(&bound("authenticator"), u).is_err(), "{u}");
    }
}

#[test]
fn vti_key_074_an_unregistered_role_is_used_for_nothing() {
    for u in ALL_USES {
        assert_eq!(
            check_use(&bound("recovery"), u),
            Err(KeyUseRefusal::Unrecognised)
        );
    }
}

#[test]
fn vti_key_074_an_unreadable_binding_is_used_for_nothing() {
    // The record `vta-service` reads in place of a custodian record it cannot
    // parse: no identity, no role.
    let mut b = bound("");
    b.did = String::new();
    for u in ALL_USES {
        assert_eq!(check_use(&b, u), Err(KeyUseRefusal::Unrecognised));
    }
    // And a registered role naming no identity is no better.
    let mut b = bound("attestation");
    b.did = String::new();
    assert_eq!(
        check_use(&b, KeyUse::AttestationArtefact { did: "" }),
        Err(KeyUseRefusal::Unrecognised)
    );
}
