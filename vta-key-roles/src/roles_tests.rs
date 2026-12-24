//! The role model and the document: the registry, the renderer and the
//! key-role-identity check, named by the requirement each holds.

use serde_json::{Value, json};
use vta_sdk::key_assurance::{
    Cap, History, KeyAssuranceLevel, RecoveryCommitment, VersionFacts, WitnessFact,
    establish_levels,
};
use vta_sdk::specs::vta::dids::create::v1_5::{
    DidVerificationRelationship, IdentityKeyRole, KeyType,
};

use crate::registry::{self, Origin, ROLES};
use crate::*;

const DID: &str = "did:webvh:QmScid:community.example";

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

fn base() -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
        "alsoKnownAs": ["did:web:community.example"],
        "service": [{ "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "did:example:mediator" }],
        // A level-1 layout the render replaces wholesale.
        "verificationMethod": [{ "id": "#key-0", "type": "Multikey", "controller": DID, "publicKeyMultibase": "z6MkOld" }],
        "authentication": ["#key-0"],
        "assertionMethod": ["#key-0"],
    })
}

/// A VTC's layout: Ed25519 and ML-DSA-44 attestation, Ed25519 operational,
/// X25519 messaging.
fn layout() -> Vec<RoleKey> {
    vec![
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Attestation, KeyType::Mldsa44, 2),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 3),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 4),
    ]
}

fn level2() -> Value {
    render(&base(), &layout(), &[], &Assurance::RoleSeparated).expect("renders")
}

fn single(doc: Value, next: Option<Vec<&str>>, witness: WitnessFact) -> History {
    History {
        versions: vec![VersionFacts {
            version_id: "1-Qm".into(),
            document: doc,
            next_key_hashes: next.map(|v| v.into_iter().map(String::from).collect()),
            witness,
            authorizing_commitments: vec![],
            witness_set: None,
            witness_approvals: None,
            quorum_evidence: false,
        }],
        threshold_stands_in_for_witness: false,
    }
}

// ─── The registry (VTI-KEY-072 – 075; CONVENTIONS §2.1, §2.2) ─────────────

/// VTI-KEY-072: each registered role states its relationship, and only
/// `attestation` is in `assertionMethod`.
#[test]
fn vti_key_072_each_role_has_its_one_relationship() {
    use DidVerificationRelationship as R;
    let rel = |r| registry::registration(r).unwrap().relationship();
    assert_eq!(rel(IdentityKeyRole::Attestation), Some(R::AssertionMethod));
    assert_eq!(rel(IdentityKeyRole::Operational), Some(R::Authentication));
    assert_eq!(rel(IdentityKeyRole::Messaging), Some(R::KeyAgreement));
    assert_eq!(rel(IdentityKeyRole::Update), None);
    assert_eq!(rel(IdentityKeyRole::Authenticator), Some(R::Authentication));
    let in_assertion: Vec<_> = ROLES
        .into_iter()
        .filter(|r| rel(*r) == Some(R::AssertionMethod))
        .collect();
    assert_eq!(in_assertion, [IdentityKeyRole::Attestation]);
}

/// VTI-KEY-075: no registered role permits the capability relationships.
#[test]
fn vti_key_075_no_role_permits_a_capability_relationship() {
    for role in ROLES {
        let rel = registry::registration(role).unwrap().relationship();
        assert!(!matches!(
            rel,
            Some(
                DidVerificationRelationship::CapabilityInvocation
                    | DidVerificationRelationship::CapabilityDelegation
            )
        ));
    }
}

/// `vta/dids/_shared/0.5` CONVENTIONS §2.2: every signing role, `attestation`
/// included (an `mldsa87` key signs `mldsa87-jcs-2024` proofs), takes ed25519,
/// p256, mldsa44, mldsa65 and mldsa87; `messaging` takes x25519, mlkem1024
/// and the TSP key mlkem768x25519, and no signing role takes any of them.
#[test]
fn conventions_2_2_algorithms_by_role() {
    let signing = [
        KeyType::Ed25519,
        KeyType::P256,
        KeyType::Mldsa44,
        KeyType::Mldsa65,
        KeyType::Mldsa87,
    ];
    for role in [
        IdentityKeyRole::Attestation,
        IdentityKeyRole::Operational,
        IdentityKeyRole::Update,
    ] {
        let reg = registry::registration(role).unwrap();
        assert!(signing.iter().all(|k| reg.accepts(*k)), "{role}");
        assert!(!reg.accepts(KeyType::X25519), "{role}");
        assert!(!reg.accepts(KeyType::Mlkem1024), "{role}");
        assert!(!reg.accepts(KeyType::Mlkem768x25519), "{role}");
    }
    let messaging = registry::registration(IdentityKeyRole::Messaging).unwrap();
    assert_eq!(
        messaging.key_types(),
        [KeyType::X25519, KeyType::Mlkem1024, KeyType::Mlkem768x25519]
    );
    assert!(
        registry::registration(IdentityKeyRole::Authenticator)
            .unwrap()
            .key_types()
            .is_empty()
    );
}

/// CONVENTIONS §2.1, *Origin*: attestation and update are generated at level
/// 3, derived or generated at level 2; operational and messaging are derived;
/// level 1 binds no role (VTI-KEY-070).
#[test]
fn conventions_2_1_origin_by_level() {
    let o = |r, l| registry::registration(r).unwrap().origins(l);
    for r in [IdentityKeyRole::Attestation, IdentityKeyRole::Update] {
        assert_eq!(o(r, KeyAssuranceLevel::Recoverable), [Origin::Generated]);
        assert_eq!(
            o(r, KeyAssuranceLevel::RoleSeparated),
            [Origin::Derived, Origin::Generated]
        );
    }
    for r in [IdentityKeyRole::Operational, IdentityKeyRole::Messaging] {
        assert_eq!(o(r, KeyAssuranceLevel::Recoverable), [Origin::Derived]);
    }
    assert_eq!(
        o(
            IdentityKeyRole::Authenticator,
            KeyAssuranceLevel::RoleSeparated
        ),
        [Origin::Enrolled]
    );
    for r in ROLES {
        assert!(o(r, KeyAssuranceLevel::SingleKey).is_empty());
    }
}

/// VTI-KEY-074: a role name this build does not register has no
/// registration, and none is substituted for it.
#[test]
fn vti_key_074_an_unregistered_role_name_has_no_registration() {
    assert!(registry::registration_by_name("attestation").is_some());
    for name in ["Attestation", "signing", "assertionMethod", ""] {
        assert!(registry::registration_by_name(name).is_none(), "{name}");
    }
}

// ─── The renderer ──────────────────────────────────────────────────────────

/// VTI-KEY-090, 091, 095: `keyRoles` is top-level, every method in it under
/// one role and in its role's relationship only; the level-1 layout is gone.
#[test]
fn vti_key_090_091_095_render_binds_every_method_to_one_role() {
    let doc = level2();
    let roles = doc["keyRoles"].as_object().unwrap();
    assert_eq!(roles["attestation"].as_array().unwrap().len(), 2);
    assert_eq!(roles["operational"].as_array().unwrap().len(), 1);
    assert_eq!(roles["messaging"].as_array().unwrap().len(), 1);
    assert_eq!(doc["assertionMethod"], roles["attestation"]);
    assert_eq!(doc["authentication"], roles["operational"]);
    assert_eq!(doc["keyAgreement"], roles["messaging"]);
    assert_eq!(doc["verificationMethod"].as_array().unwrap().len(), 4);
    assert!(!doc.to_string().contains("#key-0"));
    // Every other member is kept.
    assert_eq!(doc["service"], base()["service"]);
    assert_eq!(doc["alsoKnownAs"], base()["alsoKnownAs"]);
    let identity = check_key_role_identity(&doc).expect("a key-role identity");
    assert_eq!(identity.declared_level(), KeyAssuranceLevel::RoleSeparated);
    assert_eq!(identity.methods("attestation").len(), 2);
}

/// VTI-KEY-093: `update` keys are never rendered as methods.
#[test]
fn vti_key_093_an_update_key_is_refused_as_a_method() {
    let mut keys = layout();
    keys.push(key(IdentityKeyRole::Update, KeyType::Ed25519, 9));
    assert_eq!(
        render(&base(), &keys, &[], &Assurance::RoleSeparated),
        Err(RenderError::NotAVerificationMethod(IdentityKeyRole::Update))
    );
}

/// VTI-KEY-154: `authenticator` is refused on a service identity.
#[test]
fn vti_key_154_an_authenticator_key_is_refused_on_a_service_identity() {
    let mut keys = layout();
    keys.push(key(IdentityKeyRole::Authenticator, KeyType::P256, 9));
    assert_eq!(
        render(&base(), &keys, &[], &Assurance::RoleSeparated),
        Err(RenderError::NotOnServiceIdentity(
            IdentityKeyRole::Authenticator
        ))
    );
}

/// CONVENTIONS §2.2: an algorithm that does not suit the role is
/// `vta/dids:unsupportedKeyType`, never substituted.
#[test]
fn conventions_2_2_an_unsuitable_algorithm_is_unsupported_key_type() {
    for (role, kt) in [
        (IdentityKeyRole::Messaging, KeyType::Ed25519),
        (IdentityKeyRole::Attestation, KeyType::X25519),
        (IdentityKeyRole::Operational, KeyType::X25519),
    ] {
        let err = render(&base(), &[key(role, kt, 7)], &[], &Assurance::RoleSeparated)
            .expect_err("refused");
        assert_eq!(err.code(), Some(UNSUPPORTED_KEY_TYPE), "{role} {kt}");
    }
}

/// VTI-KEY-071: one public key in two roles, or twice, or bound and revoked,
/// is refused.
#[test]
fn vti_key_071_a_key_reused_across_roles_is_refused() {
    let k = key(IdentityKeyRole::Attestation, KeyType::Ed25519, 5);
    let reused = RoleKey {
        role: IdentityKeyRole::Operational,
        ..k.clone()
    };
    assert_eq!(
        render(
            &base(),
            &[k.clone(), reused],
            &[],
            &Assurance::RoleSeparated
        ),
        Err(RenderError::KeyReused)
    );
    let revoked = RevokedKey {
        key_type: k.key_type,
        public_key: k.public_key.clone(),
        compromised_since: affinidi_time::parse_rfc3339("2026-12-01T00:00:00Z").unwrap(),
    };
    assert_eq!(
        render(&base(), &[k], &[revoked], &Assurance::RoleSeparated),
        Err(RenderError::KeyReused)
    );
}

/// A public key of the wrong length or form is refused, not encoded.
#[test]
fn a_malformed_public_key_is_refused() {
    let mut k = key(IdentityKeyRole::Attestation, KeyType::P256, 5);
    k.public_key[0] = 0x04;
    assert_eq!(
        render(&base(), &[k], &[], &Assurance::RoleSeparated),
        Err(RenderError::MalformedPublicKey(KeyType::P256))
    );
    let mut k = key(IdentityKeyRole::Attestation, KeyType::Mldsa65, 5);
    k.public_key.pop();
    assert_eq!(
        render(&base(), &[k], &[], &Assurance::RoleSeparated),
        Err(RenderError::MalformedPublicKey(KeyType::Mldsa65))
    );
}

/// VTI-KEY-150: fragments are derived from the key — a classical key's is its
/// multibase, a post-quantum key's a digest of it — and name no role or
/// position; the same key gets the same fragment in any role or order.
#[test]
fn vti_key_150_fragments_are_derived_from_the_key() {
    let doc = level2();
    for vm in doc["verificationMethod"].as_array().unwrap() {
        let id = vm["id"].as_str().unwrap();
        let fragment = id.strip_prefix(&format!("{DID}#")).unwrap();
        let pkmb = vm["publicKeyMultibase"].as_str().unwrap();
        if pkmb.len() <= 64 {
            assert_eq!(fragment, pkmb);
        } else {
            assert!(
                fragment.starts_with("zQm") && fragment.len() < 64,
                "{fragment}"
            );
        }
        for word in ["attest", "oper", "messag", "key-", "update"] {
            assert!(!fragment.contains(word));
        }
    }
    let mut reversed = layout();
    reversed.reverse();
    let other = render(&base(), &reversed, &[], &Assurance::RoleSeparated).unwrap();
    assert_eq!(other["keyRoles"], doc["keyRoles"].clone().tap_sort());
    // Different key, different fragment.
    let a = fragment_for(KeyType::Mldsa44, &[1; 1312]).unwrap();
    let b = fragment_for(KeyType::Mldsa44, &[2; 1312]).unwrap();
    assert_ne!(a, b);
}

trait TapSort {
    fn tap_sort(self) -> Value;
}
impl TapSort for Value {
    /// Each role's ids in reverse order: what rendering the layout reversed
    /// gives, since methods keep the caller's order within a role.
    fn tap_sort(mut self) -> Value {
        if let Some(map) = self.as_object_mut() {
            for v in map.values_mut() {
                if let Some(a) = v.as_array_mut() {
                    a.reverse();
                }
            }
        }
        self
    }
}

/// ML-DSA keys render as `Multikey` under their multicodec, and the codec
/// reads back as the algorithm rendered.
#[test]
fn post_quantum_keys_render_as_multikey_under_their_codec() {
    for kt in [
        KeyType::Mldsa44,
        KeyType::Mldsa65,
        KeyType::Mldsa87,
        KeyType::Ed25519,
        KeyType::P256,
    ] {
        let k = key(IdentityKeyRole::Attestation, kt, 3);
        let pkmb = public_key_multibase(kt, &k.public_key).unwrap();
        assert_eq!(key_type_of_multikey(&pkmb), Some(kt));
        let doc = render(&base(), &[k], &[], &Assurance::RoleSeparated).unwrap();
        assert_eq!(doc["verificationMethod"][0]["type"], "Multikey");
        assert_eq!(doc["verificationMethod"][0]["publicKeyMultibase"], pkmb);
    }
}

/// VTI-KEY-096, VTI-KEY-198: `@context` defines both terms exactly, keeps
/// what was there, and rendering twice adds nothing.
#[test]
fn vti_key_096_198_context_defines_both_terms_once() {
    let doc = level2();
    let ctx = doc["@context"].as_array().unwrap();
    assert_eq!(ctx[0], "https://www.w3.org/ns/did/v1");
    assert!(ctx.contains(&json!(MULTIKEY_CONTEXT)));
    let terms = ctx.iter().find(|e| e.is_object()).unwrap();
    assert_eq!(
        terms["keyRoles"],
        json!({ "@id": "https://w3id.org/vti#keyRoles", "@container": "@index", "@type": "@id" })
    );
    assert_eq!(
        terms["keyAssurance"],
        json!({ "@id": "https://w3id.org/vti#keyAssurance", "@type": "@json" })
    );
    let again = render(&doc, &layout(), &[], &Assurance::RoleSeparated).unwrap();
    assert_eq!(again, doc);
}

/// VTI-KEY-197, VTI-KEY-150: `keyAssurance` carries the level and, at level
/// 3, the recovery commitment, and nothing else.
#[test]
fn vti_key_197_key_assurance_carries_only_level_and_commitment() {
    assert_eq!(level2()["keyAssurance"], json!({ "level": 2 }));
    let doc = render(
        &base(),
        &layout(),
        &[],
        &Assurance::Recoverable(RecoveryCommitment::Single("QmRecovery".into())),
    )
    .unwrap();
    assert_eq!(
        doc["keyAssurance"],
        json!({ "level": 3, "recoveryCommitment": "QmRecovery" })
    );
    for bad in [
        RecoveryCommitment::Single(String::new()),
        RecoveryCommitment::Threshold {
            threshold: 1,
            commitments: vec!["a".into(), "b".into()],
        },
        RecoveryCommitment::Threshold {
            threshold: 3,
            commitments: vec!["a".into(), "b".into(), "c".into()],
        },
        RecoveryCommitment::Threshold {
            threshold: 2,
            commitments: vec!["a".into(), "a".into(), "b".into()],
        },
    ] {
        assert_eq!(
            render(
                &base(),
                &layout(),
                &[],
                &Assurance::Recoverable(bad.clone())
            ),
            Err(RenderError::BadRecoveryCommitment),
            "{bad:?}"
        );
    }
}

/// VTI-KEY-126, VTI-KEY-127: a key revoked for compromise stays in
/// `verificationMethod` with `revoked`, and leaves every relationship and
/// `keyRoles`.
#[test]
fn vti_key_126_127_a_revoked_key_keeps_its_method_with_revoked() {
    let revoked = RevokedKey {
        key_type: KeyType::Ed25519,
        public_key: vec![8; 32],
        compromised_since: affinidi_time::parse_rfc3339("2026-12-01T12:00:00Z").unwrap(),
    };
    let doc = render(&base(), &layout(), &[revoked], &Assurance::RoleSeparated).unwrap();
    let vms = doc["verificationMethod"].as_array().unwrap();
    let r = vms.iter().find(|v| v.get("revoked").is_some()).unwrap();
    assert_eq!(r["revoked"], "2026-12-01T12:00:00Z");
    let id = r["id"].as_str().unwrap();
    assert!(!doc["keyRoles"].to_string().contains(id));
    for rel in registry::RELATIONSHIPS {
        assert!(!doc.get(rel).is_some_and(|v| v.to_string().contains(id)));
    }
    check_key_role_identity(&doc).expect("still a key-role identity");
}

// ─── Round trip through vta_sdk::key_assurance (VTI-KEY-199) ──────────────

/// The renderer's level-2 output establishes level 2.
#[test]
fn round_trip_level_2_establishes_level_2() {
    let levels = establish_levels(&single(level2(), None, WitnessFact::MethodHasNone));
    assert_eq!(levels[0].declared(), KeyAssuranceLevel::RoleSeparated);
    assert_eq!(levels[0].level(), KeyAssuranceLevel::RoleSeparated);
    assert!(levels[0].caps().is_empty());
}

/// The renderer's level-3 output establishes level 3 where the method shows
/// the commitment among a routine successor's and the version is witnessed —
/// for one recovery key and for a threshold custodian.
#[test]
fn round_trip_level_3_establishes_level_3() {
    for (rc, next) in [
        (
            RecoveryCommitment::Single("QmRecovery".into()),
            vec!["QmRoutine", "QmRecovery"],
        ),
        (
            RecoveryCommitment::Threshold {
                threshold: 2,
                commitments: vec!["QmA".into(), "QmB".into(), "QmC".into()],
            },
            vec!["QmRoutine", "QmA", "QmB", "QmC"],
        ),
    ] {
        let doc = render(&base(), &layout(), &[], &Assurance::Recoverable(rc)).unwrap();
        assert_eq!(
            check_key_role_identity(&doc).unwrap().declared_level(),
            KeyAssuranceLevel::Recoverable
        );
        let levels = establish_levels(&single(doc, Some(next), WitnessFact::Witnessed));
        assert_eq!(
            levels[0].level(),
            KeyAssuranceLevel::Recoverable,
            "{:?}",
            levels[0].caps()
        );
    }
}

/// Adversarial: the same output with an operational key also listed in
/// `assertionMethod` is no key-role identity and establishes level 1.
#[test]
fn round_trip_a_tampered_document_falls_to_level_1() {
    let mut doc = level2();
    let op = doc["keyRoles"]["operational"][0].clone();
    doc["assertionMethod"]
        .as_array_mut()
        .unwrap()
        .push(op.clone());
    let err = check_key_role_identity(&doc).unwrap_err();
    assert!(matches!(err, NotKeyRoleIdentity::Violations(ref v)
    if v.contains(&RoleViolation::WrongRelationship {
        method: op.as_str().unwrap().into(),
        relationship: "assertionMethod".into(),
    })));
    let levels = establish_levels(&single(doc, None, WitnessFact::MethodHasNone));
    assert_eq!(levels[0].level(), KeyAssuranceLevel::SingleKey);
    assert!(matches!(
        levels[0].caps()[0],
        Cap::MethodInTwoRelationships(_)
    ));
}

// ─── The key-role-identity check (CONVENTIONS §3.1) ───────────────────────

/// CONVENTIONS §3.1: a level-1 identity is `notKeyRoleIdentity`, worded as
/// the instruction to raise it, and is what the level-1 tasks may change.
#[test]
fn conventions_3_1_a_level_1_identity_is_not_a_key_role_identity() {
    let err = check_key_role_identity(&base()).unwrap_err();
    assert_eq!(err, NotKeyRoleIdentity::SingleKey);
    assert!(err.to_string().contains("dids upgrade"));
    assert_eq!(KeyRoleRefusal::from(err).code(), NOT_KEY_ROLE_IDENTITY);
    assert!(is_single_key_identity(&base()));
    let mut declared_one = base();
    declared_one["keyAssurance"] = json!({ "level": 1 });
    assert!(is_single_key_identity(&declared_one));
    assert_eq!(
        check_key_role_identity(&declared_one),
        Err(NotKeyRoleIdentity::SingleKey)
    );
}

/// CONVENTIONS §3.1: a document claiming roles in any way — a level-2
/// declaration, `keyRoles`, a malformed declaration — is not one the level-1
/// tasks may touch.
#[test]
fn conventions_3_1_anything_claiming_roles_is_not_single_key() {
    assert!(!is_single_key_identity(&level2()));
    let mut roles_only = base();
    roles_only["keyRoles"] = json!({ "operational": ["#key-0"] });
    assert!(!is_single_key_identity(&roles_only));
    assert_eq!(
        check_key_role_identity(&roles_only),
        Err(NotKeyRoleIdentity::KeyRolesWithoutDeclaration)
    );
    let mut malformed = base();
    malformed["keyAssurance"] = json!({ "level": "2" });
    assert!(!is_single_key_identity(&malformed));
    assert!(matches!(
        check_key_role_identity(&malformed),
        Err(NotKeyRoleIdentity::MalformedDeclaration(_))
    ));
}

/// CONVENTIONS §3.1, never a guess: a level-2 declaration over a level-1
/// layout is refused naming what it breaks, not given roles.
#[test]
fn conventions_3_1_a_declaration_without_roles_is_refused_not_guessed() {
    let mut doc = base();
    doc["keyAssurance"] = json!({ "level": 2 });
    let NotKeyRoleIdentity::Violations(v) = check_key_role_identity(&doc).unwrap_err() else {
        panic!("violations");
    };
    assert!(v.contains(&RoleViolation::KeyRolesMissing));
    assert!(
        v.iter()
            .any(|x| matches!(x, RoleViolation::NotInKeyRoles(_)))
    );
}

fn violations_of(doc: &Value) -> Vec<RoleViolation> {
    match check_key_role_identity(doc) {
        Err(NotKeyRoleIdentity::Violations(v)) => v,
        other => panic!("expected violations, got {other:?}"),
    }
}

/// VTI-KEY-093: `update` in `keyRoles` is a violation.
#[test]
fn vti_key_093_update_in_key_roles_is_refused() {
    let mut doc = level2();
    doc["keyRoles"]["update"] = doc["keyRoles"]["operational"].clone();
    assert!(violations_of(&doc).contains(&RoleViolation::UpdateListed));
}

/// VTI-KEY-074, VTI-KEY-150: an unregistered role is refused, not mapped onto
/// a known one.
#[test]
fn vti_key_074_an_unregistered_role_is_refused() {
    let mut doc = level2();
    let ids = doc["keyRoles"]
        .as_object_mut()
        .unwrap()
        .remove("operational")
        .unwrap();
    doc["keyRoles"]["Operational"] = ids;
    let v = violations_of(&doc);
    assert!(v.contains(&RoleViolation::UnregisteredRole("Operational".into())));
}

/// VTI-KEY-071, VTI-KEY-090: one method under two roles.
#[test]
fn vti_key_071_a_method_under_two_roles_is_refused() {
    let mut doc = level2();
    let op = doc["keyRoles"]["operational"][0].clone();
    doc["keyRoles"]["attestation"]
        .as_array_mut()
        .unwrap()
        .push(op.clone());
    assert!(violations_of(&doc).contains(&RoleViolation::InTwoRoles(op.as_str().unwrap().into())));
}

/// VTI-KEY-075: a method in a capability relationship.
#[test]
fn vti_key_075_a_capability_relationship_is_refused() {
    let mut doc = level2();
    let op = doc["keyRoles"]["operational"][0].clone();
    doc["capabilityInvocation"] = json!([op]);
    assert!(
        violations_of(&doc).contains(&RoleViolation::ReservedRelationship(
            op.as_str().unwrap().into()
        ))
    );
}

/// VTI-KEY-090: a method in a relationship and in no role — such as an extra
/// key-agreement method — is refused.
#[test]
fn vti_key_090_a_method_outside_key_roles_is_refused() {
    let mut doc = level2();
    let extra = format!("{DID}#xwing-0");
    doc["verificationMethod"].as_array_mut().unwrap().push(json!({
        "id": extra, "type": "XWingKeyAgreementKey2026", "controller": DID, "publicKeyMultibase": "zX"
    }));
    doc["keyAgreement"]
        .as_array_mut()
        .unwrap()
        .push(json!(extra));
    assert!(violations_of(&doc).contains(&RoleViolation::NotInKeyRoles(extra)));
}

/// VTI-KEY-091: a role's method missing from its relationship.
#[test]
fn vti_key_091_a_role_method_outside_its_relationship_is_refused() {
    let mut doc = level2();
    let msg = doc["keyRoles"]["messaging"][0].clone();
    doc.as_object_mut().unwrap().remove("keyAgreement");
    assert!(
        violations_of(&doc).contains(&RoleViolation::NotInRoleRelationship(
            msg.as_str().unwrap().into()
        ))
    );
}

/// CONVENTIONS §2.2: a messaging method whose key is Ed25519 is refused,
/// whatever `keyRoles` says.
#[test]
fn conventions_2_2_an_unsuitable_key_in_a_role_is_refused() {
    let mut doc = level2();
    let msg = doc["keyRoles"]["messaging"][0]
        .as_str()
        .unwrap()
        .to_string();
    let ed = public_key_multibase(KeyType::Ed25519, &[4; 32]).unwrap();
    for vm in doc["verificationMethod"].as_array_mut().unwrap() {
        if vm["id"] == msg.as_str() {
            vm["publicKeyMultibase"] = json!(ed);
        }
    }
    assert!(violations_of(&doc).contains(&RoleViolation::UnsuitableKey(msg)));
}

/// VTI-KEY-154: `authenticator` on a service identity is refused.
#[test]
fn vti_key_154_authenticator_on_a_service_identity_is_refused() {
    let mut doc = level2();
    let ids = doc["keyRoles"]
        .as_object_mut()
        .unwrap()
        .remove("operational")
        .unwrap();
    doc["keyRoles"]["authenticator"] = ids;
    assert!(
        violations_of(&doc).contains(&RoleViolation::RoleNotOnServiceIdentity(
            "authenticator".into()
        ))
    );
}

/// CONVENTIONS §9.1: a revoked method still bound is refused.
#[test]
fn conventions_9_1_a_revoked_method_still_bound_is_refused() {
    let mut doc = level2();
    let op = doc["keyRoles"]["operational"][0]
        .as_str()
        .unwrap()
        .to_string();
    for vm in doc["verificationMethod"].as_array_mut().unwrap() {
        if vm["id"] == op.as_str() {
            vm["revoked"] = json!("2026-12-01T00:00:00Z");
        }
    }
    assert!(violations_of(&doc).contains(&RoleViolation::RevokedStillBound(op)));
}

/// A role naming a method the document does not define.
#[test]
fn an_undefined_method_is_refused() {
    let mut doc = level2();
    let ghost = format!("{DID}#zGhost");
    doc["keyRoles"]["operational"]
        .as_array_mut()
        .unwrap()
        .push(json!(ghost));
    doc["authentication"]
        .as_array_mut()
        .unwrap()
        .push(json!(ghost));
    assert!(violations_of(&doc).contains(&RoleViolation::UndefinedMethod(ghost)));
}

/// Relative and absolute method ids are the same method.
#[test]
fn relative_ids_are_read_against_the_did() {
    let mut doc = level2();
    let abs = doc["keyRoles"]["operational"][0]
        .as_str()
        .unwrap()
        .to_string();
    let rel = abs.strip_prefix(DID).unwrap().to_string();
    doc["keyRoles"]["operational"] = json!([rel]);
    check_key_role_identity(&doc).expect("still one");
}

/// The codes are declared by the pinned tasks that answer with them, at each
/// pinned version (`vta/dids/_shared/0.3` moved them all).
#[test]
#[allow(deprecated)] // the superseded versions are still pinned
fn the_step_3_codes_are_declared_by_the_pinned_tasks() {
    use trust_tasks_rs::Payload;
    let codes = |uri| vti_specs::schema_index::error_codes_for(uri).expect(uri);
    for uri in [
        <vti_specs::vta::dids::keys::rotate::v1_1::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::keys::rotate::v1_2::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::keys::list::v1_0::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::keys::list::v1_1::Payload as Payload>::TYPE_URI,
    ] {
        assert!(
            codes(uri).iter().any(|d| d.code == NOT_KEY_ROLE_IDENTITY),
            "{uri}"
        );
    }
    for create in [
        <vti_specs::vta::dids::create::v1_2::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_3::Payload as Payload>::TYPE_URI,
        <vti_specs::vta::dids::create::v1_4::Payload as Payload>::TYPE_URI,
    ] {
        assert!(codes(create).iter().any(|d| d.code == UNSUPPORTED_KEY_TYPE));
    }
}
