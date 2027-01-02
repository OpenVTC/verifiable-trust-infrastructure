//! The plan of a posture change (`vta/dids/_shared/0.5` CONVENTIONS §21;
//! `vta/dids/posture/set/1.0`).

use serde_json::{Value, json};
use vta_sdk::did_templates::PQ_HYBRID_ACCEPT;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::*;
use crate::update::check_non_key_change;
use crate::{Assurance, RoleKey, check_key_role_identity, render};

const DID: &str = "did:webvh:QmScid:vtc.example";

fn key(role: IdentityKeyRole, key_type: KeyType, fill: u8) -> RoleKey {
    let len = match key_type {
        KeyType::Mldsa44 => 1312,
        KeyType::Mldsa65 => 1952,
        KeyType::Mldsa87 => 2592,
        KeyType::Mlkem1024 => 1568,
        KeyType::Mlkem768x25519 => 1216,
        _ => 32,
    };
    RoleKey {
        role,
        key_type,
        public_key: vec![fill; len],
    }
}

fn base(service: Value) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": DID,
        "service": service,
    })
}

fn didcomm() -> Value {
    json!([{ "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "did:example:m", "accept": ["didcomm/v2"] }] }])
}

fn level_two(keys: &[RoleKey], service: Value) -> Value {
    render(&base(service), keys, &[], &Assurance::RoleSeparated).expect("renders")
}

fn classical_keys() -> Vec<RoleKey> {
    vec![
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
    ]
}

fn opts() -> PlanOptions {
    PlanOptions::new(None, true)
}

fn role(change: &RoleKeyChange, r: IdentityKeyRole) -> &RoleChange {
    change
        .roles
        .iter()
        .find(|c| c.role == r)
        .expect("role planned")
}

fn types(keys: &[PlannedKey]) -> Vec<KeyType> {
    keys.iter().map(|k| k.key_type).collect()
}

/// The minted keys a plan names, as a minter would return them.
fn mint_all(change: &RoleKeyChange, fill: u8) -> Vec<RoleKey> {
    change
        .mints()
        .enumerate()
        .map(|(i, (r, k))| key(r, k.key_type, fill + i as u8))
        .collect()
}

#[test]
fn hybrid_on_a_classical_identity_mints_the_suite_this_build_plans() {
    let doc = level_two(&classical_keys(), didcomm());
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    assert_eq!(change.from, CryptoPosture::Classical);
    assert_eq!(
        types(&role(&change, IdentityKeyRole::Attestation).mint),
        [KeyType::Mldsa44]
    );
    assert_eq!(
        types(&role(&change, IdentityKeyRole::Messaging).mint),
        [KeyType::Mlkem1024]
    );
    let operational = types(&role(&change, IdentityKeyRole::Operational).mint);
    assert_eq!(
        operational.contains(&KeyType::Mldsa65),
        PLAN_OPERATIONAL_ML_DSA
    );
    assert!(change.retirements().next().is_none());
    assert_eq!(change.accept.len(), 1);
    assert_eq!(change.accept[0].accept, ["didcomm/v2", PQ_HYBRID_ACCEPT]);
    assert!(!change.require_pre_rotation);
    // §21.1 item 2: declared only with the full suite.
    assert_eq!(change.declaration.is_some(), PLAN_OPERATIONAL_ML_DSA);
}

#[test]
fn the_rendered_change_holds_the_keys_and_the_accept_lists() {
    let doc = level_two(&classical_keys(), didcomm());
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    let next = render_change(&doc, &change, &mint_all(&change, 20)).unwrap();
    check_key_role_identity(&next).expect("still a key-role identity");
    let (held, _) = held_keys(&next).unwrap();
    assert!(held.iter().any(|k| k.key_type == KeyType::Mlkem1024));
    assert!(held.iter().any(|k| k.key_type == KeyType::Mldsa44));
    assert!(reaches_pq_hybrid(&next));
    // Planning again on the result has nothing left to do.
    let again = plan(&next, "2-b", CryptoPosture::Hybrid, &opts()).unwrap();
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn a_declared_document_renders_its_term_and_round_trips() {
    let mut keys = classical_keys();
    keys.push(key(IdentityKeyRole::Operational, KeyType::Mldsa65, 7));
    let doc = level_two(&keys, didcomm());
    let mut declared = doc.clone();
    declared["cryptoPosture"] = json!("hybrid");
    let rendered = render(
        &declared,
        &held_keys(&doc).unwrap().0,
        &[],
        &Assurance::RoleSeparated,
    )
    .unwrap();
    let terms = rendered["@context"].as_array().unwrap().last().unwrap();
    assert_eq!(terms["cryptoPosture"], crypto_posture_term());
    // An undeclared document gains no term.
    assert!(
        doc["@context"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .get("cryptoPosture")
            .is_none()
    );
}

#[test]
fn effective_posture_is_declared_then_capped() {
    let doc = level_two(&classical_keys(), didcomm());
    assert_eq!(effective_posture(&doc), CryptoPosture::Classical);
    let mut claimed = doc.clone();
    claimed["cryptoPosture"] = json!("hybrid");
    // No ML-DSA operational key, no ML-KEM key: capped.
    assert_eq!(effective_posture(&claimed), CryptoPosture::Classical);
    let keys = vec![
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Attestation, KeyType::Mldsa44, 4),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Operational, KeyType::Mldsa65, 5),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        key(IdentityKeyRole::Messaging, KeyType::Mlkem1024, 6),
    ];
    let mut full = level_two(&keys, didcomm());
    full["cryptoPosture"] = json!("pq");
    assert_eq!(effective_posture(&full), CryptoPosture::Pq);
}

#[test]
fn moving_down_retires_every_post_quantum_key_for_good() {
    let keys = vec![
        key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
        key(IdentityKeyRole::Attestation, KeyType::Mldsa44, 4),
        key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
        key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        key(IdentityKeyRole::Messaging, KeyType::Mlkem1024, 6),
    ];
    let mut svc = didcomm();
    svc[0]["serviceEndpoint"][0]["accept"] = json!(["didcomm/v2", PQ_HYBRID_ACCEPT]);
    let doc = level_two(&keys, svc);
    let change = plan(&doc, "3-c", CryptoPosture::Classical, &opts()).unwrap();
    let retired: Vec<KeyType> = change.retirements().map(|(_, k)| k.key_type).collect();
    assert_eq!(retired, [KeyType::Mldsa44, KeyType::Mlkem1024]);
    assert!(change.mints().next().is_none());
    assert_eq!(change.accept[0].accept, ["didcomm/v2"]);
    assert_eq!(change.declaration, None);
    let next = render_change(&doc, &change, &[]).unwrap();
    let (held, _) = held_keys(&next).unwrap();
    assert!(held.iter().all(|k| !is_post_quantum_key(k.key_type)));
    assert!(!reaches_pq_hybrid(&next));
}

#[test]
fn pq_accepts_only_the_hybrid_profile() {
    let doc = level_two(&classical_keys(), didcomm());
    let change = plan(&doc, "1-a", CryptoPosture::Pq, &opts()).unwrap();
    assert_eq!(change.accept[0].accept, [PQ_HYBRID_ACCEPT]);
    let next = render_change(&doc, &change, &mint_all(&change, 20)).unwrap();
    assert_eq!(
        next["service"][0]["serviceEndpoint"][0]["accept"],
        json!([PQ_HYBRID_ACCEPT])
    );
}

#[test]
fn a_string_endpoint_gains_an_accept_list() {
    let svc = json!([{ "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": "did:example:m" }]);
    let doc = level_two(&classical_keys(), svc);
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    let next = render_change(&doc, &change, &mint_all(&change, 20)).unwrap();
    assert_eq!(
        next["service"][0]["serviceEndpoint"],
        json!([{ "uri": "did:example:m", "accept": ["didcomm/v2", PQ_HYBRID_ACCEPT] }])
    );
}

#[test]
fn no_didcomm_service_mints_no_ml_kem_key() {
    let doc = level_two(&classical_keys(), json!([]));
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    assert!(role(&change, IdentityKeyRole::Messaging).mint.is_empty());
    assert!(change.accept.is_empty());
}

fn tsp() -> Value {
    json!([
        { "id": "#didcomm", "type": "DIDCommMessaging", "serviceEndpoint": [{ "uri": "did:example:m", "accept": ["didcomm/v2"] }] },
        { "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "did:example:m" }
    ])
}

fn tsp_service(doc: &Value) -> &Value {
    doc["service"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["type"] == "TSPTransport")
        .unwrap()
}

#[test]
fn a_tsp_service_mints_the_mlkem768x25519_messaging_key_and_names_it() {
    let doc = level_two(&classical_keys(), tsp());
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    assert_eq!(
        types(&role(&change, IdentityKeyRole::Messaging).mint),
        [KeyType::Mlkem1024, KeyType::Mlkem768x25519]
    );
    // The suite is whole with it, so hybrid is declared (§21.1 item 2).
    assert_eq!(change.declaration.is_some(), PLAN_OPERATIONAL_ML_DSA);

    let next = render_change(&doc, &change, &mint_all(&change, 20)).unwrap();
    check_key_role_identity(&next).expect("still a key-role identity");
    let id = tsp_key_id(&next).expect("a TSP key under keyAgreement");
    assert_eq!(tsp_service(&next)[TSP_ENCRYPTION_KEY_MEMBER], json!(id));
    let vm = next["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| vm["id"] == json!(id))
        .unwrap();
    assert_eq!(vm["type"], "Multikey");
    assert!(
        next["keyAgreement"]
            .as_array()
            .unwrap()
            .contains(&json!(id))
    );
    // Only under keyAgreement (keys/_shared/0.5 §10.1).
    for rel in [
        "authentication",
        "assertionMethod",
        "capabilityInvocation",
        "capabilityDelegation",
    ] {
        assert!(
            !next[rel].as_array().is_some_and(|a| a.contains(&json!(id))),
            "the TSP key is listed under {rel}"
        );
    }
    if PLAN_OPERATIONAL_ML_DSA {
        assert_eq!(effective_posture(&next), CryptoPosture::Hybrid);
    }
    // Planning again on the result has nothing left to do.
    let again = plan(&next, "2-b", CryptoPosture::Hybrid, &opts()).unwrap();
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn going_classical_retires_the_tsp_key_and_drops_its_encryption_key() {
    let doc = level_two(&classical_keys(), tsp());
    let up = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    let hybrid = render_change(&doc, &up, &mint_all(&up, 20)).unwrap();

    let down = plan(&hybrid, "2-b", CryptoPosture::Classical, &opts()).unwrap();
    assert!(
        types(&role(&down, IdentityKeyRole::Messaging).retire).contains(&KeyType::Mlkem768x25519)
    );
    let classical = render_change(&hybrid, &down, &mint_all(&down, 40)).unwrap();
    assert!(tsp_key_id(&classical).is_none());
    assert!(
        tsp_service(&classical)
            .get(TSP_ENCRYPTION_KEY_MEMBER)
            .is_none()
    );
    assert_eq!(effective_posture(&classical), CryptoPosture::Classical);
}

#[test]
fn a_classical_change_leaves_an_operator_named_x25519_encryption_key() {
    let doc = level_two(&classical_keys(), tsp());
    let x = doc["keyAgreement"][0].as_str().unwrap().to_string();
    let mut doc = doc;
    doc["service"][1][TSP_ENCRYPTION_KEY_MEMBER] = json!(x);
    let mut finished = doc.clone();
    let change = plan(&doc, "1-a", CryptoPosture::Classical, &opts()).unwrap();
    finish_document(&mut finished, &change).unwrap();
    assert_eq!(tsp_service(&finished)[TSP_ENCRYPTION_KEY_MEMBER], json!(x));
}

#[test]
fn a_new_identity_with_a_tsp_service_mints_the_tsp_key() {
    let mints = create_mints(
        &tsp_payload_non_key(),
        &[
            (IdentityKeyRole::Operational, KeyType::Ed25519),
            (IdentityKeyRole::Messaging, KeyType::X25519),
        ],
        CryptoPosture::Hybrid,
        &opts(),
    )
    .unwrap();
    assert!(mints.contains(&(IdentityKeyRole::Messaging, KeyType::Mlkem768x25519)));
}

fn tsp_payload_non_key() -> Value {
    json!({ "service": tsp() })
}

#[test]
fn an_attestation_key_is_never_changed_and_a_draft_type_is_minted_only_when_named() {
    let mut keys = classical_keys();
    keys.push(key(IdentityKeyRole::Attestation, KeyType::Mldsa87, 9));
    let doc = level_two(&keys, didcomm());
    let named = PlanOptions::new(Some(KeyType::Mldsa65), true);
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &named).unwrap();
    assert!(role(&change, IdentityKeyRole::Attestation).mint.is_empty());
    assert!(types(&role(&change, IdentityKeyRole::Attestation).carry).contains(&KeyType::Mldsa87));

    let doc = level_two(&classical_keys(), didcomm());
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &named).unwrap();
    assert_eq!(
        types(&role(&change, IdentityKeyRole::Attestation).mint),
        [KeyType::Mldsa65]
    );
    let bad = PlanOptions::new(Some(KeyType::Ed25519), true);
    assert_eq!(
        plan(&doc, "1-a", CryptoPosture::Hybrid, &bad)
            .unwrap_err()
            .code(),
        Some(crate::UNSUPPORTED_KEY_TYPE)
    );
}

#[test]
fn a_level_one_identity_is_raised_carrying_its_keys() {
    let x = key(IdentityKeyRole::Messaging, KeyType::X25519, 3);
    let ed = key(IdentityKeyRole::Operational, KeyType::Ed25519, 2);
    let ed_mb = public_key_multibase(KeyType::Ed25519, &ed.public_key).unwrap();
    let x_mb = public_key_multibase(KeyType::X25519, &x.public_key).unwrap();
    let mut doc = base(didcomm());
    doc["verificationMethod"] = json!([
        { "id": "#key-0", "type": "Multikey", "controller": DID, "publicKeyMultibase": ed_mb },
        { "id": "#key-1", "type": "Multikey", "controller": DID, "publicKeyMultibase": x_mb },
    ]);
    doc["authentication"] = json!(["#key-0"]);
    doc["assertionMethod"] = json!(["#key-0"]);
    doc["keyAgreement"] = json!(["#key-1"]);
    let change = plan(
        &doc,
        "1-a",
        CryptoPosture::Hybrid,
        &PlanOptions::new(None, false),
    )
    .unwrap();
    assert_eq!(change.raise_to, Some(2));
    assert!(change.require_pre_rotation);
    let op = role(&change, IdentityKeyRole::Operational);
    assert_eq!(
        op.carry[0].verification_method.as_deref(),
        Some(&*format!("{DID}#key-0"))
    );
    let msg = role(&change, IdentityKeyRole::Messaging);
    assert_eq!(types(&msg.carry), [KeyType::X25519]);
    assert_eq!(types(&msg.mint), [KeyType::Mlkem1024]);
    // No attestation role is created by a posture change.
    assert!(
        !change
            .roles
            .iter()
            .any(|r| r.role == IdentityKeyRole::Attestation)
    );
    // Classical on level 1 has nothing to do.
    assert!(
        plan(&doc, "1-a", CryptoPosture::Classical, &opts())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn vta_dids_update_may_not_change_the_declaration() {
    let doc = level_two(&classical_keys(), didcomm());
    let mut proposed = doc.clone();
    proposed["cryptoPosture"] = json!("hybrid");
    let err = check_non_key_change(&doc, &proposed).unwrap_err();
    assert_eq!(err.changed, ["cryptoPosture"]);
}

#[test]
fn the_change_serialises_in_camel_case() {
    let doc = level_two(&classical_keys(), didcomm());
    let change = plan(&doc, "1-a", CryptoPosture::Hybrid, &opts()).unwrap();
    let v = serde_json::to_value(&change).unwrap();
    assert_eq!(v["baseVersionId"], "1-a");
    assert_eq!(v["to"], "hybrid");
    let back: RoleKeyChange = serde_json::from_value(v).unwrap();
    assert_eq!(back, change);
}

#[test]
fn a_new_identity_mints_the_suite_beside_its_layout_and_renders_its_lists() {
    let layout = [
        (IdentityKeyRole::Attestation, KeyType::Ed25519),
        (IdentityKeyRole::Operational, KeyType::Ed25519),
        (IdentityKeyRole::Messaging, KeyType::X25519),
    ];
    let non_key = base(didcomm());
    let mints = create_mints(&non_key, &layout, CryptoPosture::Hybrid, &opts()).unwrap();
    assert!(mints.contains(&(IdentityKeyRole::Attestation, KeyType::Mldsa44)));
    assert!(mints.contains(&(IdentityKeyRole::Messaging, KeyType::Mlkem1024)));
    assert!(
        create_mints(&non_key, &layout, CryptoPosture::Classical, &opts())
            .unwrap()
            .is_empty()
    );

    let mut keys = classical_keys();
    keys.extend(
        mints
            .iter()
            .enumerate()
            .map(|(i, (r, t))| key(*r, *t, 40 + i as u8)),
    );
    let mut doc = level_two(&keys, didcomm());
    finish_new_document(&mut doc, CryptoPosture::Hybrid).unwrap();
    assert!(reaches_pq_hybrid(&doc));
    assert_eq!(doc.get("cryptoPosture").is_some(), PLAN_OPERATIONAL_ML_DSA);
}

fn pq_didcomm() -> Value {
    json!([{ "id": "#didcomm", "type": "DIDCommMessaging",
             "serviceEndpoint": [{ "uri": "did:example:m", "accept": ["didcomm/v2", PQ_HYBRID_ACCEPT] }] }])
}

/// CONVENTIONS §14 item 8: a document whose keys include no ML-KEM-1024
/// `keyAgreement` key does not keep advertising `didcomm/v2;env=pq-hybrid`;
/// plain `didcomm/v2` and the rest of the service stay.
#[test]
fn an_unservable_pq_hybrid_advertisement_is_dropped() {
    let mut doc = level_two(&classical_keys(), pq_didcomm());
    assert!(!reaches_pq_hybrid(&doc));
    assert!(drop_unservable_pq_accept(&mut doc));
    assert_eq!(
        doc["service"][0]["serviceEndpoint"][0]["accept"],
        json!(["didcomm/v2"]),
        "{doc}"
    );
    assert!(!drop_unservable_pq_accept(&mut doc), "nothing left to drop");
}

/// CONVENTIONS §22.6: a service is stranded when the change takes away the last
/// key that serves it, and only then.
#[test]
fn a_transport_is_stranded_by_the_change_that_ends_its_last_key() {
    use KeyType::{Mlkem768x25519, Mlkem1024, X25519};
    let tsp = json!([{ "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "did:example:m" }]);
    let ends = |service: &Value, messaging: &[KeyType]| {
        stranded_transport(&level_two(&classical_keys(), service.clone()), messaging)
            .map(|(id, _)| id)
    };
    assert_eq!(
        ends(&pq_didcomm(), &[Mlkem1024]).as_deref(),
        Some("#didcomm")
    );
    assert_eq!(ends(&pq_didcomm(), &[Mlkem1024, X25519]), None);
    assert_eq!(ends(&tsp, &[Mlkem1024]).as_deref(), Some("#tsp"));
    assert_eq!(ends(&tsp, &[Mlkem768x25519]), None);
    assert_eq!(ends(&json!([]), &[Mlkem1024]), None);

    // No key served it before either: the change ends nothing.
    let mut keyless = level_two(&classical_keys(), pq_didcomm());
    keyless["keyAgreement"] = json!([]);
    assert_eq!(stranded_transport(&keyless, &[Mlkem1024]), None);

    // Judged for each service: DIDComm had no key in use, TSP loses its last.
    let mut both = level_two(&classical_keys(), pq_didcomm());
    both["service"].as_array_mut().unwrap().push(tsp[0].clone());
    let newly = |before: &[KeyType], after: &[KeyType]| {
        newly_stranded_transport(&both, before, after).map(|(id, _)| id)
    };
    let in_use = [Mlkem1024, Mlkem768x25519];
    assert_eq!(newly(&in_use, &[Mlkem1024]).as_deref(), Some("#tsp"));
    assert_eq!(newly(&in_use, &[Mlkem768x25519]), None);
    assert_eq!(newly(&[Mlkem1024], &[Mlkem1024]), None);
}

/// A document holding an ML-KEM-1024 `messaging` key keeps the advertisement.
#[test]
fn a_servable_pq_hybrid_advertisement_is_kept() {
    let mut keys = classical_keys();
    keys.push(key(IdentityKeyRole::Messaging, KeyType::Mlkem1024, 9));
    let mut doc = level_two(&keys, pq_didcomm());
    assert!(reaches_pq_hybrid(&doc));
    let before = doc.clone();
    assert!(!drop_unservable_pq_accept(&mut doc));
    assert_eq!(doc, before);
}
