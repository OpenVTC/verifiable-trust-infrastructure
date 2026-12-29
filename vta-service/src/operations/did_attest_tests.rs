//! Tests for `operations::did_attest`: the parsing rules, in the
//! specification's order (`vta/dids/attest/0.1`, *Parsing*). The door end to
//! end — authority, the proof set, the record — is exercised over a key-role
//! VTA in `provision_integration::vta_keys`'s tests, where its fixture lives.

use serde_json::json;

use super::*;

const DID: &str = "did:webvh:QmIssuer:issuer.example";

fn credential() -> Map<String, Value> {
    json!({
        "@context": [VC_V2_CONTEXT, "https://example.org/v1"],
        "id": "urn:uuid:1",
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": DID,
        "validFrom": "2026-12-15T00:00:00Z",
        "credentialSubject": { "id": "did:key:z6MkHolder" },
    })
    .as_object()
    .unwrap()
    .clone()
}

fn status_list() -> Map<String, Value> {
    json!({
        "@context": [VC_V2_CONTEXT],
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": { "id": DID, "name": "An issuer" },
        "credentialSubject": { "type": "BitstringStatusList", "encodedList": "uH4sI" },
    })
    .as_object()
    .unwrap()
    .clone()
}

fn reason(r: Result<String, AttestRefusal>) -> Option<ArtefactReason> {
    match r {
        Err(AttestRefusal::NotAttestationArtefact(reason)) => Some(reason),
        _ => None,
    }
}

#[test]
fn vti_vta_009_a_v2_credential_and_a_status_list_parse_with_a_digest() {
    let digest = parse(&credential(), DID, ArtefactKind::Credential).expect("a credential");
    assert!(
        digest.starts_with("sha256:") && digest.len() == 7 + 64,
        "{digest}"
    );
    // Member order does not change the canonical form.
    let mut reordered = Map::new();
    for (k, v) in credential().into_iter().rev() {
        reordered.insert(k, v);
    }
    assert_eq!(
        parse(&reordered, DID, ArtefactKind::Credential).unwrap(),
        digest
    );
    parse(&status_list(), DID, ArtefactKind::StatusList).expect("a status list, issuer object");
}

#[test]
fn vti_vta_009_parsing_refuses_what_is_not_a_v2_credential() {
    let mut v1 = credential();
    v1.insert(
        "@context".into(),
        json!(["https://www.w3.org/2018/credentials/v1"]),
    );
    assert_eq!(
        reason(parse(&v1, DID, ArtefactKind::Credential)),
        Some(ArtefactReason::NotCredential)
    );
    let mut context_not_first = credential();
    context_not_first.insert(
        "@context".into(),
        json!(["https://example.org/v1", VC_V2_CONTEXT]),
    );
    assert_eq!(
        reason(parse(&context_not_first, DID, ArtefactKind::Credential)),
        Some(ArtefactReason::NotCredential)
    );
    let mut type_string = credential();
    type_string.insert("type".into(), json!("VerifiableCredential"));
    assert_eq!(
        reason(parse(&type_string, DID, ArtefactKind::Credential)),
        Some(ArtefactReason::NotCredential)
    );
}

#[test]
fn vti_vta_009_parsing_holds_the_type_to_the_kind() {
    assert_eq!(
        reason(parse(&status_list(), DID, ArtefactKind::Credential)),
        Some(ArtefactReason::KindMismatch)
    );
    assert_eq!(
        reason(parse(&credential(), DID, ArtefactKind::StatusList)),
        Some(ArtefactReason::KindMismatch)
    );
    let mut wrong_subject = status_list();
    wrong_subject.insert("credentialSubject".into(), json!({ "type": "Other" }));
    assert_eq!(
        reason(parse(&wrong_subject, DID, ArtefactKind::StatusList)),
        Some(ArtefactReason::KindMismatch)
    );
}

/// In the specification's order: a document failing several checks is
/// refused by the first.
#[test]
fn vti_vta_009_parsing_refuses_in_the_specifications_order() {
    let mut proof_and_issuer = credential();
    proof_and_issuer.insert("proof".into(), json!({}));
    proof_and_issuer.insert("issuer".into(), json!("did:key:z6MkOther"));
    assert!(matches!(
        parse(&proof_and_issuer, DID, ArtefactKind::Credential),
        Err(AttestRefusal::ProofPresent)
    ));
    // The kind is checked before the proof.
    let mut kind_and_proof = status_list();
    kind_and_proof.insert("proof".into(), json!({}));
    assert_eq!(
        reason(parse(&kind_and_proof, DID, ArtefactKind::Credential)),
        Some(ArtefactReason::KindMismatch)
    );
}

#[test]
fn vti_vta_009_the_issuer_is_exactly_the_identity() {
    for issuer in [
        json!("did:key:z6MkOther"),
        json!({ "id": "did:key:z6MkOther" }),
        json!({ "name": "no id" }),
        json!(format!("{DID}#key-0")),
    ] {
        let mut doc = credential();
        doc.insert("issuer".into(), issuer.clone());
        assert!(
            matches!(
                parse(&doc, DID, ArtefactKind::Credential),
                Err(AttestRefusal::IssuerMismatch)
            ),
            "{issuer}"
        );
    }
    let mut absent = credential();
    absent.remove("issuer");
    assert!(matches!(
        parse(&absent, DID, ArtefactKind::Credential),
        Err(AttestRefusal::IssuerMismatch)
    ));
}

#[test]
fn vti_vta_009_a_number_rfc_8785_would_change_is_refused() {
    let mut doc = credential();
    doc.insert(
        "credentialSubject".into(),
        json!({ "id": "did:key:z6MkHolder", "n": 9_007_199_254_740_993u64 }),
    );
    assert_eq!(
        reason(parse(&doc, DID, ArtefactKind::Credential)),
        Some(ArtefactReason::NotCanonicalizable)
    );
}

#[test]
fn every_refusal_names_its_declared_code() {
    for (refusal, code) in [
        (AttestRefusal::NotFound, "vta/dids:notFound"),
        (
            AttestRefusal::NotKeyRoleIdentity,
            "vta/dids:notKeyRoleIdentity",
        ),
        (AttestRefusal::ProofPresent, "vta/dids/attest:proofPresent"),
        (
            AttestRefusal::IssuerMismatch,
            "vta/dids/attest:issuerMismatch",
        ),
        (
            AttestRefusal::NoAttestationKey,
            "vta/dids/attest:noAttestationKey",
        ),
        (
            AttestRefusal::KeyUnavailable {
                verification_method: "did:x#k".into(),
            },
            "vta/dids/attest:keyUnavailable",
        ),
    ] {
        assert_eq!(refusal.code(), code);
    }
    // An authority refusal stays a refusal of authority for an effect caller.
    assert!(matches!(
        AttestRefusal::PermissionDenied("no".into()).into_app_error(),
        AppError::Forbidden(_)
    ));
}
