//! `vta/dids/attest` on the wire: the refusals a consumer is told, each
//! by its declared code (VTI-VTA-009). The signing itself is exercised over a
//! key-role VTA in `operations::provision_integration::vta_keys`'s tests.

use serde_json::{Value, json};

use super::*;
use crate::operations::did_attest::ArtefactReason;

const ATTEST: &str = "https://trusttasks.org/spec/vta/dids/attest/0.1";
const ATTEST_0_2: &str = "https://trusttasks.org/spec/vta/dids/attest/0.2";

fn doc_with(payload: Value) -> TrustTask<Value> {
    doc_at(ATTEST, payload)
}

fn doc_at(uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": uri,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": crate::test_support::super_admin_claims().did,
        "recipient": "did:web:vta.example",
        "payload": payload,
    }))
    .unwrap()
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).unwrap()
}

fn code(b: &Value) -> &str {
    b.pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn credential(issuer: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": issuer,
        "credentialSubject": { "id": "did:key:z6MkHolder" },
    })
}

/// VTI-VTA-009: an identity this VTA does not hold — here a `did:key`, which
/// the VTA never holds as a key-role identity, and an unknown `did:webvh` —
/// is `vta/dids:notFound`, before anything is parsed.
#[tokio::test]
async fn vti_vta_009_an_identity_not_held_is_not_found() {
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let auth = crate::test_support::super_admin_claims();
    let own = state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .expect("a VTA DID");
    for did in [own.as_str(), "did:webvh:QmUnknown:unknown.example"] {
        let out = handle_attest(
            &state,
            &auth,
            doc_with(json!({ "did": did, "kind": "credential", "document": credential(did) })),
        )
        .await;
        assert_eq!(code(&body(&out)), "vta/dids:notFound", "{did}");
    }
}

/// A `did` of over 4,096 characters is read at 0.2 — answered as any identity
/// this VTA does not hold is — and refused by 0.1's own bound.
#[tokio::test]
async fn a_did_over_4096_characters_is_read_at_0_2_and_refused_at_0_1() {
    let did = crate::test_support::did_over_4096();
    assert!((4097..=8192).contains(&did.len()), "{}", did.len());
    let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
    let auth = crate::test_support::super_admin_claims();
    let ask = |uri: &str| {
        doc_at(
            uri,
            json!({ "did": did, "kind": "credential", "document": credential(&did) }),
        )
    };

    let out = handle_attest(&state, &auth, ask(ATTEST_0_2)).await;
    assert_eq!(code(&body(&out)), "vta/dids:notFound");

    for uri in [ATTEST.to_string(), format!("{ATTEST}#request")] {
        let out = handle_attest(&state, &auth, ask(&uri)).await;
        assert_eq!(code(&body(&out)), "malformedRequest", "{uri}");
    }
}

/// Every refusal reaches the wire as its declared code, with the details the
/// specification gives it.
#[test]
fn vti_vta_009_every_refusal_answers_its_declared_code() {
    let doc = doc_with(json!({}));
    let artefact = body(&refuse(
        &doc,
        AttestRefusal::NotAttestationArtefact(ArtefactReason::KindMismatch),
    ));
    assert_eq!(code(&artefact), "vta/dids/attest:notAttestationArtefact");
    assert_eq!(
        artefact.pointer("/payload/details/reason"),
        Some(&json!("kindMismatch"))
    );
    let key = body(&refuse(
        &doc,
        AttestRefusal::KeyUnavailable {
            verification_method: "did:webvh:Qm:x.example#k".into(),
        },
    ));
    assert_eq!(code(&key), "vta/dids/attest:keyUnavailable");
    assert_eq!(
        key.pointer("/payload/details/verificationMethod"),
        Some(&json!("did:webvh:Qm:x.example#k"))
    );
    for (refusal, expected) in [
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
            AttestRefusal::PermissionDenied("no".into()),
            "permissionDenied",
        ),
        (AttestRefusal::TaskFailed("audit".into()), "taskFailed"),
    ] {
        let b = body(&refuse(&doc, refusal));
        assert!(code(&b).ends_with(expected), "{expected}: {b}");
    }
}

/// VTI-VTA-009: a document the operation's parser refuses reaches the wire as
/// the declared code — the parsing refusals end to end from the operation's
/// own `parse` through the handler's mapping.
#[test]
fn vti_vta_009_parsing_refusals_answer_their_declared_codes() {
    use crate::operations::did_attest::parse;
    use vti_specs::vta::dids::attest::v0_1::ArtefactKind;
    let did = "did:webvh:QmIssuer:issuer.example";
    let doc = doc_with(json!({}));
    let wire = |document: Value| {
        let refusal = parse(document.as_object().unwrap(), did, ArtefactKind::Credential)
            .expect_err("refused");
        body(&refuse(&doc, refusal))
    };

    let mut proof = credential(did);
    proof["proof"] = json!({});
    assert_eq!(code(&wire(proof)), "vta/dids/attest:proofPresent");

    let other = credential("did:key:z6MkOther");
    assert_eq!(code(&wire(other)), "vta/dids/attest:issuerMismatch");

    assert_eq!(
        code(&body(&refuse(&doc, AttestRefusal::NoAttestationKey))),
        "vta/dids/attest:noAttestationKey"
    );
}
