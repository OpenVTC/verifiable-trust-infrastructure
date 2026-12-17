//! `vta/dids/attest/0.1` — sign an attestation artefact as a key-role identity
//! this VTA holds (VTI-VTA-009). The operation is `operations::did_attest`;
//! this module is its wire.

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::vta::dids::attest::v0_1 as spec;

use super::helpers::{parse_payload, reject_declared, reject_declared_with_details, reject_with};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::operations::did_attest::{AttestDeps, AttestRefusal, attest};

/// `vta/dids/attest/0.1`.
pub(super) async fn handle_attest(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload = match parse_payload::<spec::Payload>(&doc) {
        Ok(p) => p,
        Err(r) => return r,
    };
    // The document as received, never as the generated type re-serialised it:
    // every member is signed as given (Parsing: "MUST NOT repair").
    let Some(document) = doc
        .payload
        .get("document")
        .and_then(Value::as_object)
        .cloned()
    else {
        return reject_with(
            &doc,
            RejectReason::InternalError {
                reason: "a schema-valid payload carries no `document` object".into(),
            },
        );
    };
    let deps = AttestDeps::from_state(state).await;
    let did = payload.did.to_string();
    match attest(
        &deps,
        auth,
        &did,
        payload.kind,
        document,
        None,
        super::helpers::TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(attested) => {
            let response = json!({
                "did": did,
                "kind": payload.kind,
                "document": attested.document,
                "proofs": attested.proofs,
                "created": chrono::DateTime::<chrono::Utc>::from(attested.created).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            });
            // Through the generated response type, which checks it against
            // the schema on the way out; the document itself is answered as
            // signed, never re-serialised through a type.
            match serde_json::from_value::<spec::Response>(response.clone()) {
                Ok(_) => super::helpers::success_response(&doc, response),
                Err(e) => reject_with(
                    &doc,
                    RejectReason::InternalError {
                        reason: format!("{} response does not match its schema: {e}", doc.type_uri),
                    },
                ),
            }
        }
        Err(refusal) => refuse(&doc, refusal),
    }
}

fn refuse(doc: &TrustTask<Value>, refusal: AttestRefusal) -> TrustTaskOutcome {
    use spec::error_codes as codes;
    let message = refusal.message();
    match refusal {
        AttestRefusal::NotFound => reject_declared(doc, codes::NOT_FOUND, message),
        AttestRefusal::NotKeyRoleIdentity => {
            reject_declared(doc, codes::NOT_KEY_ROLE_IDENTITY, message)
        }
        AttestRefusal::PermissionDenied(reason) => {
            reject_with(doc, RejectReason::PermissionDenied { reason })
        }
        AttestRefusal::NotAttestationArtefact(reason) => reject_declared_with_details(
            doc,
            codes::NOT_ATTESTATION_ARTEFACT,
            message,
            json!({ "reason": reason.as_str() }),
        ),
        AttestRefusal::ProofPresent => reject_declared(doc, codes::PROOF_PRESENT, message),
        AttestRefusal::IssuerMismatch => reject_declared(doc, codes::ISSUER_MISMATCH, message),
        AttestRefusal::NoAttestationKey => reject_declared(doc, codes::NO_ATTESTATION_KEY, message),
        AttestRefusal::KeyUnavailable {
            verification_method,
        } => reject_declared_with_details(
            doc,
            codes::KEY_UNAVAILABLE,
            message,
            json!({ "verificationMethod": verification_method }),
        ),
        AttestRefusal::TaskFailed(reason) => reject_with(
            doc,
            RejectReason::TaskFailed {
                reason,
                details: None,
            },
        ),
    }
}

#[cfg(test)]
#[path = "dids_attest_tests.rs"]
mod tests;
