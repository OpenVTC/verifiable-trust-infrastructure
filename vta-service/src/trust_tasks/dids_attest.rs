//! `vta/dids/attest/0.2` and `0.1` — sign an attestation artefact as a key-role identity
//! this VTA holds (VTI-VTA-009). The operation is `operations::did_attest`;
//! this module is its wire.
//!
//! 0.2 differs from 0.1 only in two bounds: a `did` of up to 8,192 characters
//! (was 4,096) and a `verificationMethod` of up to 16,384 (was 8,192).

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::vta::dids::attest::{v0_1, v0_2 as spec};

use super::helpers::{parse_payload, reject_declared, reject_declared_with_details, reject_with};
use super::{AppState, TrustTaskOutcome};
use crate::auth::AuthClaims;
use crate::operations::did_attest::{AttestDeps, AttestRefusal, attest};

/// `vta/dids/attest/0.2` and `0.1`: the request is read, and the answer
/// checked, with the version asked for.
pub(super) async fn handle_attest(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // Compared as dispatch does: `…/0.1#request` is 0.1 too.
    let is_0_1 =
        doc.type_uri.for_routing().to_string() == vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1;
    let parsed = if is_0_1 {
        parse_payload::<v0_1::Payload>(&doc).map(|p| (p.did.to_string(), p.kind))
    } else {
        // Both versions name the same kinds. One this build does not know is
        // refused, never signed as another.
        parse_payload::<spec::Payload>(&doc).and_then(|p| {
            match p.kind.to_string().parse::<v0_1::ArtefactKind>() {
                Ok(kind) => Ok((p.did.to_string(), kind)),
                Err(e) => Err(reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: format!("kind: {e}"),
                    },
                )),
            }
        })
    };
    let (did, kind) = match parsed {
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
    match attest(
        &deps,
        auth,
        &did,
        kind,
        document,
        None,
        super::helpers::TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(attested) => {
            let response = json!({
                "did": did,
                "kind": kind,
                "document": attested.document,
                "proofs": attested.proofs,
                "created": crate::clock::rfc3339_secs(attested.created),
            });
            // Through the generated response type, which checks it against
            // the schema on the way out; the document itself is answered as
            // signed, never re-serialised through a type.
            let checked = if is_0_1 {
                serde_json::from_value::<v0_1::Response>(response.clone()).map(drop)
            } else {
                serde_json::from_value::<spec::Response>(response.clone()).map(drop)
            };
            match checked {
                Ok(()) => super::helpers::success_response(&doc, response),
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
        AttestRefusal::PermissionDenied(reason) | AttestRefusal::KeyRefused(reason) => {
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
