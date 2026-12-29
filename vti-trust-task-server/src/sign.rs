//! Signing every answer, refusals included.
//!
//! SPEC §7.3 item 7: where a specification declares no separate requirement
//! for the *response*, the request's applies to it. Every response document —
//! success **and** `trust-task-error` — is signed with `proofPurpose:
//! authentication` (VTI-KEY-106), so a client that refuses unsigned replies can
//! attribute a refusal as well as a result. Signing once, in the spine, is
//! what keeps a handler from forgetting to.

use serde_json::Value;
use vti_common::error::AppError;

use crate::TrustTaskOutcome;

/// Attaches the service's Data-Integrity proof to a response document.
#[async_trait::async_trait]
pub trait ResponseSigner: Send + Sync {
    /// Add a `proof` member to `doc`, made for `authentication`.
    async fn sign_response_document(&self, doc: &mut Value) -> Result<(), AppError>;
}

/// Sign `outcome`'s document with `signer`.
///
/// Left alone: an empty body, a document that already carries a proof, and
/// every document when there is no signer (a service before provisioning has
/// nothing to sign with, and refusing to answer would make it unusable rather
/// than merely unattributable).
///
/// **A service configured to sign that cannot** is a different case. A
/// refusal it cannot sign still goes out unsigned — there is nothing better
/// to say, and a client that requires proofs reads it as unverified. A
/// *success* it cannot sign is withheld and answered with a `500
/// internalError` saying the work is done (SEC-4254 VTI-B160): an unsigned
/// success is a result nobody can attribute to this service, which a client
/// that verifies discards with a message blaming the reply, and one that does
/// not would believe from anyone. The VTA's `sign_response` made the same
/// change for the same reason.
pub async fn sign_response(
    signer: Option<&dyn ResponseSigner>,
    outcome: TrustTaskOutcome,
) -> TrustTaskOutcome {
    if outcome.body.is_empty() {
        return outcome;
    }
    let Some(signer) = signer else {
        return outcome;
    };

    let mut doc: Value = match serde_json::from_slice(&outcome.body) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "success response is not JSON; returning it unsigned");
            return outcome;
        }
    };
    if doc.get("proof").is_some() {
        return outcome;
    }
    let is_success = outcome.status.is_success();
    if let Err(e) = signer.sign_response_document(&mut doc).await {
        if is_success {
            tracing::error!(error = %e, "could not sign a success response; withholding it");
            return cannot_sign();
        }
        tracing::error!(error = %e, "could not sign a refusal; returning it unsigned");
        return outcome;
    }
    match serde_json::to_vec(&doc) {
        Ok(body) => TrustTaskOutcome {
            status: outcome.status,
            body,
        },
        Err(e) => {
            tracing::error!(error = %e, "could not serialise the signed response");
            if is_success { cannot_sign() } else { outcome }
        }
    }
}

/// The answer in place of a success this service could not sign.
///
/// Not retryable: the handler ran, so a retry would repeat a change. The
/// message names no key or cause — those are in this service's log.
fn cannot_sign() -> TrustTaskOutcome {
    let body = serde_json::json!({
        "type": "https://trusttasks.org/spec/trust-task-error/0.5",
        "payload": {
            "code": "internalError",
            "message": "this service completed the request and could not sign its answer. The \
                        work is done — do not retry a change on this error. An unsigned answer \
                        is bytes rather than evidence, so it is withheld rather than sent.",
            "retryable": false,
        },
    });
    TrustTaskOutcome {
        status: axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        body: serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    struct Failing;

    #[async_trait::async_trait]
    impl ResponseSigner for Failing {
        async fn sign_response_document(&self, _doc: &mut Value) -> Result<(), AppError> {
            Err(AppError::Internal("key store unavailable".into()))
        }
    }

    struct Signing;

    #[async_trait::async_trait]
    impl ResponseSigner for Signing {
        async fn sign_response_document(&self, doc: &mut Value) -> Result<(), AppError> {
            doc["proof"] = serde_json::json!({ "proofValue": "z1" });
            Ok(())
        }
    }

    fn outcome(status: StatusCode) -> TrustTaskOutcome {
        TrustTaskOutcome {
            status,
            body: br#"{"type":"x#response","payload":{"ok":true}}"#.to_vec(),
        }
    }

    /// SEC-4254 VTI-B160: a success the signer cannot sign is withheld.
    #[tokio::test]
    async fn an_unsignable_success_is_withheld_as_an_internal_error() {
        let out = sign_response(Some(&Failing), outcome(StatusCode::OK)).await;
        assert_eq!(out.status, StatusCode::INTERNAL_SERVER_ERROR);
        let doc: Value = serde_json::from_slice(&out.body).unwrap();
        assert_eq!(doc["payload"]["code"], "internalError");
        assert_eq!(doc["payload"]["retryable"], false);
        assert!(doc["payload"].get("ok").is_none(), "the result is not sent");
        assert!(!String::from_utf8_lossy(&out.body).contains("key store"));
    }

    /// A refusal it cannot sign still goes out, unsigned: nothing better exists.
    #[tokio::test]
    async fn an_unsignable_refusal_still_goes_out() {
        let out = sign_response(Some(&Failing), outcome(StatusCode::FORBIDDEN)).await;
        assert_eq!(out.status, StatusCode::FORBIDDEN);
        assert!(String::from_utf8_lossy(&out.body).contains("\"ok\":true"));
    }

    /// The ordinary path is unchanged.
    #[tokio::test]
    async fn a_signable_success_is_signed() {
        let out = sign_response(Some(&Signing), outcome(StatusCode::OK)).await;
        assert_eq!(out.status, StatusCode::OK);
        let doc: Value = serde_json::from_slice(&out.body).unwrap();
        assert!(doc.get("proof").is_some());
    }

    /// No signer at all (before provisioning) still answers unsigned.
    #[tokio::test]
    async fn no_signer_answers_unsigned() {
        let out = sign_response(None, outcome(StatusCode::OK)).await;
        assert_eq!(out.status, StatusCode::OK);
    }
}
