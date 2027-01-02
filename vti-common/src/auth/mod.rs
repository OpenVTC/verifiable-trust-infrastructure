#[cfg(any(test, feature = "test-support"))]
pub mod authcrypt_test_support;
pub mod backend;
pub mod didcomm;
pub mod extractor;
pub mod handlers;
pub mod issuer_binding;
pub mod jwt;
#[cfg(test)]
mod reply_key_limit_tests;
pub mod session;
pub mod siop;
pub mod step_up;

pub use backend::{
    AttestationOutcome, AudienceBinding, AuthAuditEvent, AuthBackend, AuthError, AuthenticateInput,
    ChallengeInput, RefreshInput, RoleResolution, SessionStore,
};
// Moved down to `vta-sdk` when a client needed the same verifier a service
// does — re-exported so every call site here is unchanged, and so the
// `verificationMethod` resolution subtlety exists exactly once.
pub use didcomm::{AuthcryptError, bind_authcrypt_sender, verify_authcrypt_header};
pub use extractor::{AdminAuth, AuthClaims, AuthState, StepUpAuth, touch_cookie_session_for};
pub use issuer_binding::check_issuer_binding;
pub use siop::{SiopError, VerifiedSiopIdToken, parse_unverified_iss, verify_siop_id_token};
pub use vta_sdk::data_integrity_suites;
pub use vta_sdk::trust_task_proof::TrustTaskVmResolver;
#[allow(deprecated)] // the former name, for callers yet to move.
pub use vta_sdk::trust_task_proof::verify_trust_task_proof_value;
pub use vta_sdk::trust_task_proof::{
    DiProofError, verify_approval_proof, verify_approval_proof_value, verify_approval_proof_with,
    verify_trust_task_issuer, verify_trust_task_proof, verify_trust_task_proof_signer_only,
    verify_trust_task_proof_with, verify_trust_task_reply,
};
pub use vta_sdk::trust_task_proof::{
    ProofPurpose, PurposeBound, PurposeVmResolver, is_approval_document_type, is_unretrievable,
    purpose_for_document_type, required_proof_purpose,
};

/// The refusal a failed Trust Task proof becomes.
///
/// A signer of a method this party does not resolve is refused as that, by
/// name (VTI-KEY-009: `unsupportedDidMethod`). Every other failure renders as
/// one opaque [`AppError::Unauthorized`], so an anonymous caller cannot learn
/// whether a DID resolves or how a signature failed.
///
/// [`AppError::Unauthorized`]: crate::error::AppError::Unauthorized
pub fn proof_refusal(e: DiProofError) -> crate::error::AppError {
    match e {
        DiProofError::UnsupportedDidMethod { method } => {
            crate::error::AppError::UnsupportedDidMethod { method }
        }
        other => crate::error::AppError::Unauthorized(format!("Trust Task {other}")),
    }
}
