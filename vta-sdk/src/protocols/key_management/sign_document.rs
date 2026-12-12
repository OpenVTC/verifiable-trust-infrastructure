//! `keys/sign-document/0.4` (and 0.1 – 0.3) — an `eddsa-jcs-2022` Data
//! Integrity proof over a JSON document (at 0.3, `mldsa87-jcs-2024` for an
//! ML-DSA-87 key; at 0.4, also `mldsa44-jcs-2024` / `mldsa65-jcs-2024` for an
//! ML-DSA-44 / -65 key), made by a VTA-held key that never leaves the VTA, and
//! only as the DID the document names in `issuer` or `controller`.
//!
//! The wire types are the generated ones. The document is carried whole as an
//! open object: the proof covers every member the producer sent, so a producer
//! uses the returned `document` exactly as it is.
//!
//! 0.4's schema admits a base58btc (`z`) and a base64url (`u`) `proofValue`
//! under every suite; which one a suite takes is held in code
//! ([`vta_signing::di::check_proof_value_base`]), and a producer refuses a proof
//! in the other base.

pub use vti_specs::keys::sign_document::v0_4::{
    Payload as SignDocumentPayload, Response as SignDocumentResponse, error_codes,
};
