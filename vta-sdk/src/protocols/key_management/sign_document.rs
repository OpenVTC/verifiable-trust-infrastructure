//! `keys/sign-document/0.6` (and 0.1 – 0.5) — an `eddsa-jcs-2022` Data
//! Integrity proof over a JSON document (at 0.3, `mldsa87-jcs-2024` for an
//! ML-DSA-87 key; from 0.4, also `mldsa44-jcs-2024` / `mldsa65-jcs-2024` for an
//! ML-DSA-44 / -65 key), made by a VTA-held key that never leaves the VTA, and
//! only as the DID the document names in `issuer` or `controller`. 0.5 extends
//! 0.4 with one change: `signerDid` admits 4,096 characters, not 2,048, so an
//! ML-DSA-65 or -87 key's own `did:key` may be the signer. 0.6 extends 0.5
//! and raises that bound to 8,192 (trust-tasks-tf #1648), the bound the
//! registry sets for every DID member.
//!
//! The wire types are the generated ones. The document is carried whole as an
//! open object: the proof covers every member the producer sent, so a producer
//! uses the returned `document` exactly as it is.
//!
//! 0.4's and 0.5's schemas admit a base58btc (`z`) and a base64url (`u`) `proofValue`
//! under every suite; which one a suite takes is held in code
//! ([`vta_signing::di::check_proof_value_base`]), and a producer refuses a proof
//! in the other base.

pub use vti_specs::keys::sign_document::v0_6::{
    Payload as SignDocumentPayload, Response as SignDocumentResponse, error_codes,
};
