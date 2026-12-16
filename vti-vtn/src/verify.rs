//! Verifying credentials a listed party sends the network.
//!
//! Key resolution goes through [`KeyResolver`], which is told the purpose the proof claims:
//! the key must be authorised for it in the signer's DID document (VTI-KEY-022). Credentials
//! are verified under `assertionMethod`, admin sign-in under `authentication`.
//! [`LocalDidKeyResolver`] resolves `did:key` with no I/O; the service resolves `did:webvh`
//! through the VTA SDK's purpose-checking resolver.
//!
//! The suite policy is the node's, read from `vta_sdk::data_integrity_suites` on every
//! verification, never a list of this crate's own: a proof in a suite outside the accepted
//! set — one VTI does not accept, or one the operator retired with `[crypto]
//! retired_cryptosuites` — is not evaluated (VTI-KEY-013, VTI-KEY-102), at least one proof
//! must be, every evaluated proof must verify, and an attestation must carry a proof under
//! each algorithm its signer publishes for attestation that this node accepts (VTI-KEY-222).
//! The proof block is read by `vta_sdk::trust_task_proof::proof_set` and the published-key
//! rule is `require_published_algorithms`, the same code the VTA and the VTC run.

use std::future::Future;
use std::pin::Pin;

use affinidi_data_integrity::{DataIntegrityProof, ResolvedKey};
use affinidi_secrets_resolver::secrets::KeyType;
use dtg_credentials::{DTGCredential, DTGCredentialType, digests_match};
use serde_json::Value;
use std::time::SystemTime;
use vta_sdk::data_integrity_suites;
use vta_sdk::trust_task_proof::proof_set::{proof_set, require_published_algorithms};

use crate::did_key::did_of_verification_method;
use crate::error::{Result, VtnError};
use crate::vocab::REPUDIATES_V1;

/// The proof purpose a credential's proof must carry.
pub const ASSERTION_METHOD: &str = "assertionMethod";
/// The proof purpose an admin sign-in document's proof must carry.
pub const AUTHENTICATION: &str = "authentication";

pub type KeyFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;

/// What [`KeyResolver::resolve_typed`] yields: the key with the algorithm its DID document
/// declares, or `None` from a resolver that knows only the bytes.
pub type TypedKeyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<ResolvedKey>>> + Send + 'a>>;

/// What [`KeyResolver::published_key_types`] yields: the key algorithms a DID binds to a
/// proof purpose.
pub type PublishedKeysFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<KeyType>>> + Send + 'a>>;

/// Resolves a verification method to its public key bytes, refusing a key the DID document
/// does not authorise for `purpose`.
///
/// Every resolver in this workspace ([`LocalDidKeyResolver`], `resolve::VmKeyResolver`)
/// implements all three methods; the defaults exist only so that adding a method is not a
/// breaking change for a resolver written outside it, and each is stated below.
pub trait KeyResolver: Send + Sync {
    fn resolve<'a>(&'a self, verification_method: &'a str, purpose: &'a str) -> KeyFuture<'a>;

    /// The key with its algorithm, checked for `purpose` as [`resolve`](Self::resolve) checks
    /// it. The algorithm fixes the cryptosuite a proof under the key may use, so a proof naming
    /// another suite is refused before its signature is checked (VTI-KEY-012).
    ///
    /// **Default: `Ok(None)`**, for a resolver written before this method, which knows only a
    /// key's bytes. The algorithm is then not inferred: the proof's cryptosuite is taken as the
    /// claim and its signature is checked under it. That is sound for the accepted suites only
    /// because no two of their key algorithms share a key length (Ed25519 32, P-256 33/65,
    /// ML-DSA-44 1312, -65 1952, -87 2592 bytes), so a key of another algorithm fails the
    /// signature check, but the refusal does not say why. Implement this method.
    fn resolve_typed<'a>(
        &'a self,
        _verification_method: &'a str,
        _purpose: &'a str,
    ) -> TypedKeyFuture<'a> {
        Box::pin(async { Ok(None) })
    }

    /// The algorithms of the keys `did`'s DID document binds to `purpose`, each once
    /// (`vta_sdk::trust_task_proof::PurposeVmResolver::published_key_types`). An attestation
    /// must carry a verifying proof under each of them this node accepts, so a proof stripped
    /// from a signer's hybrid set is refused (VTI-KEY-222).
    ///
    /// **Default: an error**, so a resolver that cannot answer fails closed: every
    /// `assertionMethod` document it is asked to verify is refused, rather than verified with
    /// VTI-KEY-222 silently skipped. Implement this method.
    fn published_key_types<'a>(
        &'a self,
        did: &'a str,
        _purpose: &'a str,
    ) -> PublishedKeysFuture<'a> {
        Box::pin(async move {
            Err(VtnError::Rejected(format!(
                "this key resolver cannot list the attestation keys {did} publishes, so \
                 VTI-KEY-222 cannot be checked and the document is refused"
            )))
        })
    }
}

/// `did:key` only, no I/O. A `did:key`'s key is implicitly authorised for every signing
/// purpose.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalDidKeyResolver;

impl LocalDidKeyResolver {
    fn resolve_local(verification_method: &str) -> Result<ResolvedKey> {
        if !verification_method.starts_with("did:key:") {
            return Err(VtnError::Rejected(format!(
                "cannot resolve {verification_method}: only did:key resolves locally"
            )));
        }
        Ok(affinidi_data_integrity::did_vm::resolve_did_key(
            verification_method,
        )?)
    }
}

impl KeyResolver for LocalDidKeyResolver {
    fn resolve<'a>(&'a self, verification_method: &'a str, _purpose: &'a str) -> KeyFuture<'a> {
        Box::pin(async move { Ok(Self::resolve_local(verification_method)?.public_key_bytes) })
    }

    fn resolve_typed<'a>(
        &'a self,
        verification_method: &'a str,
        _purpose: &'a str,
    ) -> TypedKeyFuture<'a> {
        Box::pin(async move { Self::resolve_local(verification_method).map(Some) })
    }

    /// A `did:key` binds its one key to every signing purpose.
    fn published_key_types<'a>(
        &'a self,
        did: &'a str,
        _purpose: &'a str,
    ) -> PublishedKeysFuture<'a> {
        Box::pin(async move { Ok(vec![Self::resolve_local(did)?.key_type]) })
    }
}

/// Check `proof` was made by a key of `expected_signer` for `purpose`, and resolve that key.
///
/// Where the resolver knows the key's algorithm, the proof's cryptosuite must be one that
/// algorithm signs: the key fixes the suite, and a proof naming another is refused.
async fn signer_key(
    proof: &DataIntegrityProof,
    expected_signer: &str,
    purpose: &str,
    resolver: &dyn KeyResolver,
) -> Result<Vec<u8>> {
    let key = signer_key_typed(proof, expected_signer, purpose, resolver).await?;
    match key {
        Some(key) => {
            if !proof
                .cryptosuite
                .compatible_key_types()
                .contains(&key.key_type)
            {
                return Err(VtnError::Rejected(format!(
                    "proof by {} names cryptosuite {}, which a {:?} key does not sign",
                    proof.verification_method, proof.cryptosuite, key.key_type
                )));
            }
            Ok(key.public_key_bytes)
        }
        None => resolver.resolve(&proof.verification_method, purpose).await,
    }
}

/// The signer and purpose checks of [`signer_key`], then the typed key if the resolver has it.
async fn signer_key_typed(
    proof: &DataIntegrityProof,
    expected_signer: &str,
    purpose: &str,
    resolver: &dyn KeyResolver,
) -> Result<Option<ResolvedKey>> {
    if did_of_verification_method(&proof.verification_method) != expected_signer {
        return Err(VtnError::Rejected(format!(
            "proof by {} is not a key of {expected_signer}",
            proof.verification_method
        )));
    }
    if proof.proof_purpose != purpose {
        return Err(VtnError::Rejected(format!(
            "proof purpose is {}, expected {purpose}",
            proof.proof_purpose
        )));
    }
    resolver
        .resolve_typed(&proof.verification_method, purpose)
        .await
}

/// Split a signed JSON document into its unsigned form and the proofs this node evaluates.
/// `proof` may be one proof or a proof set (an array), as a signer holding a post-quantum key
/// alongside its Ed25519 one produces. A proof in a suite outside the accepted set is left out
/// (VTI-KEY-102), and a document none of whose proofs is evaluated is refused
/// (`vta_sdk::trust_task_proof::proof_set`).
fn split_proofs(document: &Value) -> Result<(Value, Vec<DataIntegrityProof>)> {
    let mut unsigned = document.clone();
    let proof = unsigned
        .as_object_mut()
        .and_then(|o| o.remove("proof"))
        .ok_or_else(|| VtnError::Rejected("document is not signed".into()))?;
    let proofs =
        proof_set(&proof).map_err(|e| VtnError::Rejected(format!("unreadable proof: {e}")))?;
    Ok((unsigned, proofs))
}

/// Every evaluated proof was made by a key of `expected_signer` for `purpose`, and verifies
/// under a suite this node accepts now; an attestation also carries a proof under each
/// algorithm its signer publishes for attestation that this node accepts (VTI-KEY-222).
async fn verify_proofs(
    unsigned: &Value,
    proofs: &[DataIntegrityProof],
    expected_signer: &str,
    purpose: &str,
    resolver: &dyn KeyResolver,
) -> Result<()> {
    for proof in proofs {
        let key = signer_key(proof, expected_signer, purpose, resolver).await?;
        proof.verify_with_public_key(unsigned, &key, data_integrity_suites::verify_options())?;
    }
    if purpose == ASSERTION_METHOD {
        let published = resolver
            .published_key_types(expected_signer, purpose)
            .await?;
        require_published_algorithms(proofs, &published).map_err(VtnError::Rejected)?;
    }
    Ok(())
}

/// Verify a signed JSON document (not a DTG credential): its proof, or every proof in its
/// proof set, was made by `expected_signer` for `purpose`. Used for sign-in and relay
/// documents.
pub async fn verify_document(
    document: &Value,
    expected_signer: &str,
    purpose: &str,
    resolver: &dyn KeyResolver,
) -> Result<()> {
    let (unsigned, proofs) = split_proofs(document)?;
    verify_proofs(&unsigned, &proofs, expected_signer, purpose, resolver).await
}

/// Parse `json`, and check it was signed (one proof, or a proof set) by verification methods
/// of `expected_issuer` for `assertionMethod`, and is within its validity window at `at`. The
/// returned credential is the unsigned claims: its `proof` is not carried.
pub async fn verify_signed_by(
    json: &Value,
    expected_issuer: &str,
    resolver: &dyn KeyResolver,
    at: SystemTime,
) -> Result<DTGCredential> {
    let (unsigned, proofs) = split_proofs(json)?;
    let credential: DTGCredential = serde_json::from_value(unsigned.clone())
        .map_err(|e| VtnError::Rejected(format!("not a DTG credential: {e}")))?;

    if credential.issuer() != expected_issuer {
        return Err(VtnError::Rejected(format!(
            "issued by {}, expected {expected_issuer}",
            credential.issuer()
        )));
    }
    credential.validate()?;
    verify_proofs(
        &unsigned,
        &proofs,
        expected_issuer,
        ASSERTION_METHOD,
        resolver,
    )
    .await?;

    if crate::time::from_dtg(credential.valid_from()) > at {
        return Err(VtnError::Rejected("credential is not yet valid".into()));
    }
    if credential
        .valid_until()
        .is_some_and(|until| crate::time::from_dtg(until) <= at)
    {
        return Err(VtnError::Rejected("credential has expired".into()));
    }
    Ok(credential)
}

/// Verify a membership acknowledgement from `member` against the `offer` it must answer.
pub async fn verify_acknowledgement(
    ack: &Value,
    offer: &DTGCredential,
    member: &str,
    resolver: &dyn KeyResolver,
    at: SystemTime,
) -> Result<DTGCredential> {
    let ack_credential = verify_signed_by(ack, member, resolver, at).await?;
    if ack_credential.subject() != offer.issuer() {
        return Err(VtnError::Rejected(
            "acknowledgement does not name this network".into(),
        ));
    }
    if !ack_credential.acknowledges(offer)? {
        return Err(VtnError::Rejected(
            "acknowledgement does not match the membership offer".into(),
        ));
    }
    Ok(ack_credential)
}

/// What a repudiation refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Repudiated {
    Listing,
    Grant,
}

/// Verify a repudiation VSC from `member`, and say which of `listing` / `grant` it targets.
pub async fn verify_repudiation(
    repudiation: &Value,
    member: &str,
    network: &str,
    listing: &Value,
    grant: Option<&Value>,
    resolver: &dyn KeyResolver,
    at: SystemTime,
) -> Result<Repudiated> {
    let vsc = verify_signed_by(repudiation, member, resolver, at).await?;
    if !matches!(vsc.type_(), DTGCredentialType::Statement)
        || vsc.predicate() != Some(REPUDIATES_V1)
    {
        return Err(VtnError::Rejected(format!(
            "not a {REPUDIATES_V1} statement"
        )));
    }
    if vsc.subject() != network {
        return Err(VtnError::Rejected(
            "repudiation does not name this network".into(),
        ));
    }
    let digest = vsc
        .subject_digest()
        .ok_or_else(|| VtnError::Rejected("repudiation names no credential".into()))?;

    if digests_match(digest, &dtg_credentials::digest_multibase_json(listing)?)? {
        return Ok(Repudiated::Listing);
    }
    if let Some(grant) = grant
        && digests_match(digest, &dtg_credentials::digest_multibase_json(grant)?)?
    {
        return Ok(Repudiated::Grant);
    }
    Err(VtnError::Rejected(
        "repudiation names neither this entry's listing nor its grant".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `did:key` of a fresh Ed25519 key.
    fn a_did_key() -> String {
        let secret = affinidi_secrets_resolver::secrets::Secret::generate_ed25519(None, None);
        format!(
            "did:key:{}",
            secret.get_public_keymultibase().expect("multibase")
        )
    }

    /// The in-tree resolver answers both typed questions, so neither documented default
    /// (the length-only suite check, the fail-closed VTI-KEY-222 refusal) is reached through it.
    #[tokio::test]
    async fn the_local_resolver_answers_with_the_key_type() {
        let did = a_did_key();
        let vm = format!("{did}#{}", did.trim_start_matches("did:key:"));
        let typed = LocalDidKeyResolver
            .resolve_typed(&vm, ASSERTION_METHOD)
            .await
            .expect("resolves");
        assert_eq!(typed.map(|k| k.key_type), Some(KeyType::Ed25519));
        let published = LocalDidKeyResolver
            .published_key_types(&did, ASSERTION_METHOD)
            .await
            .expect("lists");
        assert_eq!(published, vec![KeyType::Ed25519]);
    }

    /// A resolver that implements only `resolve` cannot answer VTI-KEY-222, and fails closed.
    #[tokio::test]
    async fn a_resolver_that_cannot_list_published_keys_refuses() {
        struct BytesOnly;
        impl KeyResolver for BytesOnly {
            fn resolve<'a>(&'a self, _: &'a str, _: &'a str) -> KeyFuture<'a> {
                Box::pin(async { Ok(vec![0; 32]) })
            }
        }
        let err = BytesOnly
            .published_key_types("did:key:z6Mk", ASSERTION_METHOD)
            .await
            .expect_err("the default refuses");
        assert!(err.to_string().contains("VTI-KEY-222"), "{err}");
    }
}
