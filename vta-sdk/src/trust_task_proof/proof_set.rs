//! Reading and verifying the proof block of a document that may carry more
//! than one proof.
//!
//! # Why this exists
//!
//! W3C Data Integrity allows a document to carry several proofs, and the
//! multi-year post-quantum transition is the reason to use it: a credential
//! signed with **both** Ed25519 and ML-DSA-44 can be verified by a classical
//! verifier and a post-quantum one, neither needing to know about the other.
//! A VTC holding several signing keys signs every credential it issues once per
//! key, so its `proof` is a JSON **array**:
//!
//! ```json
//! "proof": [
//!   { "cryptosuite": "eddsa-jcs-2022",   "verificationMethod": "did:…#key-0", … },
//!   { "cryptosuite": "mldsa44-jcs-2024", "verificationMethod": "did:…#key-2", … }
//! ]
//! ```
//!
//! A verifier that reads `proof` as one object refuses every such credential
//! (VTI-44: the vault refused every membership card a multi-key VTC issued).
//! This module is the one implementation every verifier in the workspace uses —
//! it began in `vtc-service` and moved here so the vault, the vetting client
//! and the VTC cannot disagree about what a proof set means.
//!
//! # Acceptance rule
//!
//! `RequireAll`: at least one proof, and **every** proof present must verify.
//! A proof that is present but does not verify — a bad signature, a key the
//! issuer did not authorise for the proof's purpose (VTI-KEY-022), a proof
//! declaring the wrong purpose — is a refusal, not an absence: otherwise
//! anyone could append a proof to a credential and have its failure ignored.
//!
//! One kind of proof is set aside rather than refused: a proof whose
//! `cryptosuite` is outside the verifier's accepted set — one this build does
//! not implement, one VTI does not accept (an RDFC suite), or one the operator
//! has retired ([`retire`](crate::data_integrity_suites::retire)). It is not
//! evaluated (VTI-KEY-102), so it neither counts toward the "at least one" nor
//! refuses the set — that is what lets a hybrid credential carry a suite a
//! classical verifier has never heard of, and what keeps a retired algorithm
//! from vetoing an artefact its other proofs establish (VTI-KEY-013). A
//! verifier that needs a particular suite says so with [`require_suites`], and
//! a set whose required suite is absent is refused. A malformed proof, or an
//! accepted suite whose proof fails, is never skipped.
//!
//! # The rule that is not about cryptography
//!
//! **Every proof that verifies must name the same signer.** A document carrying
//! a valid proof from Alice and a valid proof from Bob is not "verified" in any
//! sense a single answer can express, and a caller handed one `Ok` would
//! reasonably assume one signer. Refusing is the only honest answer, and it also
//! closes the obvious trick: appending a proof from a party the reader trusts
//! more.
//!
//! # Checked before any key is looked up
//!
//! A proof block with more than [`MAX_PROOFS`] proofs is refused by
//! [`proof_set`], and one whose proofs name different signers by
//! [`one_signer`], before anything is resolved.
//!
//! # Verify over what was received
//!
//! [`verify_proof_set`] verifies each proof over the received JSON with the
//! top-level `proof` removed — never over a re-serialised typed struct, which
//! can differ from the signed bytes in ways JCS will notice.

use serde_json::Value as JsonValue;

use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof, crypto_suites::CryptoSuite};

use super::purpose::{ProofPurpose, PurposeBound, PurposeVmResolver};
use crate::data_integrity_suites;

/// The most proofs one document may carry, those that are not evaluated
/// included. A signer makes one per cryptosuite: two for a hybrid signer, five
/// for one that uses every suite VTI knows. The rest is room for suites this
/// build does not know.
pub const MAX_PROOFS: usize = 8;

/// The proofs on `proof_value` that this verifier evaluates, whether it
/// carries one or several.
///
/// A bare object is one proof — the historical shape, and the reason this is
/// not simply `Vec::deserialize`. A proof whose `cryptosuite` is outside the
/// [accepted set](crate::data_integrity_suites::accepted) is left out (see the
/// module docs); if that leaves nothing, the document is refused, because a
/// verifier that can check none of its proofs has no basis to accept it. A
/// malformed proof is refused, naming its index.
pub fn proof_set(proof_value: &JsonValue) -> Result<Vec<DataIntegrityProof>, String> {
    let raw: Vec<&JsonValue> = match proof_value {
        JsonValue::Array(items) if items.len() > MAX_PROOFS => {
            return Err(format!(
                "the document carries {} proofs; at most {MAX_PROOFS} are read",
                items.len()
            ));
        }
        JsonValue::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    if raw.is_empty() {
        return Err(
            "proof block is an empty array; a document with no proof is unsigned, \
                    which is a different thing from one whose proofs did not verify"
                .to_string(),
        );
    }
    if raw.len() > MAX_PROOFS {
        return Err(format!(
            "the document carries {} proofs; at most {MAX_PROOFS} are accepted",
            raw.len()
        ));
    }

    let mut proofs = Vec::with_capacity(raw.len());
    for (i, v) in raw.iter().enumerate() {
        if not_evaluated(v) {
            continue;
        }
        proofs.push(
            serde_json::from_value::<DataIntegrityProof>((*v).clone()).map_err(|e| {
                // The index matters: with several proofs, "did not parse" alone
                // leaves a caller unable to tell which one is malformed.
                format!("proof {i} did not parse as a Data Integrity proof: {e}")
            })?,
        );
    }
    if proofs.is_empty() {
        return Err(
            "no proof uses a cryptosuite this verifier accepts, so none can be checked".to_string(),
        );
    }
    Ok(proofs)
}

/// A Data Integrity proof naming, as a string, a `cryptosuite` outside the
/// accepted set: one this build does not implement, or one it implements but
/// does not [accept now](data_integrity_suites::is_accepted) (VTI-KEY-102).
/// Anything else — including a proof with no suite, or a suite that is not a
/// string — is left for the parser to refuse.
fn not_evaluated(v: &JsonValue) -> bool {
    v.get("type").and_then(JsonValue::as_str) == Some("DataIntegrityProof")
        && v.get("cryptosuite")
            .and_then(JsonValue::as_str)
            .is_some_and(|suite| {
                CryptoSuite::try_from(suite)
                    .map_or(true, |suite| !data_integrity_suites::is_accepted(&suite))
            })
}

/// Local policy: refuse `proofs` unless each of `required` suites is among
/// them. Apply it to the output of [`proof_set`] (or
/// [`VerifiedProofSet::proofs`]) after [`accept_all`], which has already
/// required every one of them to verify.
pub fn require_suites(
    proofs: &[DataIntegrityProof],
    required: &[CryptoSuite],
) -> Result<(), String> {
    match required
        .iter()
        .find(|suite| !proofs.iter().any(|p| p.cryptosuite == **suite))
    {
        None => Ok(()),
        Some(missing) => Err(format!(
            "this verifier requires a {missing} proof, and the document carries none"
        )),
    }
}

/// The signer DID a proof's `verificationMethod` names, before the fragment.
#[must_use]
pub fn proof_signer_did(proof: &DataIntegrityProof) -> &str {
    proof
        .verification_method
        .split('#')
        .next()
        .unwrap_or_default()
}

/// Refuse `proofs` that name more than one signer. Reads the documents only:
/// call it before [`verify_one`]. [`accept_all`] holds the verified outcomes to
/// the same rule.
pub fn one_signer(proofs: &[DataIntegrityProof]) -> Result<(), String> {
    let mut signers = proofs.iter().map(proof_signer_did);
    let first = signers.next();
    if signers.any(|did| Some(did) != first) {
        return Err(
            "proofs name two different issuers; a document signed by more than one party \
             cannot be reported as verified for one of them"
                .to_string(),
        );
    }
    Ok(())
}

/// Why the keys of `did`, named as the maker of proofs on `signed`, could not
/// be **retrieved** now, if they could not
/// ([`is_unretrievable`](super::is_unretrievable)). `None` when they could, and
/// when no proof is `did`'s: then a proof that does not verify is a verdict on
/// it, which a later try will not change.
///
/// Proofs by anyone else are passed over: they say nothing of `did`'s.
pub async fn unretrievable_signer(
    signed: &JsonValue,
    did: &str,
    resolver: &(dyn PurposeVmResolver + '_),
    purpose: ProofPurpose,
) -> Option<String> {
    let proofs = proof_set(signed.get("proof")?).ok()?;
    for proof in proofs.iter().filter(|p| proof_signer_did(p) == did) {
        if let Err(e) = resolver
            .resolve_vm_for_purpose(&proof.verification_method, purpose)
            .await
            && super::is_unretrievable(&e)
        {
            return Some(e.to_string());
        }
    }
    None
}

/// Verify one proof over `doc` for `expected` — the purpose the document is
/// relied on for (VTI-KEY-022): `assertionMethod` for a credential, which is an
/// attestation, and `authentication` for a presentation or a holder binding,
/// which proves control of an identifier.
///
/// The proof must declare that purpose, and its key is resolved for it, so a
/// key its DID document lists only for another purpose — or only for key
/// agreement — cannot make the proof.
///
/// Only the [accepted cryptosuites](crate::data_integrity_suites) verify.
pub async fn verify_one<S>(
    proof: &DataIntegrityProof,
    doc: &S,
    resolver: &(dyn PurposeVmResolver + '_),
    expected: ProofPurpose,
) -> Result<(), String>
where
    S: serde::Serialize + Sync,
{
    check_one(proof, doc, resolver, expected)
        .await
        .map_err(|e| e.detail)
}

/// Why one proof did not verify.
struct OneProofError {
    detail: String,
    /// The signer's key could not be retrieved, so the proof was not checked
    /// ([`is_unretrievable`](super::is_unretrievable)).
    unread: bool,
}

/// [`verify_one`], saying whether the key was there to check the proof with.
async fn check_one<S>(
    proof: &DataIntegrityProof,
    doc: &S,
    resolver: &(dyn PurposeVmResolver + '_),
    expected: ProofPurpose,
) -> Result<(), OneProofError>
where
    S: serde::Serialize + Sync,
{
    let refused = |e: DataIntegrityError| OneProofError {
        unread: super::is_unretrievable(&e),
        detail: e.to_string(),
    };
    let bound = PurposeBound::for_proof(resolver, proof).map_err(refused)?;
    if bound.purpose() != expected {
        return Err(OneProofError {
            detail: format!(
                "proofPurpose is {}, but this document is relied on for {expected}",
                bound.purpose()
            ),
            unread: false,
        });
    }
    proof
        .verify(doc, &bound, crate::data_integrity_suites::verify_options())
        .await
        .map_err(refused)
}

/// Apply the acceptance rule to the outcome of verifying each proof.
///
/// `outcomes` pairs each proof's signer DID with whether it verified. Every
/// proof must have verified, there must be at least one, and they must all
/// name one signer, which is returned.
pub fn accept_all(outcomes: &[(String, Result<(), String>)]) -> Result<String, String> {
    let Some((first, _)) = outcomes.first() else {
        return Err("no proof to verify; a document with no proof is unsigned".to_string());
    };

    // Report every failure, not just the first: with a hybrid credential the
    // interesting information is usually *which* suite failed.
    let reasons: Vec<String> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(i, (_, r))| r.as_ref().err().map(|e| format!("proof {i}: {e}")))
        .collect();
    if !reasons.is_empty() {
        return Err(format!(
            "{} of {} proofs did not verify, and every proof present must — {}",
            reasons.len(),
            outcomes.len(),
            reasons.join("; ")
        ));
    }

    if outcomes.iter().any(|(did, _)| did != first) {
        return Err(
            "proofs verify for two different issuers; a document signed by more than one \
             party cannot be reported as verified for one of them"
                .to_string(),
        );
    }
    Ok(first.clone())
}

/// Why [`verify_proof_set`] refused a document.
///
/// [`Display`](std::fmt::Display) names the rule that failed; the detail
/// strings carry verifier output, which names no key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProofSetError {
    /// The document has no top-level `proof`.
    #[error("document has no proof")]
    Missing,
    /// The document is not a JSON object, so it has no proof to strip.
    #[error("signed document is not a JSON object")]
    NotAnObject,
    /// The proof block is unreadable: an empty array, a malformed proof, or no
    /// proof in a suite this build implements.
    #[error("proof block is unreadable: {0}")]
    Unreadable(String),
    /// A proof did not verify, or the proofs name more than one signer.
    #[error("proof set did not verify: {0}")]
    NotVerified(String),
    /// The signer's keys could not be retrieved (the verifier has no resolver,
    /// or the DID did not resolve), and nothing else is known to be
    /// wrong with the proofs. The document is refused like any other that did
    /// not verify; only a later try may end differently. A proof that fails
    /// with its key at hand is [`Self::NotVerified`], whatever became of the
    /// others.
    #[error("the signer's keys could not be retrieved: {detail}")]
    KeyNotRetrieved {
        /// The DID the proofs name. Nothing proves that it made them.
        signer: String,
        /// Which lookup failed, for the log.
        detail: String,
    },
}

/// A document whose proof set verified under the acceptance rule — only
/// constructable by [`verify_proof_set`].
#[derive(Debug, Clone)]
pub struct VerifiedProofSet {
    signer: String,
    proofs: Vec<DataIntegrityProof>,
}

impl VerifiedProofSet {
    /// The one DID every checked proof was made by. The caller binds it to the
    /// party the document names (a credential's `issuer`, a card's publisher).
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// The proofs that were checked, all of which verified. Proofs in a suite
    /// outside the accepted set are not among them.
    #[must_use]
    pub fn proofs(&self) -> &[DataIntegrityProof] {
        &self.proofs
    }

    /// The signer DID, consuming the set.
    #[must_use]
    pub fn into_signer(self) -> String {
        self.signer
    }
}

/// Verify the proof block of `signed` — one proof object or a proof set —
/// under the acceptance rule in the module docs, every proof bound to
/// `expected` purpose and resolved through `resolver`.
///
/// Each proof is verified over `signed` as received, with its top-level
/// `proof` removed. Returns the one signer every checked proof names; binding
/// that signer to the party the document claims is the caller's job.
pub async fn verify_proof_set(
    signed: &JsonValue,
    expected: ProofPurpose,
    resolver: &(dyn PurposeVmResolver + '_),
) -> Result<VerifiedProofSet, ProofSetError> {
    let map = signed.as_object().ok_or(ProofSetError::NotAnObject)?;
    let proof_value = map.get("proof").ok_or(ProofSetError::Missing)?;
    let proofs = proof_set(proof_value).map_err(ProofSetError::Unreadable)?;
    one_signer(&proofs).map_err(ProofSetError::NotVerified)?;

    let mut unsigned = map.clone();
    unsigned.remove("proof");
    let unsigned = JsonValue::Object(unsigned);

    let mut outcomes = Vec::with_capacity(proofs.len());
    // Whether a proof failed for another reason than that its key was not there.
    let mut wrong = false;
    for proof in &proofs {
        let did = proof_signer_did(proof).to_string();
        let r = check_one(proof, &unsigned, resolver, expected).await;
        wrong |= r.as_ref().is_err_and(|e| !e.unread);
        outcomes.push((did, r.map_err(|e| e.detail)));
    }
    let signer = match (accept_all(&outcomes), outcomes.first()) {
        (Ok(signer), _) => signer,
        (Err(detail), Some((signer, _))) if !wrong => {
            return Err(ProofSetError::KeyNotRetrieved {
                signer: signer.clone(),
                detail,
            });
        }
        (Err(detail), _) => return Err(ProofSetError::NotVerified(detail)),
    };

    // VTI-KEY-222: an attestation artefact must carry a verifying proof under
    // every algorithm its signer publishes for attestation that this build
    // implements, so a proof stripped from a hybrid set is refused.
    if expected == ProofPurpose::AssertionMethod {
        let published = resolver
            .published_key_types(&signer, expected)
            .await
            .map_err(|e| {
                let detail =
                    format!("the signer's published attestation keys could not be read: {e}");
                if super::is_unretrievable(&e) {
                    ProofSetError::KeyNotRetrieved {
                        signer: signer.clone(),
                        detail,
                    }
                } else {
                    ProofSetError::NotVerified(detail)
                }
            })?;
        require_published_algorithms(&proofs, &published).map_err(ProofSetError::NotVerified)?;
    }
    Ok(VerifiedProofSet { signer, proofs })
}

/// VTI-KEY-222 over a verified set: where `published` names more than one
/// algorithm, each one a cryptosuite [accepted now](data_integrity_suites::accepted)
/// signs with must be the algorithm of at least one proof in `proofs` (which
/// [`accept_all`] has already required to verify).
///
/// The accepted set, not the suites this build implements: a proof under a
/// suite VTI does not accept, or one the operator has retired, is not evaluated
/// (VTI-KEY-102), so demanding it would refuse every artefact of a signer
/// publishing that algorithm (VTI-KEY-013).
pub fn require_published_algorithms(
    proofs: &[DataIntegrityProof],
    published: &[affinidi_secrets_resolver::secrets::KeyType],
) -> Result<(), String> {
    if published.len() < 2 {
        return Ok(());
    }
    let accepted = data_integrity_suites::accepted();
    for algorithm in published {
        if !accepted
            .iter()
            .any(|suite| suite.compatible_key_types().contains(algorithm))
        {
            continue;
        }
        let carried = proofs
            .iter()
            .any(|p| p.cryptosuite.compatible_key_types().contains(algorithm));
        if !carried {
            return Err(format!(
                "the signer publishes a {algorithm:?} attestation key and this verifier \
                 accepts a cryptosuite for it, but the document carries no proof under it \
                 (VTI-KEY-222: a proof stripped from a hybrid set is refused)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_task_proof::TrustTaskVmResolver;
    use affinidi_data_integrity::{DataIntegrityError, ResolvedKey, SignOptions};
    use affinidi_secrets_resolver::secrets::Secret;
    use serde_json::json;

    fn a_proof(vm: &str) -> JsonValue {
        json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "created": "2026-01-01T00:00:00Z",
            "verificationMethod": vm,
            "proofPurpose": "assertionMethod",
            "proofValue": "z2V1p3vLnQ8kZ9YbW3xJ5tR7mN4qS6dF8gH1jK2lM3nP",
        })
    }

    /// A single proof object still reads as one proof — the historical shape
    /// must not have to become an array to stay valid.
    #[test]
    fn a_bare_object_is_one_proof() {
        let set = proof_set(&a_proof("did:example:alice#key-0")).expect("parses");
        assert_eq!(set.len(), 1);
    }

    /// The case the old single-object readers could not read at all.
    #[test]
    fn an_array_is_a_proof_set() {
        let set = proof_set(&json!([
            a_proof("did:example:alice#key-0"),
            a_proof("did:example:alice#key-pq"),
        ]))
        .expect("parses");
        assert_eq!(set.len(), 2);
    }

    /// Counted before any member is read: these are no proofs.
    #[test]
    fn a_set_of_too_many_is_refused() {
        let err = proof_set(&json!(vec![0; MAX_PROOFS + 1])).unwrap_err();
        assert!(err.contains("at most 8"), "{err}");
        let most = vec![a_proof("did:example:a#key-0"); MAX_PROOFS];
        assert_eq!(proof_set(&json!(most)).unwrap().len(), MAX_PROOFS);
    }

    /// A malformed proof names its position, because "did not parse" alone
    /// leaves a caller with several proofs unable to tell which.
    #[test]
    fn a_malformed_proof_is_identified_by_index() {
        let err = proof_set(&json!([
            a_proof("did:example:alice#key-0"),
            json!({"type": "nope"})
        ]))
        .expect_err("the second proof is not a Data Integrity proof");
        assert!(err.contains("proof 1"), "unexpected: {err}");
    }

    /// A proof in a suite this build does not implement is set aside, not
    /// refused: the rest of the set is still checked.
    #[test]
    fn an_unsupported_suite_is_skipped() {
        let mut pq = a_proof("did:example:alice#key-pq");
        pq["cryptosuite"] = json!("example-future-2030");
        let set = proof_set(&json!([a_proof("did:example:alice#key-0"), pq])).expect("parses");
        assert_eq!(set.len(), 1);
        assert_eq!(set[0].verification_method, "did:example:alice#key-0");
    }

    /// A set of which this verifier can check nothing is refused.
    #[test]
    fn only_unsupported_suites_is_refused() {
        let mut pq = a_proof("did:example:alice#key-pq");
        pq["cryptosuite"] = json!("example-future-2030");
        let err = proof_set(&pq).expect_err("nothing to check");
        assert!(err.contains("no proof uses a cryptosuite"), "{err}");
    }

    /// A proof with no suite is malformed, not unsupported.
    #[test]
    fn a_proof_with_no_suite_is_not_skipped() {
        let mut p = a_proof("did:example:alice#key-0");
        p.as_object_mut().unwrap().remove("cryptosuite");
        assert!(proof_set(&json!([a_proof("did:example:alice#key-0"), p])).is_err());
    }

    /// Policy may require a suite; its absence refuses the set.
    #[test]
    fn a_required_suite_must_be_present() {
        let set = proof_set(&a_proof("did:example:alice#key-0")).expect("parses");
        require_suites(&set, &[CryptoSuite::EddsaJcs2022]).expect("present");
        let err = require_suites(
            &set,
            &[CryptoSuite::EddsaJcs2022, CryptoSuite::EcdsaJcs2019],
        )
        .expect_err("ecdsa absent");
        assert!(err.contains("ecdsa-jcs-2019"), "{err}");
    }

    /// A signer with a proof per suite is within the limit; one more than the
    /// limit is refused, a suite this build does not know included.
    #[test]
    fn a_set_holds_a_few_proofs() {
        let set = |n: usize| {
            JsonValue::Array(
                (0..n)
                    .map(|i| {
                        let mut p = a_proof(&format!("did:example:alice#key-{i}"));
                        if i > 0 {
                            p["cryptosuite"] = json!("example-future-2030");
                        }
                        p
                    })
                    .collect(),
            )
        };
        proof_set(&set(MAX_PROOFS)).expect("the limit is accepted");
        let err = proof_set(&set(MAX_PROOFS + 1)).expect_err("one more is refused");
        assert!(err.contains("at most 8"), "{err}");
    }

    #[test]
    fn a_set_names_one_signer() {
        let set = |second: &str| {
            proof_set(&json!([
                a_proof("did:example:alice#key-0"),
                a_proof(second)
            ]))
            .unwrap()
        };
        one_signer(&set("did:example:alice#key-1")).expect("two keys of one signer");
        assert!(one_signer(&set("did:example:bob#key-0")).is_err());
    }

    /// An empty array is distinguished from an unsigned document.
    #[test]
    fn an_empty_array_says_what_it_is() {
        let err = proof_set(&json!([])).expect_err("empty");
        assert!(err.contains("unsigned"), "unexpected: {err}");
    }

    /// **A present-but-invalid proof is a refusal.** One good proof beside one
    /// that does not verify is not a verified document: otherwise anyone can
    /// append a proof to a credential and have its failure ignored.
    #[test]
    fn one_failing_proof_refuses_the_set() {
        let did = "did:example:alice".to_string();
        let err = accept_all(&[
            (
                did.clone(),
                Err("key not listed under assertionMethod".into()),
            ),
            (did.clone(), Ok(())),
        ])
        .expect_err("a failing proof refuses the set");
        assert!(err.contains("1 of 2 proofs"), "unexpected: {err}");
        assert!(err.contains("assertionMethod"), "unexpected: {err}");
    }

    /// Every proof verifying is accepted, and names the one signer.
    #[test]
    fn every_proof_verifying_is_accepted() {
        let did = "did:example:alice".to_string();
        let out = accept_all(&[(did.clone(), Ok(())), (did.clone(), Ok(()))]).expect("all verify");
        assert_eq!(out, did);
    }

    /// At least one proof is required.
    #[test]
    fn an_empty_outcome_set_is_refused() {
        assert!(accept_all(&[]).is_err());
    }

    /// When nothing verifies, every reason is reported.
    ///
    /// With a hybrid credential the interesting fact is usually *which* suite
    /// failed, and a first-error-only message hides exactly that.
    #[test]
    fn no_verifying_proof_reports_every_reason() {
        let err = accept_all(&[
            ("did:example:alice".into(), Err("bad signature".into())),
            ("did:example:alice".into(), Err("unsupported suite".into())),
        ])
        .expect_err("nothing verified");
        assert!(err.contains("bad signature"), "unexpected: {err}");
        assert!(err.contains("unsupported suite"), "unexpected: {err}");
    }

    /// **The rule that is not about cryptography.** Two valid proofs from two
    /// different issuers is not a verified document.
    #[test]
    fn proofs_from_two_issuers_are_refused_even_when_both_verify() {
        let err = accept_all(&[
            ("did:example:alice".into(), Ok(())),
            ("did:example:mallory".into(), Ok(())),
        ])
        .expect_err("two issuers cannot be reported as one");
        assert!(err.contains("two different issuers"), "unexpected: {err}");
        assert!(
            !err.contains("mallory"),
            "no identifiers in the refusal: {err}"
        );
    }

    // ─── Real proofs through a real resolver ────────────────────────────

    /// A did:key signer for `seed`, with its one method id.
    fn did_key_signer(seed: u8) -> (String, Secret) {
        let probe = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let mb = probe.get_public_keymultibase().expect("multikey");
        let vm = format!("did:key:{mb}#{mb}");
        (
            vm.clone(),
            Secret::generate_ed25519(Some(&vm), Some(&[seed; 32])),
        )
    }

    async fn signed_proof(secret: &Secret, purpose: &str, doc: &JsonValue) -> DataIntegrityProof {
        DataIntegrityProof::sign(doc, secret, SignOptions::new().with_proof_purpose(purpose))
            .await
            .expect("sign")
    }

    fn doc() -> JsonValue {
        json!({ "type": ["VerifiableCredential"], "credentialSubject": { "id": "did:example:s" } })
    }

    /// did:key's one key is authorised for both purposes, as did:key defines.
    #[tokio::test]
    async fn a_did_key_proof_verifies_for_both_purposes() {
        let (_, secret) = did_key_signer(0x31);
        let resolver = TrustTaskVmResolver::did_key_only();
        for (purpose, expected) in [
            ("assertionMethod", ProofPurpose::AssertionMethod),
            ("authentication", ProofPurpose::Authentication),
        ] {
            let proof = signed_proof(&secret, purpose, &doc()).await;
            verify_one(&proof, &doc(), &resolver, expected)
                .await
                .unwrap_or_else(|e| panic!("{purpose}: {e}"));
        }
    }

    /// A genuine signature for the wrong purpose is refused: a credential is
    /// relied on as an attestation, and an `authentication` proof is not one.
    #[tokio::test]
    async fn a_proof_for_another_purpose_is_refused() {
        let (_, secret) = did_key_signer(0x32);
        let resolver = TrustTaskVmResolver::did_key_only();
        let proof = signed_proof(&secret, "authentication", &doc()).await;
        let err = verify_one(&proof, &doc(), &resolver, ProofPurpose::AssertionMethod)
            .await
            .expect_err("wrong purpose");
        assert!(err.contains("relied on for assertionMethod"), "{err}");

        let proof = signed_proof(&secret, "keyAgreement", &doc()).await;
        assert!(
            verify_one(&proof, &doc(), &resolver, ProofPurpose::AssertionMethod)
                .await
                .is_err()
        );
    }

    /// **The proof-set rule end to end.** A valid proof beside a tampered one
    /// from the same signer is refused.
    #[tokio::test]
    async fn a_proof_set_with_one_invalid_proof_is_refused() {
        let (vm, secret) = did_key_signer(0x34);
        let good = signed_proof(&secret, "assertionMethod", &doc()).await;
        let mut bad = good.clone();
        bad.proof_value = Some(
            signed_proof(&secret, "assertionMethod", &json!({"other": 1}))
                .await
                .proof_value
                .expect("proofValue"),
        );
        let resolver = TrustTaskVmResolver::did_key_only();
        let did = vm.split('#').next().unwrap().to_string();
        let mut outcomes = Vec::new();
        for p in [&good, &bad] {
            outcomes.push((
                did.clone(),
                verify_one(p, &doc(), &resolver, ProofPurpose::AssertionMethod).await,
            ));
        }
        assert!(outcomes[0].1.is_ok(), "{:?}", outcomes[0].1);
        let err = accept_all(&outcomes).expect_err("one invalid proof refuses the set");
        assert!(err.contains("1 of 2 proofs"), "{err}");
    }

    // ─── Accepted cryptosuites ──────────────────────────────────────────

    const VC_V2: &str = "https://www.w3.org/ns/credentials/v2";

    const VC_EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";

    fn credential(issuer: &str) -> JsonValue {
        json!({
            "@context": [VC_V2, VC_EXAMPLES],
            "type": ["VerifiableCredential"],
            "issuer": issuer,
            "credentialSubject": { "id": "did:example:s", "role": "member" },
        })
    }

    async fn proof_in(suite: CryptoSuite, secret: &Secret, doc: &JsonValue) -> DataIntegrityProof {
        DataIntegrityProof::sign(
            doc,
            secret,
            SignOptions::new()
                .with_cryptosuite(suite)
                .with_context(vec![VC_V2.to_string(), VC_EXAMPLES.to_string()])
                .with_proof_purpose("assertionMethod"),
        )
        .await
        .expect("sign")
    }

    /// A valid `eddsa-rdfc-2022` proof — one the library verifies when no
    /// suite is restricted — does not verify here; the same credential with an
    /// `eddsa-jcs-2022` proof does.
    #[tokio::test]
    async fn only_accepted_cryptosuites_verify() {
        let (vm, secret) = did_key_signer(0x36);
        let did = vm.split('#').next().unwrap().to_string();
        let doc = credential(&did);
        let resolver = TrustTaskVmResolver::did_key_only();

        let rdfc = proof_in(CryptoSuite::EddsaRdfc2022, &secret, &doc).await;
        rdfc.verify_with_public_key(
            &doc,
            secret.get_public_bytes(),
            affinidi_data_integrity::VerifyOptions::new(),
        )
        .expect("the proof itself is valid");
        verify_one(&rdfc, &doc, &resolver, ProofPurpose::AssertionMethod)
            .await
            .expect_err("eddsa-rdfc-2022 is not accepted");
        let mut signed = doc.clone();
        signed["proof"] = serde_json::to_value(&rdfc).unwrap();
        verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect_err("eddsa-rdfc-2022 is not accepted in a proof set");

        let jcs = proof_in(CryptoSuite::EddsaJcs2022, &secret, &doc).await;
        verify_one(&jcs, &doc, &resolver, ProofPurpose::AssertionMethod)
            .await
            .expect("eddsa-jcs-2022 verifies");
        signed["proof"] = serde_json::to_value(&jcs).unwrap();
        assert_eq!(
            verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
                .await
                .expect("eddsa-jcs-2022 verifies")
                .signer(),
            did
        );

        // A JCS proof beside an RDFC one: the RDFC proof is outside the
        // accepted set, so it is not evaluated (VTI-KEY-102) and the JCS proof
        // decides.
        signed["proof"] = json!([
            serde_json::to_value(&jcs).unwrap(),
            serde_json::to_value(&rdfc).unwrap()
        ]);
        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("the eddsa-jcs-2022 proof verifies; the rdfc one is set aside");
        assert_eq!(verified.proofs().len(), 1);
        assert_eq!(verified.proofs()[0].cryptosuite, CryptoSuite::EddsaJcs2022);
    }

    // ─── verify_proof_set over a hybrid (Ed25519 + ML-DSA-44) signer ────

    const ISSUER: &str = "did:web:issuer.example";

    /// Resolves a fixed set of verification methods, for any purpose — the
    /// DID document a multi-key issuer would publish, without the network.
    struct FixedKeys(Vec<(String, ResolvedKey)>);

    #[async_trait::async_trait]
    impl PurposeVmResolver for FixedKeys {
        async fn resolve_vm_for_purpose(
            &self,
            vm: &str,
            _purpose: ProofPurpose,
        ) -> Result<ResolvedKey, DataIntegrityError> {
            self.0
                .iter()
                .find(|(id, _)| id == vm)
                .map(|(_, k)| k.clone())
                .ok_or_else(|| DataIntegrityError::Resolver(format!("unknown method {vm}")))
        }

        async fn published_key_types(
            &self,
            did: &str,
            _purpose: ProofPurpose,
        ) -> Result<
            Vec<affinidi_secrets_resolver::secrets::KeyType>,
            affinidi_data_integrity::DataIntegrityError,
        > {
            let mut out = Vec::new();
            for (id, key) in self.0.iter().map(|(id, k)| (id, k)) {
                if id.split('#').next() == Some(did) && !out.contains(&key.key_type) {
                    out.push(key.key_type);
                }
            }
            Ok(out)
        }
    }

    fn key_of(secret: &Secret) -> (String, ResolvedKey) {
        (
            secret.id.clone(),
            ResolvedKey::new(secret.get_key_type(), secret.get_public_bytes().to_vec()),
        )
    }

    /// `#key-0` Ed25519 and `#key-2` ML-DSA-44, both under [`ISSUER`] — the
    /// shape of the field VTC's credentials.
    fn hybrid_keys() -> (Secret, Secret) {
        (
            Secret::generate_ed25519(Some(&format!("{ISSUER}#key-0")), Some(&[0x41; 32])),
            Secret::generate_ml_dsa_44(Some(&format!("{ISSUER}#key-2")), Some(&[0x42; 32])),
        )
    }

    /// Sign `doc` once per key, writing `proof` as the array a multi-key VTC
    /// emits.
    async fn sign_set(mut doc: JsonValue, secrets: &[&Secret], purpose: &str) -> JsonValue {
        let signers: Vec<&dyn affinidi_data_integrity::signer::Signer> = secrets
            .iter()
            .map(|s| *s as &dyn affinidi_data_integrity::signer::Signer)
            .collect();
        let proofs = DataIntegrityProof::sign_multi(
            &doc,
            &signers,
            SignOptions::new().with_proof_purpose(purpose),
        )
        .await
        .expect("sign_multi");
        doc["proof"] = serde_json::to_value(&proofs).unwrap();
        doc
    }

    /// VTI-44: a credential signed by an Ed25519 **and** an ML-DSA-44 key
    /// verifies, and both proofs are checked.
    #[tokio::test]
    async fn vti_44_a_hybrid_proof_set_verifies() {
        let (ed, pq) = hybrid_keys();
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq)]);
        let signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;
        assert!(signed["proof"].is_array());

        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("both proofs verify");
        assert_eq!(verified.signer(), ISSUER);
        assert_eq!(verified.proofs().len(), 2);
        require_suites(
            verified.proofs(),
            &[CryptoSuite::EddsaJcs2022, CryptoSuite::MlDsa44Jcs2024],
        )
        .expect("both suites were checked");
    }

    /// VTI-44: tampering with the document after signing fails every proof,
    /// and tampering with one proof alone still refuses the set.
    #[tokio::test]
    async fn vti_44_one_tampered_proof_refuses_the_set() {
        let (ed, pq) = hybrid_keys();
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq)]);
        let signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;

        // Replace the ML-DSA proof's value with one over another document.
        let other = sign_set(json!({"other": 1}), &[&ed, &pq], "assertionMethod").await;
        let mut tampered = signed.clone();
        tampered["proof"][1]["proofValue"] = other["proof"][1]["proofValue"].clone();
        let err = verify_proof_set(&tampered, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect_err("one bad proof refuses the set");
        assert!(
            matches!(&err, ProofSetError::NotVerified(d) if d.contains("1 of 2 proofs")),
            "{err:?}"
        );

        let mut altered = signed;
        altered["credentialSubject"]["id"] = json!("did:example:mallory");
        assert!(
            verify_proof_set(&altered, ProofPurpose::AssertionMethod, &resolver)
                .await
                .is_err()
        );
    }

    /// A key that cannot be looked up is told apart from a proof that is wrong,
    /// and a wrong proof decides over a lookup that failed beside it.
    #[tokio::test]
    async fn a_key_not_retrieved_is_not_a_wrong_proof() {
        /// [`FixedKeys`], with the host of the methods not listed out of reach.
        struct HostAway(FixedKeys);
        #[async_trait::async_trait]
        impl PurposeVmResolver for HostAway {
            async fn resolve_vm_for_purpose(
                &self,
                vm: &str,
                purpose: ProofPurpose,
            ) -> Result<ResolvedKey, DataIntegrityError> {
                self.0
                    .resolve_vm_for_purpose(vm, purpose)
                    .await
                    .map_err(super::super::unretrievable)
            }
            async fn published_key_types(
                &self,
                _did: &str,
                _purpose: ProofPurpose,
            ) -> Result<Vec<affinidi_secrets_resolver::secrets::KeyType>, DataIntegrityError>
            {
                Err(super::super::unretrievable("the host is away"))
            }
        }
        let (ed, pq) = hybrid_keys();
        let signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;
        let check = |signed: JsonValue, known: Vec<(String, ResolvedKey)>| async move {
            verify_proof_set(
                &signed,
                ProofPurpose::AssertionMethod,
                &HostAway(FixedKeys(known)),
            )
            .await
            .expect_err("refused either way")
        };
        let unread = |e: &ProofSetError| matches!(e, ProofSetError::KeyNotRetrieved { signer, .. } if signer == ISSUER);

        // No key, one of the two keys, and both keys but not the list of them.
        for known in [vec![], vec![key_of(&ed)], vec![key_of(&ed), key_of(&pq)]] {
            let err = check(signed.clone(), known).await;
            assert!(unread(&err), "{err:?}");
        }

        // The key that is there shows the proof to be wrong.
        let mut altered = signed;
        altered["credentialSubject"]["id"] = json!("did:example:mallory");
        let err = check(altered.clone(), vec![key_of(&ed)]).await;
        assert!(matches!(&err, ProofSetError::NotVerified(_)), "{err:?}");
        // Without any key nobody can tell.
        let err = check(altered, vec![]).await;
        assert!(unread(&err), "{err:?}");
    }

    /// VTI-KEY-222: a signer publishing Ed25519 and ML-DSA-44 attestation keys
    /// must prove under both; the classical proof alone, with the ML-DSA
    /// proof stripped, is refused although it verifies.
    #[tokio::test]
    async fn vti_key_222_a_stripped_pq_proof_is_refused() {
        let (ed, pq) = hybrid_keys();
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq)]);
        let mut signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;
        let classical = signed["proof"][0].clone();
        signed["proof"] = json!([classical]);
        let err = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect_err("a proof was stripped from the hybrid set");
        assert!(
            matches!(&err, ProofSetError::NotVerified(d) if d.contains("VTI-KEY-222")),
            "{err:?}"
        );

        // The classical proof stripped instead is refused the same way.
        let mut signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;
        let pq_only = signed["proof"][1].clone();
        signed["proof"] = pq_only;
        assert!(
            verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
                .await
                .is_err()
        );
    }

    /// VTI-KEY-222 binds attestation proofs only. A signer publishing Ed25519
    /// and ML-DSA-65 `authentication` keys — a `hybrid` key-role identity,
    /// whose ML-DSA-65 key signs TSP (VTI-KEY-223) — still has a single
    /// Ed25519 authentication proof on a Trust Task document accepted.
    #[tokio::test]
    async fn an_authentication_proof_is_not_held_to_every_published_algorithm() {
        let ed = Secret::generate_ed25519(Some(&format!("{ISSUER}#key-0")), Some(&[0x43; 32]));
        let pq = Secret::generate_ml_dsa_65(Some(&format!("{ISSUER}#key-3")), Some(&[0x44; 32]));
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq)]);
        let signed = sign_set(doc(), &[&ed], "authentication").await;
        verify_proof_set(&signed, ProofPurpose::Authentication, &resolver)
            .await
            .expect("one Ed25519 authentication proof from a hybrid signer");
    }

    /// VTI-KEY-222 binds only where more than one algorithm is published: a
    /// classical-only signer's single proof is unaffected.
    #[tokio::test]
    async fn vti_key_222_a_single_algorithm_signer_is_unaffected() {
        let (ed, _) = hybrid_keys();
        let resolver = FixedKeys(vec![key_of(&ed)]);
        let signed = sign_set(doc(), &[&ed], "assertionMethod").await;
        verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("one algorithm published, one proof");
    }

    /// The rule over published algorithms, without signatures.
    #[test]
    fn vti_key_222_require_published_algorithms() {
        use affinidi_secrets_resolver::secrets::KeyType;
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.blocking_lock();
        let proof = |suite: &str| -> DataIntegrityProof {
            let mut p = a_proof("did:example:alice#k");
            p["cryptosuite"] = json!(suite);
            serde_json::from_value(p).unwrap()
        };
        let both = [KeyType::Ed25519, KeyType::MlDsa44];
        assert!(require_published_algorithms(&[proof("eddsa-jcs-2022")], &both).is_err());
        assert!(require_published_algorithms(&[proof("mldsa44-jcs-2024")], &both).is_err());
        assert!(
            require_published_algorithms(
                &[proof("eddsa-jcs-2022"), proof("mldsa44-jcs-2024")],
                &both
            )
            .is_ok()
        );
        assert!(
            require_published_algorithms(&[proof("eddsa-jcs-2022")], &[KeyType::Ed25519]).is_ok()
        );
        // ML-DSA-65 and ML-DSA-87 now have accepted suites, so a signer
        // publishing either must prove under it.
        for (key_type, suite) in [
            (KeyType::MlDsa65, "mldsa65-jcs-2024"),
            (KeyType::MlDsa87, "mldsa87-jcs-2024"),
        ] {
            let published = [KeyType::Ed25519, key_type];
            assert!(
                require_published_algorithms(&[proof("eddsa-jcs-2022")], &published).is_err(),
                "{suite}"
            );
            assert!(
                require_published_algorithms(&[proof("eddsa-jcs-2022"), proof(suite)], &published)
                    .is_ok(),
                "{suite}"
            );
            // An ML-DSA-44 proof is not an ML-DSA-65 or -87 one.
            assert!(
                require_published_algorithms(
                    &[proof("eddsa-jcs-2022"), proof("mldsa44-jcs-2024")],
                    &published
                )
                .is_err(),
                "{suite}"
            );
        }
    }

    /// Restores the accepted suites when a test that retired one ends, even
    /// by panicking.
    struct Unretire;

    impl Drop for Unretire {
        fn drop(&mut self) {
            data_integrity_suites::retire(&[]).expect("restore the accepted suites");
        }
    }

    /// VTI-KEY-013 with VTI-KEY-102 and VTI-KEY-222: once `mldsa87-jcs-2024`
    /// is retired, an Ed25519 + ML-DSA-87 signer's set verifies on its
    /// `eddsa-jcs-2022` proof. The retired proof is set aside rather than
    /// evaluated, and it is not demanded; accepted again, it is both.
    #[tokio::test]
    async fn vti_key_013_a_retired_suite_neither_vetoes_nor_is_demanded() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let ed = Secret::generate_ed25519(Some(&format!("{ISSUER}#key-0")), Some(&[0x51; 32]));
        let pq = Secret::generate_ml_dsa_87(Some(&format!("{ISSUER}#key-3")), Some(&[0x52; 32]));
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq)]);
        let signed = sign_set(doc(), &[&ed, &pq], "assertionMethod").await;
        let mut classical_only = signed.clone();
        classical_only["proof"] = json!([signed["proof"][0].clone()]);
        // A broken ML-DSA-87 proof: evaluated, it refuses the set.
        let mut broken = signed.clone();
        broken["proof"][1]["proofValue"] = signed["proof"][0]["proofValue"].clone();

        data_integrity_suites::retire(&["mldsa87-jcs-2024".into()]).expect("retire");
        let _restore = Unretire;
        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("the retired proof is set aside");
        assert_eq!(verified.proofs().len(), 1);
        verify_proof_set(&classical_only, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("a retired suite's proof is not demanded");
        verify_proof_set(&broken, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("a retired proof is not evaluated, so its failure refuses nothing");

        data_integrity_suites::retire(&[]).expect("accept it again");
        assert_eq!(
            verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
                .await
                .expect("both proofs verify")
                .proofs()
                .len(),
            2
        );
        assert!(
            verify_proof_set(&classical_only, ProofPurpose::AssertionMethod, &resolver)
                .await
                .is_err(),
            "accepted again, the ML-DSA-87 proof is required"
        );
        assert!(
            verify_proof_set(&broken, ProofPurpose::AssertionMethod, &resolver)
                .await
                .is_err(),
            "accepted again, the broken proof is evaluated"
        );
    }

    // ─── ML-DSA-65 and ML-DSA-87 ────────────────────────────────────────

    /// An ML-DSA key of `set` (44, 65 or 87) under [`ISSUER`] at `fragment`.
    fn ml_dsa_key(set: u8, fragment: &str, seed: u8) -> Secret {
        let id = format!("{ISSUER}#{fragment}");
        match set {
            44 => Secret::generate_ml_dsa_44(Some(&id), Some(&[seed; 32])),
            65 => Secret::generate_ml_dsa_65(Some(&id), Some(&[seed; 32])),
            87 => Secret::generate_ml_dsa_87(Some(&id), Some(&[seed; 32])),
            _ => unreachable!("not an ML-DSA parameter set: {set}"),
        }
    }

    /// Each new suite: a valid proof verifies under the key that fixes its
    /// suite, a tampered document is refused, and every pairing of the proof
    /// with another suite's name or another algorithm's key is refused.
    #[tokio::test]
    async fn mldsa65_and_mldsa87_jcs_proofs_verify_and_refuse_cross_pairs() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        for (set, suite) in [
            (65u8, CryptoSuite::MlDsa65Jcs2024),
            (87, CryptoSuite::MlDsa87Jcs2024),
        ] {
            let key = ml_dsa_key(set, "key-pq", set);
            let resolver = FixedKeys(vec![key_of(&key)]);
            let signed = sign_set(doc(), &[&key], "assertionMethod").await;
            assert_eq!(signed["proof"][0]["cryptosuite"], suite.to_string());

            let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
                .await
                .unwrap_or_else(|e| panic!("{suite}: {e}"));
            assert_eq!(verified.signer(), ISSUER);
            require_suites(verified.proofs(), &[suite]).expect("checked");

            // Tampered: the document changed after signing.
            let mut tampered = signed.clone();
            tampered["credentialSubject"]["id"] = json!("did:example:mallory");
            assert!(
                verify_proof_set(&tampered, ProofPurpose::AssertionMethod, &resolver)
                    .await
                    .is_err(),
                "{suite}: tampered"
            );

            // Cross suite: the proof renamed to every other accepted suite.
            for other in data_integrity_suites::ACCEPTED_CRYPTOSUITES {
                if *other == suite {
                    continue;
                }
                let mut renamed = signed.clone();
                renamed["proof"][0]["cryptosuite"] = json!(other.to_string());
                assert!(
                    verify_proof_set(&renamed, ProofPurpose::AssertionMethod, &resolver)
                        .await
                        .is_err(),
                    "{suite} renamed {other}"
                );
            }

            // Cross key: the method resolves to a key of another algorithm.
            for wrong in [
                Secret::generate_ed25519(Some(&key.id), Some(&[0x70; 32])),
                ml_dsa_key(44, "key-pq", 0x71),
                ml_dsa_key(if set == 65 { 87 } else { 65 }, "key-pq", 0x72),
            ] {
                let resolver = FixedKeys(vec![key_of(&wrong)]);
                let err = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
                    .await
                    .expect_err("a key of another algorithm");
                assert!(
                    matches!(&err, ProofSetError::NotVerified(_)),
                    "{suite} under {:?}: {err:?}",
                    wrong.get_key_type()
                );
            }
        }
    }

    /// `mldsa65-rdfc-2024` is implemented by the library but not accepted:
    /// alone it leaves nothing to evaluate, and beside an accepted proof it
    /// is set aside (VTI-KEY-102).
    #[tokio::test]
    async fn mldsa65_rdfc_2024_is_not_evaluated() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let ed = Secret::generate_ed25519(Some(&format!("{ISSUER}#key-0")), Some(&[0x73; 32]));
        let pq = ml_dsa_key(65, "key-pq", 0x74);
        let resolver = FixedKeys(vec![key_of(&ed)]);
        let doc = credential(ISSUER);
        let rdfc = proof_in(CryptoSuite::MlDsa65Rdfc2024, &pq, &doc).await;
        rdfc.verify_with_public_key(
            &doc,
            pq.get_public_bytes(),
            affinidi_data_integrity::VerifyOptions::new(),
        )
        .expect("the proof itself is valid");

        let mut signed = doc.clone();
        signed["proof"] = serde_json::to_value(&rdfc).unwrap();
        assert!(matches!(
            verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver).await,
            Err(ProofSetError::Unreadable(_))
        ));

        let jcs = proof_in(CryptoSuite::EddsaJcs2022, &ed, &doc).await;
        signed["proof"] = json!([
            serde_json::to_value(&jcs).unwrap(),
            serde_json::to_value(&rdfc).unwrap()
        ]);
        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("the rdfc proof is set aside");
        assert_eq!(verified.proofs().len(), 1);
    }

    /// A proof set of Ed25519, ML-DSA-65 and ML-DSA-87 from one signer
    /// verifies with every proof checked, and VTI-KEY-222 refuses it with
    /// either post-quantum proof stripped.
    #[tokio::test]
    async fn a_hybrid_ed25519_mldsa65_mldsa87_set_verifies_and_refuses_stripping() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let ed = Secret::generate_ed25519(Some(&format!("{ISSUER}#key-0")), Some(&[0x75; 32]));
        let pq65 = ml_dsa_key(65, "key-65", 0x76);
        let pq87 = ml_dsa_key(87, "key-87", 0x77);
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&pq65), key_of(&pq87)]);
        let signed = sign_set(doc(), &[&ed, &pq65, &pq87], "assertionMethod").await;

        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("every proof verifies");
        assert_eq!(verified.proofs().len(), 3);
        require_suites(
            verified.proofs(),
            &[
                CryptoSuite::EddsaJcs2022,
                CryptoSuite::MlDsa65Jcs2024,
                CryptoSuite::MlDsa87Jcs2024,
            ],
        )
        .expect("all three suites were checked");

        for stripped in [1usize, 2] {
            let mut fewer = signed.clone();
            fewer["proof"].as_array_mut().unwrap().remove(stripped);
            let err = verify_proof_set(&fewer, ProofPurpose::AssertionMethod, &resolver)
                .await
                .expect_err("a post-quantum proof was stripped");
            assert!(
                matches!(&err, ProofSetError::NotVerified(d) if d.contains("VTI-KEY-222")),
                "{err:?}"
            );
        }
    }

    /// A proof from a second party appended to a genuine one is refused, even
    /// though both signatures are real.
    #[tokio::test]
    async fn vti_44_a_proof_from_another_signer_refuses_the_set() {
        let (ed, _) = hybrid_keys();
        let stranger =
            Secret::generate_ed25519(Some("did:web:stranger.example#key-0"), Some(&[0x43; 32]));
        let resolver = FixedKeys(vec![key_of(&ed), key_of(&stranger)]);
        let signed = sign_set(doc(), &[&ed, &stranger], "assertionMethod").await;
        let err = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect_err("two signers");
        assert!(
            matches!(&err, ProofSetError::NotVerified(d) if d.contains("two different issuers")),
            "{err:?}"
        );
    }

    /// A single proof object still verifies through the high-level helper, and
    /// the wrong expected purpose is refused.
    #[tokio::test]
    async fn vti_44_a_single_proof_object_still_verifies() {
        let (vm, secret) = did_key_signer(0x35);
        let mut signed = doc();
        signed["proof"] =
            serde_json::to_value(signed_proof(&secret, "assertionMethod", &doc()).await).unwrap();
        assert!(signed["proof"].is_object());
        let resolver = TrustTaskVmResolver::did_key_only();
        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("verifies");
        assert_eq!(verified.signer(), vm.split('#').next().unwrap());
        assert!(
            verify_proof_set(&signed, ProofPurpose::Authentication, &resolver)
                .await
                .is_err()
        );
    }

    /// No proof, and a non-object document, are refused with their own reason.
    #[tokio::test]
    async fn an_unsigned_document_is_refused() {
        let resolver = TrustTaskVmResolver::did_key_only();
        assert_eq!(
            verify_proof_set(&doc(), ProofPurpose::AssertionMethod, &resolver)
                .await
                .unwrap_err(),
            ProofSetError::Missing
        );
        assert_eq!(
            verify_proof_set(&json!([1]), ProofPurpose::AssertionMethod, &resolver)
                .await
                .unwrap_err(),
            ProofSetError::NotAnObject
        );
    }

    // ─── Proof sets made by vta-signing (VTI-KEY-103, VTI-KEY-222) ──────

    /// `vta-signing`'s Ed25519 and ML-DSA-44 attestation keys under
    /// [`ISSUER`], the `vta-key-roles` template's pair, with the resolver
    /// their DID document would give.
    fn vta_signing_attestation_keys() -> (
        vta_signing::SigningSecret,
        vta_signing::SigningSecret,
        FixedKeys,
    ) {
        use affinidi_secrets_resolver::secrets::KeyType;
        use vta_signing::Signer as _;
        let ed = vta_signing::SigningSecret::ed25519([0x51; 32]);
        let ml = vta_signing::SigningSecret::ml_dsa_from_seed(
            vta_signing::Algorithm::MlDsa44,
            &[0x52; 32],
        )
        .expect("an ML-DSA-44 seed");
        let resolver = FixedKeys(vec![
            (
                format!("{ISSUER}#attest-ed"),
                ResolvedKey::new(KeyType::Ed25519, ed.public_key().as_bytes().to_vec()),
            ),
            (
                format!("{ISSUER}#attest-mldsa"),
                ResolvedKey::new(KeyType::MlDsa44, ml.public_key().as_bytes().to_vec()),
            ),
        ]);
        (ed, ml, resolver)
    }

    fn vta_signing_set(
        ed: &vta_signing::SigningSecret,
        ml: &vta_signing::SigningSecret,
    ) -> JsonValue {
        let ed_vm = format!("{ISSUER}#attest-ed");
        let ml_vm = format!("{ISSUER}#attest-mldsa");
        vta_signing::di::sign_proof_set(
            &[(ed, ed_vm.as_str()), (ml, ml_vm.as_str())],
            &credential(ISSUER),
            "2026-12-15T00:00:00Z",
        )
        .expect("a proof set")
        .document
    }

    /// VTI-KEY-103 with VTI-KEY-222: the proof set `vta-signing` makes with an
    /// Ed25519 and an ML-DSA-44 attestation key verifies here, both suites
    /// checked, for the issuer that publishes both keys.
    #[tokio::test]
    async fn vti_key_103_a_vta_signing_proof_set_verifies_under_vti_key_222() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let (ed, ml, resolver) = vta_signing_attestation_keys();
        let signed = vta_signing_set(&ed, &ml);

        let verified = verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("both proofs verify");
        assert_eq!(verified.signer(), ISSUER);
        require_suites(
            verified.proofs(),
            &[CryptoSuite::EddsaJcs2022, CryptoSuite::MlDsa44Jcs2024],
        )
        .expect("both suites were checked");
    }

    /// VTI-KEY-222: either proof stripped from a `vta-signing` set is refused,
    /// though the proof that remains verifies.
    #[tokio::test]
    async fn vti_key_222_either_proof_stripped_from_a_vta_signing_set_is_refused() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let (ed, ml, resolver) = vta_signing_attestation_keys();
        let signed = vta_signing_set(&ed, &ml);
        for kept in [0, 1] {
            let mut stripped = signed.clone();
            stripped["proof"] = json!([signed["proof"][kept].clone()]);
            let err = verify_proof_set(&stripped, ProofPurpose::AssertionMethod, &resolver)
                .await
                .expect_err("a proof was stripped from the hybrid set");
            assert!(
                matches!(&err, ProofSetError::NotVerified(d) if d.contains("VTI-KEY-222")),
                "kept proof {kept}: {err:?}"
            );
        }
    }

    /// The proofs of a set are independent: the set verifies in either order.
    #[tokio::test]
    async fn vti_key_103_a_vta_signing_set_verifies_in_either_order() {
        let _policy = data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        let (ed, ml, resolver) = vta_signing_attestation_keys();
        let mut signed = vta_signing_set(&ed, &ml);
        signed["proof"]
            .as_array_mut()
            .expect("a proof array")
            .reverse();
        verify_proof_set(&signed, ProofPurpose::AssertionMethod, &resolver)
            .await
            .expect("the reversed set verifies");
    }
}
