//! Single `eddsa-jcs-2022` Data-Integrity proof verifier for Trust Task
//! documents (P1.4).
//!
//! Every place that verifies a holder's DI proof on a Trust Task and recovers
//! the cryptographically-proven signer DID delegates here. In the **VTA**: the
//! canonical REST authenticate path (`routes/auth.rs::
//! verify_authenticate_proof`, signer unknown a priori) and the did-signed
//! step-up gate (`trust_tasks/step_up.rs::verify_did_signed_gate`, signer
//! checked against the document issuer). In the **VTC**: the same REST
//! authenticate path, and the join-request dispatcher's holder-binding check
//! (`trust_tasks/helpers.rs::verify_trust_task_proof`).
//!
//! It started as one implementation in the VTA that had already drifted into
//! two copies there, then a third when the VTC ported it. It lives in
//! `vti-common` because *both services verify the same holder proof over the
//! same wire shape* — a divergence between them is a divergence in what a
//! signature means, which is not a thing to let happen twice.
//!
//! # Which DIDs may sign
//!
//! Any DID that can name a key. A proof's `verificationMethod` is resolved by
//! [`TrustTaskVmResolver`](super::vm_resolver::TrustTaskVmResolver), which
//! handles `did:key` locally and every other method through the configured DID
//! cache — so `did:webvh:<scid>:example.com:glenn#key-0` signs a Trust Task
//! exactly as a `did:key` does.
//!
//! This used to be `did:key` only, on the reasoning that the mobile holder key
//! is always a `did:key` and it kept proof verification off the network on an
//! unauthenticated route. The first half was never true of the whole surface:
//! every DID this workspace provisions for an integration is a `did:webvh`, so
//! the restriction meant a provisioned integration could not sign a Trust Task
//! at all. The second half is a real cost and is bounded rather than dismissed
//! — see the resolver's own module docs, and
//! [`verify_trust_task_proof`], whose `did:key`-only behaviour is unchanged for
//! callers that want it.

use affinidi_data_integrity::{DataIntegrityError, DataIntegrityProof};

use crate::data_integrity_suites::verify_options;

use super::purpose::{ProofPurpose, PurposeBound};
use super::vm_resolver::TrustTaskVmResolver;
use serde::Serialize;
use serde_json::Value;
use trust_tasks_rs::TrustTask;

/// Why a Trust Task DI-proof verification failed. Callers map these onto their
/// own transport error types (`AppError::Authentication`, `GateError`, …).
#[derive(Debug)]
#[non_exhaustive]
pub enum DiProofError {
    /// The document carries no `proof`.
    NoProof,
    /// The `proof` block is not a Data-Integrity proof.
    NotDataIntegrity,
    /// The proof's `verificationMethod` carries no DID.
    NoDid,
    /// The signer's key could not be retrieved — no resolver is configured
    /// for its DID method, or the DID did not resolve (network, rate limit,
    /// lookup failure) — so the proof was never checked. Distinct from the
    /// proof being wrong, which includes a key the signer's DID document does
    /// not authorise for the proof's purpose: that stays [`Self::VerifyFailed`].
    /// Either way the document is refused. Renders identically to [`Self::VerifyFailed`] on
    /// the wire (see that variant's `Display` arm for why); a caller that
    /// verifies its own outbound reply may branch on this variant directly to
    /// tell "could not retrieve the key" apart from "proof is invalid".
    ResolverFailed(String),
    /// The signature failed to verify (carries the underlying reason).
    VerifyFailed(String),
    /// The proof declares a purpose other than the one this document needs.
    WrongPurpose {
        /// The purpose the document needs.
        expected: &'static str,
    },
    /// The signer's DID is of a method this party does not resolve, so the
    /// proof cannot be checked and the document is refused unprocessed
    /// (VTI-KEY-009). A refusal names the method with the discriminator
    /// `unsupportedDidMethod`; the method is the producer's own identifier's,
    /// so naming it reveals nothing.
    UnsupportedDidMethod {
        /// The method-name component of the signer's DID.
        method: String,
    },
    /// The proof verifies, and it is not by the document's `issuer`: the
    /// document names another one, or none ([`verify_trust_task_issuer`]).
    NotIssuer {
        /// The DID the proof verifies as. For a caller that knows whose
        /// document it expected; the rendered text does not name it.
        signer: String,
    },
    /// The document is a version of an approval task whose proof purpose
    /// this party does not know
    /// ([`super::purpose::UnclassifiedVersion`]), so it is refused rather
    /// than verified under a guessed relationship (VTI-KEY-089, VTI-KEY-234).
    UnclassifiedVersion(String),
}

impl DiProofError {
    /// The underlying verifier detail, for the operator's log only.
    ///
    /// Deliberately not reachable through [`Display`]: that rendering goes on
    /// the wire, and this is exactly what Framework 0.5.0 forbids putting
    /// there. Log it beside the rejection; never return it.
    #[must_use]
    pub fn cause(&self) -> Option<&str> {
        match self {
            Self::ResolverFailed(e) | Self::VerifyFailed(e) | Self::UnclassifiedVersion(e) => {
                Some(e)
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for DiProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoProof => write!(f, "document has no proof"),
            Self::NotDataIntegrity => write!(f, "proof is not a Data Integrity proof"),
            Self::NoDid => write!(f, "proof verificationMethod carries no DID"),
            // Framework 0.5.0, *What a `message` May Not Say*: a `message`
            // MUST NOT reveal "resolver, verifier, or key-status internals",
            // normative for every code rather than for `identityMismatch`
            // alone. This `Display` reaches the wire through
            // `PermissionDenied { reason }`, so interpolating the underlying
            // verifier error published which cryptosuite ran, whether the key
            // resolved, and how it failed — to a party that is, on the
            // unauthenticated routes, not yet anybody.
            //
            // The producer needs to know its proof did not verify and that
            // retrying unchanged will not help. It does not need to know why,
            // and every additional word is an oracle. The cause is available
            // to the operator through [`Self::cause`].
            //
            // `ResolverFailed` renders identically and deliberately: it is
            // the same `DataIntegrityError::Resolver` distinction one layer
            // down, exposed to callers who branch on the variant itself
            // rather than on this text — this text still must not tell an
            // unauthenticated caller whether the difference was "could not
            // reach the resolver" versus "the signature was wrong".
            Self::ResolverFailed(_) | Self::VerifyFailed(_) => {
                write!(f, "proof verification failed")
            }
            Self::WrongPurpose { expected } => {
                write!(f, "proof must be made for `{expected}`")
            }
            Self::UnsupportedDidMethod { method } => write!(
                f,
                "proof verification failed: did:{method} is not a method this party resolves"
            ),
            Self::NotIssuer { .. } => write!(f, "the proof is not by the document's issuer"),
            Self::UnclassifiedVersion(_) => write!(
                f,
                "this version of the approval task is not one this party verifies"
            ),
        }
    }
}

/// Classify a verification failure as a retrieval problem or an actual bad
/// proof — the one place `DataIntegrityError` becomes a `DiProofError`, so
/// every caller of [`verify_trust_task_proof_with`] gets the same answer.
///
/// Only a failure to *retrieve* the key is a resolver failure. The resolver
/// also refuses keys the DID document does not authorise for the proof's
/// purpose, controller mismatches and malformed methods through the same
/// upstream `Resolver` variant; those are verdicts on the proof, and reporting
/// one as "could not retrieve" would tell a caller a forged reply "may be
/// genuine".
fn classify(e: DataIntegrityError) -> DiProofError {
    if let Some(method) = super::vm_resolver::unsupported_method(&e) {
        return DiProofError::UnsupportedDidMethod {
            method: method.to_string(),
        };
    }
    if super::vm_resolver::is_unretrievable(&e) {
        return DiProofError::ResolverFailed(e.to_string());
    }
    DiProofError::VerifyFailed(e.to_string())
}

/// Verify the proof on `doc` **against `did:key` only**, with no network I/O.
///
/// The narrow form, kept for callers whose signer is a `did:key` by
/// construction and who do not want an unauthenticated request to be able to
/// trigger DID resolution. Anything that must accept a provisioned
/// integration's `did:webvh` holder wants
/// [`verify_trust_task_proof_with`] and a configured resolver.
///
/// Typed, so it re-serialises: for a document this process built. A document
/// that arrived over the network goes through [`verify_trust_task_issuer`]
/// (see [`verify_trust_task_proof_with`] for why).
pub async fn verify_trust_task_proof(doc: &TrustTask<Value>) -> Result<String, DiProofError> {
    verify_trust_task_proof_with(doc, &TrustTaskVmResolver::did_key_only()).await
}

/// Verify the `eddsa-jcs-2022` Data-Integrity proof on `doc` and return the
/// proven signer DID — the base DID (before `#`) of the proof's
/// `verificationMethod`.
///
/// The signature is verified over the document with its `proof` block removed
/// (`eddsa-jcs-2022` canonicalises the proofless document via JCS). The
/// returned DID is *proven*, not merely claimed; binding it to an expected
/// identity (session DID, document issuer) is the caller's job — and remains so
/// however the verification method resolved. A proof by
/// `did:webvh:…:someone-else#key-0` verifies perfectly well; that it is not the
/// party you expected is a separate check, and not one this function makes.
///
/// # Only for a document this process built (VTI-45)
///
/// This form verifies a **re-serialisation** of `doc`, not the JSON that was
/// signed. That is exact for a document serialised by this workspace, and
/// wrong for one that arrived over the wire: `trust-tasks-rs` parses
/// `issuedAt`, `expiresAt` and the proof's `created` as `std::time::SystemTime` and
/// writes them back in its own spelling, so a producer that signed
/// `2026-09-25T12:37:33.000Z` (JavaScript's `toISOString()` on every whole
/// second), `+00:00`, a one-digit fraction or a lowercase `z` is refused as
/// "signature invalid". A `null` on a known optional member, an unknown member
/// of the proof and a payload member the type `P` does not keep are lost the
/// same way. Each of those breaks a correctly signed document.
///
/// Every network ingress verifies the received JSON instead, with
/// [`verify_trust_task_issuer`]. This form remains for documents this
/// process produced and checks against itself (its own signing, tests).
///
/// # Generic over the payload
///
/// A proof is taken over the document, and the payload's Rust *shape* is not
/// part of it — `eddsa-jcs-2022` canonicalises whatever serialises. Existing
/// `&TrustTask<Value>` call sites are unaffected — `P` infers to `Value`.
pub async fn verify_trust_task_proof_with<P: Serialize + Clone + Sync>(
    doc: &TrustTask<P>,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let (unsigned, proofs) = split_typed(doc)?;
    verify_core(&unsigned, &proofs, resolver).await
}

/// Verify a Trust Task document as received and as its `issuer`'s: its proof
/// verifies, and the signer is the DID the document names as `issuer`
/// (framework SPEC §4.7). Returns that DID.
///
/// **The verifier to use** for a document that arrived over the network. A
/// proof alone says that somebody signed the document; its `issuer` is only a
/// claim until the two are compared. [`verify_trust_task_proof_signer_only`]
/// leaves that comparison to its caller.
///
/// A document whose `issuer` is absent, or is another DID, is refused as
/// [`DiProofError::NotIssuer`]. A `did:scid`'s `src` is not part of its
/// identity (VTI-KEY-160), so it is not compared. Whether the issuer is the
/// party the caller expected remains the caller's check.
pub async fn verify_trust_task_issuer(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let signer = verify_trust_task_proof_signer_only(received, resolver).await?;
    match received.get("issuer").and_then(Value::as_str) {
        Some(issuer) if crate::did_scid::same_reference(issuer, &signer) => Ok(signer),
        _ => Err(DiProofError::NotIssuer { signer }),
    }
}

/// [`verify_trust_task_issuer`] for the reply to a request this process sent.
///
/// The one difference is a `trust-task-error` that names no `issuer`: its
/// signer is returned. A VTA before 0.43, and a VTC of that time, signed a
/// refusal of a request it could not read without naming itself, and refusing that reply would hide
/// why the request failed. An `issuer` that is present must be the signer, and
/// every other reply must name one. The caller compares the returned DID with
/// the peer it asked.
pub async fn verify_trust_task_reply(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let is_refusal = received
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| t.starts_with("https://trusttasks.org/spec/trust-task-error/"));
    if is_refusal && received.get("issuer").is_none_or(Value::is_null) {
        return verify_trust_task_proof_signer_only(received, resolver).await;
    }
    verify_trust_task_issuer(received, resolver).await
}

/// The former name of [`verify_trust_task_proof_signer_only`].
#[deprecated(
    note = "does not compare the signer with the document's `issuer`: use \
            `verify_trust_task_issuer`, or `verify_trust_task_proof_signer_only` where the \
            caller compares it"
)]
pub async fn verify_trust_task_proof_value(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    verify_trust_task_proof_signer_only(received, resolver).await
}

/// Verify the `eddsa-jcs-2022` Data-Integrity proof on a Trust Task document
/// **as it was received** — `received` parsed straight from the wire bytes —
/// and return the proven signer DID, **without comparing it with the
/// document's `issuer`**.
///
/// Use [`verify_trust_task_issuer`] unless the caller makes that comparison
/// itself, and say so where this is called.
///
/// `serde_json::Value` keeps every string verbatim, so what is canonicalised here is exactly the
/// members the producer signed: only the top-level `proof` member is removed,
/// and the proof itself is read from the received JSON rather than from a typed
/// `trust_tasks_rs::Proof` (which would rewrite `created`).
///
/// Everything else is as [`verify_trust_task_proof_with`]: the same purpose
/// binding (VTI-KEY-022), the same cached-DID refresh-and-retry (VTI-KEY-134),
/// the same error classification and wire text. Binding the signer to the
/// party you expected remains the caller's job.
///
/// The typed document a handler then acts on must be parsed from this same
/// `received`, so that what was verified is what is executed.
///
/// # The proof configuration
///
/// `affinidi-data-integrity` hashes a proof configuration rebuilt from its
/// typed `DataIntegrityProof` (since 0.8.7 every VC Data Integrity §2.1 member:
/// `type`, `cryptosuite`, `created`, `verificationMethod`, `proofPurpose`,
/// `nonce`, `id`, `expires`, `domain`, `challenge`, `previousProof`,
/// `@context`), not the proof object as received. A proof member outside that
/// set, or a `null` on one of its optional members, would be dropped from what
/// is hashed. Such a proof is refused here
/// as [`DiProofError::VerifyFailed`], with the members named in
/// [`DiProofError::cause`]: either the producer signed them, and the signature
/// cannot verify without them, or it did not, and a proof member the signature
/// does not cover is not one this verifier should appear to have checked.
/// Lifting the limitation belongs in `affinidi-data-integrity` (hash the proof
/// configuration as received), not here.
pub async fn verify_trust_task_proof_signer_only(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let (unsigned, proofs) = split_received(received)?;
    verify_core(&unsigned, &proofs, resolver).await
}

/// The proofless document and every proof it carries, from a typed document —
/// by re-serialising it (see [`verify_trust_task_proof_with`]).
fn split_typed<P: Serialize>(
    doc: &TrustTask<P>,
) -> Result<(Value, Vec<DataIntegrityProof>), DiProofError> {
    let proof = doc.proof.as_ref().ok_or(DiProofError::NoProof)?;
    // The framework `ProofOrSet` serialises as the object or the array it was
    // read from, the same shape `split_received` reads.
    let proof = serde_json::to_value(proof).map_err(|_| DiProofError::NotDataIntegrity)?;
    let proofs = parse_proofs(&proof)?;
    let mut unsigned = serde_json::to_value(doc).map_err(|_| DiProofError::NotDataIntegrity)?;
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("proof");
    }
    Ok((unsigned, proofs))
}

/// The proofless document and every proof it carries, from the received JSON
/// — only the top-level `proof` member removed, nothing re-serialised.
fn split_received(received: &Value) -> Result<(Value, Vec<DataIntegrityProof>), DiProofError> {
    let obj = received.as_object().ok_or(DiProofError::NoProof)?;
    let proof = match obj.get("proof") {
        None | Some(Value::Null) => return Err(DiProofError::NoProof),
        Some(proof) => proof,
    };
    let proofs = parse_proofs(proof)?;
    let mut unsigned = obj.clone();
    unsigned.remove("proof");
    Ok((Value::Object(unsigned), proofs))
}

/// A `proof` member's proofs: the one object, or every member of a proof set
/// (framework SPEC §4.7.4). An empty set, or a member that is not a proof
/// object, is malformed — never a document without a proof (§4.7.4 item 1).
fn parse_proofs(proof: &Value) -> Result<Vec<DataIntegrityProof>, DiProofError> {
    match proof {
        Value::Array(members) if members.is_empty() => Err(DiProofError::NotDataIntegrity),
        Value::Array(members) if members.len() > super::proof_set::MAX_PROOFS => {
            Err(DiProofError::VerifyFailed(format!(
                "the proof set has {} members; at most {} are accepted",
                members.len(),
                super::proof_set::MAX_PROOFS
            )))
        }
        Value::Array(members) => members.iter().map(parse_proof).collect(),
        single => Ok(vec![parse_proof(single)?]),
    }
}

/// Parse a proof object, refusing one whose members the verifier would not
/// carry into the proof configuration it hashes (see
/// [`verify_trust_task_proof_signer_only`], *The proof configuration*).
fn parse_proof(proof: &Value) -> Result<DataIntegrityProof, DiProofError> {
    let di: DataIntegrityProof =
        serde_json::from_value(proof.clone()).map_err(|_| DiProofError::NotDataIntegrity)?;
    let carried = serde_json::to_value(&di).map_err(|_| DiProofError::NotDataIntegrity)?;
    if &carried != proof {
        let carried = carried.as_object();
        let mut lost: Vec<&str> = proof
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, v)| carried.and_then(|c| c.get(k.as_str())) != Some(*v))
            .map(|(k, _)| k.as_str())
            .collect();
        lost.sort_unstable();
        return Err(DiProofError::VerifyFailed(format!(
            "the proof carries members the verifier cannot include in the proof \
             configuration it hashes: {}",
            lost.join(", ")
        )));
    }
    Ok(di)
}

/// The one verification both the typed and the received-JSON forms run: every
/// proof the document carries, all or nothing (framework SPEC §4.7.4).
///
/// - Every proof must verify. One that does not — a bad signature, a suite this
///   verifier does not implement, a key its signer did not authorise for the
///   purpose — refuses the document; it is never set aside.
/// - Every proof must name the same signer and declare the same
///   `proofPurpose`: a set is one party's signatures, not a collection.
/// - A signer whose DID declares the `pq` posture (`vta/dids/_shared/0.5`
///   §21) must include a proof under every algorithm it publishes for that
///   relationship ([`require_published_algorithms`]), so a quantum-resistant
///   proof stripped from its set is refused. A `classical` or `hybrid` signer
///   is held to the proofs it sent: a single Ed25519 proof from it is accepted
///   as before.
///
/// Returns the proven signer DID.
async fn verify_core(
    unsigned: &Value,
    proofs: &[DataIntegrityProof],
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let Some(first) = proofs.first() else {
        return Err(DiProofError::NotDataIntegrity);
    };
    // Read off the set before any key of it is resolved.
    if super::proof_set::one_signer(proofs).is_err() {
        return Err(DiProofError::VerifyFailed(
            "the proof set's members name more than one signer".to_string(),
        ));
    }
    let mut signer: Option<String> = None;
    for di in proofs {
        if di.proof_purpose != first.proof_purpose {
            return Err(DiProofError::VerifyFailed(
                "the proof set's members declare different proofPurposes".to_string(),
            ));
        }
        let did = verify_one_proof(unsigned, di, resolver).await?;
        match &signer {
            Some(s) if *s != did => {
                return Err(DiProofError::VerifyFailed(
                    "the proof set's members name more than one signer".to_string(),
                ));
            }
            Some(_) => {}
            None => signer = Some(did),
        }
    }
    let signer = signer.ok_or(DiProofError::NotDataIntegrity)?;

    if resolver.declares_pq(&signer).await.map_err(classify)? {
        let purpose = ProofPurpose::parse(&first.proof_purpose)
            .map_err(|e| DiProofError::VerifyFailed(e.to_string()))?;
        let published =
            super::purpose::PurposeVmResolver::published_key_types(resolver, &signer, purpose)
                .await
                .map_err(classify)?;
        super::proof_set::require_published_algorithms(proofs, &published)
            .map_err(DiProofError::VerifyFailed)?;
    }
    Ok(signer)
}

/// One proof's verification, run for every member of the document's proof.
async fn verify_one_proof(
    unsigned: &Value,
    di: &DataIntegrityProof,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let signer_did = di
        .verification_method
        .split('#')
        .next()
        .unwrap_or_default()
        .to_string();
    if signer_did.is_empty() {
        return Err(DiProofError::NoDid);
    }

    // VTI-KEY-022: the key must be one the signer authorised for the purpose
    // the proof declares, not merely a key its DID document lists.
    let bound = PurposeBound::for_proof(resolver, di).map_err(classify)?;
    if let Err(first) = di.verify(unsigned, &bound, verify_options()).await {
        // Checked against a cached document, a failure may only mean the
        // signer rotated since it was cached — the key id kept, its material
        // replaced. Re-resolve once, fresh, and verify again; fail closed on
        // whatever that says (VTI-KEY-134). A document fetched for this call is
        // not fetched again, and the refresh is rate-limited per DID
        // (`FRESH_RESOLVE_MIN_INTERVAL`), so a stream of bad proofs cannot turn
        // this verifier into a fetch amplifier. The retry stays bound to the
        // proof's purpose.
        if !resolver.refresh_if_cached(&signer_did).await {
            return Err(classify(first));
        }
        di.verify(unsigned, &bound, verify_options())
            .await
            .map_err(classify)?;
    }

    Ok(signer_did)
}

/// The `proofPurpose` of a human approver's own decision — a
/// `task-consent/decision` or a step-up `approve-response` — in the versions
/// that require `assertionMethod` (before `task-consent/decision/0.3` and
/// `auth/step-up/approve-response/0.8`). Later versions are verified under
/// `authentication` (VTI-KEY-089); [`verify_approval_proof_value`] picks the
/// purpose by the document's version
/// ([`super::purpose::required_proof_purpose`]).
pub const APPROVAL_PROOF_PURPOSE: &str = "assertionMethod";

/// The purpose an approval document whose `type` is `type_value` is verified
/// under.
///
/// A version of an approval task ([`super::purpose::is_approval_document_type`])
/// is verified under the purpose its specification names, and a version this
/// build does not know is refused ([`DiProofError::UnclassifiedVersion`]). Any
/// other type a caller holds to the approval verifier keeps
/// [`APPROVAL_PROOF_PURPOSE`], as before the purpose was chosen by version.
fn approval_purpose(type_value: Option<&Value>) -> Result<ProofPurpose, DiProofError> {
    let type_uri = type_value
        .and_then(Value::as_str)
        .and_then(|t| t.parse::<trust_tasks_rs::TypeUri>().ok())
        .ok_or_else(|| {
            DiProofError::VerifyFailed("the approval's `type` is not a Type URI".to_string())
        })?;
    if !super::purpose::is_approval_document_type(&type_uri) {
        return Ok(ProofPurpose::AssertionMethod);
    }
    super::purpose::required_proof_purpose(&type_uri)
        .map_err(|e| DiProofError::UnclassifiedVersion(e.to_string()))
}

/// Refuse a proof not made for `purpose`.
fn require_purpose(di: &DataIntegrityProof, purpose: ProofPurpose) -> Result<(), DiProofError> {
    if ProofPurpose::parse(&di.proof_purpose).ok() != Some(purpose) {
        return Err(DiProofError::WrongPurpose {
            expected: purpose.as_str(),
        });
    }
    Ok(())
}

/// The one approval verification both forms run: the purpose the version
/// names, everything [`verify_core`] checks, and then the approver's method
/// by role (VTI-KEY-101, VTI-KEY-234): from an approver that separates its
/// keys by role, only a method bound to `operational` signs its decision, and
/// a method bound to `authenticator` never does
/// ([`crate::key_assurance::approver::require_approver_method`]).
async fn verify_approval_core(
    unsigned: &Value,
    proofs: &[DataIntegrityProof],
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let purpose = approval_purpose(unsigned.get("type"))?;
    proofs
        .iter()
        .try_for_each(|di| require_purpose(di, purpose))?;
    // The declared purpose is now the one the version names, so the general
    // verifier binds the resolver to exactly that relationship.
    let signer = verify_core(unsigned, proofs, resolver).await?;
    if let Some(document) = resolver
        .signer_document_value(&signer)
        .await
        .map_err(classify)?
    {
        for di in proofs {
            crate::key_assurance::approver::require_approver_method(
                &document,
                &di.verification_method,
            )
            .map_err(|e| DiProofError::VerifyFailed(e.to_string()))?;
        }
    }
    Ok(signer)
}

/// Verify a human approver's decision (`task-consent/decision`, step-up
/// `approve-response`, the sign-in `auth/oob/grant`) and return the proven
/// signer DID.
///
/// Everything [`verify_trust_task_proof_with`] checks, plus:
///
/// - the proof is made for the purpose the document's version names —
///   `assertionMethod` for the versions in
///   [`super::purpose::ASSERTION_METHOD_VERSIONS`], `authentication` for
///   `auth/oob/grant/0.5`, `auth/step-up/approve-response/0.8` and
///   `task-consent/decision/0.3` (VTI-KEY-089) — and a version this build does
///   not know is refused ([`DiProofError::UnclassifiedVersion`]);
/// - from an approver that separates its keys by role (key level 2 or 3), the
///   proof is made by a method bound to `operational`, whatever version
///   (VTI-KEY-234); a method bound to `authenticator` (a passkey) never signs.
///
/// That the key is listed under the relationship the proof names is not a
/// separate check here: it is VTI-KEY-022's purpose binding, which every proof
/// gets — the verification runs through a [`PurposeBound`] resolver fixed to
/// that relationship, including the retry after a DID-cache refresh.
///
/// Not checked here, and the caller's job: binding the signer to the approver
/// the caller expects, the document's recipient, acceptance window and
/// single-use identifier (VTI-KEY-107, which an `authentication` proof without
/// challenge or domain rests on), and refusing a key the caller records as
/// acting for the approver — a starter key, a console signing key, a session
/// key (VTI-KEY-235), which this verifier cannot see.
///
/// Typed, so for a document this process built; a received decision goes
/// through [`verify_approval_proof_value`] (VTI-45).
pub async fn verify_approval_proof_with<P: Serialize + Clone + Sync>(
    doc: &TrustTask<P>,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let (unsigned, proofs) = split_typed(doc)?;
    verify_approval_core(&unsigned, &proofs, resolver).await
}

/// [`verify_approval_proof_with`] over the document **as received** — the form
/// for every network ingress, for the reasons
/// [`verify_trust_task_proof_signer_only`] gives.
pub async fn verify_approval_proof_value(
    received: &Value,
    resolver: &TrustTaskVmResolver,
) -> Result<String, DiProofError> {
    let (unsigned, proofs) = split_received(received)?;
    verify_approval_core(&unsigned, &proofs, resolver).await
}

/// [`verify_approval_proof_with`] against `did:key` only, with no network I/O.
///
/// Typed: for a document this process built.
pub async fn verify_approval_proof(doc: &TrustTask<Value>) -> Result<String, DiProofError> {
    verify_approval_proof_with(doc, &TrustTaskVmResolver::did_key_only()).await
}

#[cfg(test)]
mod approval_tests {
    use super::*;
    use affinidi_data_integrity::SignOptions;
    use affinidi_secrets_resolver::secrets::Secret;
    use serde_json::json;

    /// A `did:peer:2` whose one Ed25519 key is published under `purpose_code`
    /// (`A` = assertionMethod only, `D` = capabilityDelegation only; `V` would
    /// be both authentication and assertionMethod), and its signing secret.
    fn peer(purpose_code: char, seed: u8) -> (String, Secret) {
        let probe = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let mb = probe.get_public_keymultibase().expect("public key");
        let did = format!("did:peer:2.{purpose_code}{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#key-1")), Some(&[seed; 32]));
        (did, secret)
    }

    async fn decision(issuer: &str, secret: &Secret, purpose: &str) -> TrustTask<Value> {
        let mut doc = json!({
            "id": "urn:uuid:decision-1",
            "type": "https://trusttasks.org/spec/task-consent/decision/0.2",
            "issuer": issuer,
            "recipient": "did:web:vta.example",
            "issuedAt": "2026-09-25T10:00:00Z",
            "payload": { "decision": "approve" },
        });
        let proof =
            DataIntegrityProof::sign(&doc, secret, SignOptions::new().with_proof_purpose(purpose))
                .await
                .expect("sign");
        doc["proof"] = serde_json::to_value(proof).unwrap();
        serde_json::from_value(doc).unwrap()
    }

    /// An approver's decision verifies only as an `assertionMethod` proof by a
    /// key the approver lists under `assertionMethod`.
    #[tokio::test]
    async fn an_approval_is_an_assertion_by_an_assertion_key() {
        let (asserting, secret) = peer('A', 3);
        let ok = decision(&asserting, &secret, "assertionMethod").await;
        assert_eq!(verify_approval_proof(&ok).await.unwrap(), asserting);

        // The right key, made for `authentication`.
        let operational = decision(&asserting, &secret, "authentication").await;
        assert!(matches!(
            verify_approval_proof(&operational).await,
            Err(DiProofError::WrongPurpose {
                expected: "assertionMethod"
            })
        ));

        // Declared `assertionMethod`, by a key the DID does not list under
        // `assertionMethod`: refused by the approval verifier and, since
        // VTI-KEY-022 binds every proof to its purpose, by the general one too.
        let (delegating, secret) = peer('D', 4);
        let misfiled = decision(&delegating, &secret, "assertionMethod").await;
        for err in [
            verify_trust_task_proof(&misfiled).await.unwrap_err(),
            verify_approval_proof(&misfiled).await.unwrap_err(),
        ] {
            assert!(
                err.cause().is_some_and(|c| c.contains("assertionMethod")),
                "{err:?}"
            );
        }

        // And the relationship is the one the proof declares: an
        // assertion-only key does not make an `authentication` proof.
        let err = verify_trust_task_proof(&operational).await.unwrap_err();
        assert!(
            err.cause().is_some_and(|c| c.contains("authentication")),
            "{err:?}"
        );
    }
}

#[cfg(test)]
mod proof_set_tests {
    //! A Trust Task `proof` may be a proof set (framework SPEC §4.7.4): every
    //! member is verified, all or nothing, and they are one signer's.
    use super::*;
    use affinidi_data_integrity::SignOptions;
    use affinidi_secrets_resolver::secrets::Secret;
    use serde_json::json;

    /// A `did:key` signer and its secret, from a seed.
    fn signer(seed: u8) -> (String, Secret) {
        let probe = Secret::generate_ed25519(None, Some(&[seed; 32]));
        let mb = probe.get_public_keymultibase().expect("public key");
        let did = format!("did:key:{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&[seed; 32]));
        (did, secret)
    }

    fn unsigned(issuer: &str) -> Value {
        json!({
            "id": "urn:uuid:set-1",
            "type": "https://trusttasks.org/spec/keys/list/0.3",
            "issuer": issuer,
            "recipient": "did:web:vta.example",
            "issuedAt": "2026-12-17T10:00:00Z",
            "payload": {},
        })
    }

    async fn proof(doc: &Value, secret: &Secret, purpose: &str) -> Value {
        let p =
            DataIntegrityProof::sign(doc, secret, SignOptions::new().with_proof_purpose(purpose))
                .await
                .expect("sign");
        serde_json::to_value(p).unwrap()
    }

    fn with_proof(mut doc: Value, proof: Value) -> Value {
        doc["proof"] = proof;
        doc
    }

    fn resolver() -> TrustTaskVmResolver {
        TrustTaskVmResolver::did_key_only()
    }

    /// A valid proof repeated past the limit is refused.
    #[tokio::test]
    async fn a_set_past_the_limit_is_refused() {
        let (did, key) = signer(12);
        let doc = unsigned(&did);
        let one = proof(&doc, &key, "authentication").await;
        let max = super::super::proof_set::MAX_PROOFS;
        let set = |n: usize| with_proof(doc.clone(), Value::Array(vec![one.clone(); n]));
        verify_trust_task_proof_signer_only(&set(max), &resolver())
            .await
            .expect("the limit is accepted");
        assert!(matches!(
            verify_trust_task_proof_signer_only(&set(max + 1), &resolver()).await,
            Err(DiProofError::VerifyFailed(why)) if why.contains("at most")
        ));
    }

    /// One proof object still verifies, as it always has.
    #[tokio::test]
    async fn a_single_proof_still_verifies() {
        let (did, key) = signer(11);
        let doc = unsigned(&did);
        let signed = with_proof(doc.clone(), proof(&doc, &key, "authentication").await);
        assert_eq!(
            verify_trust_task_proof_signer_only(&signed, &resolver())
                .await
                .unwrap(),
            did
        );
    }

    /// A document is its issuer's only when the issuer signed it; a refusal
    /// that names no issuer is its signer's, as a reply.
    #[tokio::test]
    async fn the_signer_is_the_documents_issuer() {
        let (did, key) = signer(15);
        let (other, _) = signer(16);
        let signed = |doc: Value| {
            let key = &key;
            async move {
                let p = proof(&doc, key, "authentication").await;
                with_proof(doc, p)
            }
        };
        let own = signed(unsigned(&did)).await;
        let foreign = signed(unsigned(&other)).await;
        let mut doc = unsigned(&did);
        doc.as_object_mut().unwrap().remove("issuer");
        let unnamed = signed(doc.clone()).await;
        doc["issuer"] = Value::Null;
        let null = signed(doc.clone()).await;
        doc["type"] = json!("https://trusttasks.org/spec/trust-task-error/0.6");
        let refusal = signed(doc.clone()).await;
        doc["issuer"] = json!(other);
        let foreign_refusal = signed(doc).await;

        let r = resolver();
        assert_eq!(verify_trust_task_issuer(&own, &r).await.unwrap(), did);
        assert_eq!(verify_trust_task_reply(&own, &r).await.unwrap(), did);
        assert_eq!(verify_trust_task_reply(&refusal, &r).await.unwrap(), did);
        for doc in [&foreign, &unnamed, &null, &foreign_refusal] {
            // Each proof is good; only the issuer is not its signer.
            assert_eq!(
                verify_trust_task_proof_signer_only(doc, &r).await.unwrap(),
                did
            );
            for answer in [
                verify_trust_task_issuer(doc, &r).await,
                verify_trust_task_reply(doc, &r).await,
            ] {
                assert!(
                    matches!(&answer, Err(DiProofError::NotIssuer { signer }) if *signer == did),
                    "{answer:?}"
                );
            }
        }
        assert!(verify_trust_task_issuer(&refusal, &r).await.is_err());
    }

    /// A set of the same signer's proofs verifies, each over the document
    /// with the whole `proof` member removed.
    #[tokio::test]
    async fn a_set_of_one_signers_proofs_verifies() {
        let (did, key) = signer(12);
        let doc = unsigned(&did);
        let set = json!([
            proof(&doc, &key, "authentication").await,
            proof(&doc, &key, "authentication").await,
        ]);
        let signed = with_proof(doc, set);
        assert_eq!(
            verify_trust_task_proof_signer_only(&signed, &resolver())
                .await
                .unwrap(),
            did
        );
        // The typed form reads the set too.
        let typed: TrustTask<Value> = serde_json::from_value(signed).unwrap();
        assert_eq!(
            verify_trust_task_proof_with(&typed, &resolver())
                .await
                .unwrap(),
            did
        );
    }

    /// All or nothing: one member that does not verify refuses the set.
    #[tokio::test]
    async fn one_bad_member_refuses_the_set() {
        let (did, key) = signer(13);
        let doc = unsigned(&did);
        let good = proof(&doc, &key, "authentication").await;
        let mut bad = proof(&doc, &key, "authentication").await;
        let value = bad["proofValue"].as_str().unwrap().to_string();
        let last = value.chars().last().unwrap();
        bad["proofValue"] = json!(format!(
            "{}{}",
            &value[..value.len() - 1],
            if last == '1' { '2' } else { '1' }
        ));
        let signed = with_proof(doc, json!([good, bad]));
        assert!(matches!(
            verify_trust_task_proof_signer_only(&signed, &resolver()).await,
            Err(DiProofError::VerifyFailed(_))
        ));
    }

    /// A member under a cryptosuite this verifier does not implement refuses
    /// the set rather than being set aside (§4.7.4: unsupported is invalid).
    #[tokio::test]
    async fn an_unsupported_member_refuses_the_set() {
        let (did, key) = signer(14);
        let doc = unsigned(&did);
        let good = proof(&doc, &key, "authentication").await;
        let mut other = good.clone();
        other["cryptosuite"] = json!("made-up-2099");
        let signed = with_proof(doc, json!([good, other]));
        assert!(
            verify_trust_task_proof_signer_only(&signed, &resolver())
                .await
                .is_err()
        );
    }

    /// Two signers' proofs are not one party's set.
    #[tokio::test]
    async fn two_signers_are_refused() {
        let (did, key) = signer(15);
        let (_, other_key) = signer(16);
        let doc = unsigned(&did);
        let set = json!([
            proof(&doc, &key, "authentication").await,
            proof(&doc, &other_key, "authentication").await,
        ]);
        let err = verify_trust_task_proof_signer_only(&with_proof(doc, set), &resolver())
            .await
            .unwrap_err();
        assert!(matches!(err, DiProofError::VerifyFailed(_)), "{err:?}");
    }

    /// Every member declares the same purpose.
    #[tokio::test]
    async fn mixed_purposes_are_refused() {
        let (did, key) = signer(17);
        let doc = unsigned(&did);
        let set = json!([
            proof(&doc, &key, "authentication").await,
            proof(&doc, &key, "assertionMethod").await,
        ]);
        assert!(matches!(
            verify_trust_task_proof_signer_only(&with_proof(doc, set), &resolver()).await,
            Err(DiProofError::VerifyFailed(_))
        ));
    }

    /// An empty set, or a member that is not a proof object, is malformed —
    /// never a document without a proof (§4.7.4 item 1).
    #[tokio::test]
    async fn an_empty_or_malformed_set_is_refused() {
        let (did, _) = signer(18);
        for proof in [json!([]), json!(["not a proof"]), json!([42])] {
            let signed = with_proof(unsigned(&did), proof.clone());
            assert!(
                matches!(
                    verify_trust_task_proof_signer_only(&signed, &resolver()).await,
                    Err(DiProofError::NotDataIntegrity)
                ),
                "{proof}"
            );
        }
    }

    /// An approval set is held to `assertionMethod` member by member.
    #[tokio::test]
    async fn an_approval_set_needs_every_member_for_assertion() {
        let (did, key) = signer(19);
        let doc = unsigned(&did);
        let set = json!([
            proof(&doc, &key, "assertionMethod").await,
            proof(&doc, &key, "authentication").await,
        ]);
        assert!(matches!(
            verify_approval_proof_value(&with_proof(doc, set), &resolver()).await,
            Err(DiProofError::WrongPurpose { .. })
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chokepoint this whole split exists to protect: every inbound call
    /// site that stringifies a `DiProofError` (the ~12 unauthenticated routes
    /// this variant must stay invisible to) does so through `Display`/`.to_string()`
    /// alone. If this ever diverges, every one of those routes starts leaking
    /// which failure mode occurred, one call site at a time — this is the one
    /// place that regression is caught for all of them at once.
    #[test]
    fn resolver_failed_and_verify_failed_render_identically() {
        let resolver_failed = DiProofError::ResolverFailed("some resolver detail".to_string());
        let verify_failed = DiProofError::VerifyFailed("some other detail".to_string());
        assert_eq!(resolver_failed.to_string(), verify_failed.to_string());
        assert_eq!(resolver_failed.to_string(), "proof verification failed");
    }

    /// The operator-facing detail must still be recoverable for both variants
    /// — opacity is a wire-facing property, not an operator one.
    #[test]
    fn cause_surfaces_the_detail_for_both_variants() {
        assert_eq!(
            DiProofError::ResolverFailed("did not resolve".to_string()).cause(),
            Some("did not resolve")
        );
        assert_eq!(
            DiProofError::VerifyFailed("bad signature".to_string()).cause(),
            Some("bad signature")
        );
        assert_eq!(DiProofError::NoProof.cause(), None);
    }

    /// A `did:webvh` verification method against a resolver configured for
    /// `did:key` only fails at resolution — no network, no signature check
    /// ever runs — and that failure must classify as `ResolverFailed`, not
    /// `VerifyFailed`. Mirrors the "no resolver configured" case that a
    /// `did:webvh`-only TEE VTA's own reply hits in production (FTL-29595).
    #[tokio::test]
    async fn a_resolver_failure_classifies_as_resolver_failed() {
        let doc: TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:11111111-1111-4111-8111-111111111111",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": "did:webvh:QmScid:example.com:glenn",
            "recipient": "did:key:z6MkVta",
            "payload": {},
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofPurpose": "assertionMethod",
                "verificationMethod": "did:webvh:QmScid:example.com:glenn#key-0",
                "created": "2026-08-29T00:00:00Z",
                "proofValue": "z2aBcD"
            }
        }))
        .expect("a well-formed Trust Task");

        let err = verify_trust_task_proof_with(&doc, &TrustTaskVmResolver::did_key_only())
            .await
            .expect_err("did:key-only cannot resolve a did:webvh key");
        assert!(
            matches!(err, DiProofError::ResolverFailed(_)),
            "expected ResolverFailed, got {err:?}"
        );
    }

    /// VTI-KEY-009: a signer of a method this party does not resolve is
    /// refused as that, naming the method — whatever resolver is configured,
    /// and before any is asked — never as a lookup that happened to fail.
    #[tokio::test]
    async fn vti_key_009_a_signer_of_an_unresolved_method_is_refused_by_name() {
        let doc: TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:11111111-1111-4111-8111-111111111112",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": "did:example:123",
            "recipient": "did:key:z6MkVta",
            "payload": {},
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofPurpose": "assertionMethod",
                "verificationMethod": "did:example:123#key-0",
                "created": "2026-08-29T00:00:00Z",
                "proofValue": "z2aBcD"
            }
        }))
        .expect("a well-formed Trust Task");

        let err = verify_trust_task_proof_with(&doc, &TrustTaskVmResolver::did_key_only())
            .await
            .expect_err("did:example is not resolved here");
        match &err {
            DiProofError::UnsupportedDidMethod { method } => assert_eq!(method, "example"),
            other => panic!("expected UnsupportedDidMethod, got {other:?}"),
        }
        assert!(err.to_string().contains("did:example"), "{err}");
    }

    /// The resolver refuses keys the signer's DID document does not authorise
    /// for the proof's purpose through the same upstream `Resolver` variant
    /// it uses for a failed lookup. That refusal is a verdict on the proof:
    /// classifying it as a retrieval failure would tell the caller a forged
    /// reply "may be genuine".
    #[test]
    fn an_authorisation_refusal_is_an_invalid_proof_not_a_retrieval_failure() {
        for refusal in [
            "verificationMethod is not listed under assertionMethod in its DID document",
            "verificationMethod's controller is not the DID that names it",
            "a did:key X25519 key is authorised for keyAgreement only",
        ] {
            let err = classify(DataIntegrityError::Resolver(refusal.to_string()));
            assert!(
                matches!(err, DiProofError::VerifyFailed(_)),
                "`{refusal}` must stay an invalid proof, got {err:?}"
            );
        }
    }

    /// End to end: a `did:key` proof whose method is not the key's own
    /// (the fragment does not repeat the key id) is refused by the resolver,
    /// and that refusal is an invalid proof.
    #[tokio::test]
    async fn a_did_key_method_mismatch_classifies_as_verify_failed() {
        let doc: TrustTask<Value> = serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:22222222-2222-4222-8222-222222222222",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "recipient": "did:key:z6MkVta",
            "payload": {},
            "proof": {
                "type": "DataIntegrityProof",
                "cryptosuite": "eddsa-jcs-2022",
                "proofPurpose": "assertionMethod",
                "verificationMethod":
                    "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#not-the-key",
                "created": "2026-08-29T00:00:00Z",
                "proofValue": "z2aBcD"
            }
        }))
        .expect("a well-formed Trust Task");

        let err = verify_trust_task_proof_with(&doc, &TrustTaskVmResolver::did_key_only())
            .await
            .expect_err("the method is not the did:key's own key");
        assert!(
            matches!(err, DiProofError::VerifyFailed(_)),
            "expected VerifyFailed, got {err:?}"
        );
    }

    #[cfg(feature = "client")] // signs with `trust_task_sign`, which `client` brings
    /// The same resolver failure, reached through the identical production
    /// path as the case above, but this time the proof carries a real
    /// `did:key` signature that simply does not verify — classified as
    /// `VerifyFailed`, and — the actual regression this pair guards — renders
    /// the same wire text as the resolver failure above.
    #[tokio::test]
    async fn an_actual_bad_signature_classifies_as_verify_failed_with_identical_wire_text() {
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let did = format!(
            "did:key:{}",
            crate::did_key::ed25519_multibase_pubkey(&sk.verifying_key().to_bytes())
        );
        let mut seed_secret = vec![0x80, 0x26];
        seed_secret.extend_from_slice(&[7u8; 32]);
        let secret_mb = multibase::encode(multibase::Base::Base58Btc, &seed_secret);

        let signed = crate::trust_task_sign::build_signed(
            "https://trusttasks.org/spec/vta/contexts/create/1.0",
            serde_json::json!({}),
            &did,
            &secret_mb,
            "did:key:z6MkVta",
        )
        .await
        .expect("build a validly-signed document");
        let mut doc: TrustTask<Value> = serde_json::from_str(&signed).expect("signed doc parses");

        // Corrupt the signature so it no longer verifies. A single-character
        // flip keeps the multibase string decodable (same length, same
        // alphabet), so this exercises "signature does not verify" rather
        // than "proof is malformed" — the failure this split must not
        // reclassify as a resolver problem.
        let proof = doc
            .proof
            .as_mut()
            .and_then(|p| p.iter_mut().next())
            .expect("document is signed");
        let last = proof.proof_value.pop().expect("non-empty proofValue");
        proof.proof_value.push(if last == '1' { '2' } else { '1' });

        let err = verify_trust_task_proof_with(&doc, &TrustTaskVmResolver::did_key_only())
            .await
            .expect_err("a corrupted signature must not verify");
        assert!(
            matches!(err, DiProofError::VerifyFailed(_)),
            "expected VerifyFailed, got {err:?}"
        );

        // The invariant that matters: whichever of the two failed, the wire
        // text is the same one an unauthenticated caller would have seen for
        // the resolver failure above.
        assert_eq!(err.to_string(), "proof verification failed");
    }

    /// A Trust Task proof in `eddsa-rdfc-2022` does not verify, though the
    /// signature is valid; the same document with an `eddsa-jcs-2022` proof
    /// does.
    #[tokio::test]
    async fn only_accepted_cryptosuites_verify() {
        use affinidi_data_integrity::{SignOptions, VerifyOptions, crypto_suites::CryptoSuite};
        use affinidi_secrets_resolver::secrets::Secret;

        const VC_V2: &str = "https://www.w3.org/ns/credentials/v2";

        const VC_EXAMPLES: &str = "https://www.w3.org/ns/credentials/examples/v2";
        let probe = Secret::generate_ed25519(None, Some(&[0x37; 32]));
        let mb = probe.get_public_keymultibase().expect("multibase");
        let did = format!("did:key:{mb}");
        let secret = Secret::generate_ed25519(Some(&format!("{did}#{mb}")), Some(&[0x37; 32]));

        let doc = serde_json::json!({
            "@context": [VC_V2, VC_EXAMPLES],
            "id": "urn:uuid:44444444-4444-4444-8444-444444444444",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": did,
            "recipient": "did:key:z6MkVta",
            "issuedAt": "2026-10-11T00:00:00Z",
            "payload": { "label": "demo" },
        });
        let resolver = TrustTaskVmResolver::did_key_only();
        for (suite, accepted) in [
            (CryptoSuite::EddsaRdfc2022, false),
            (CryptoSuite::EddsaJcs2022, true),
        ] {
            let proof = DataIntegrityProof::sign(
                &doc,
                &secret,
                SignOptions::new()
                    .with_cryptosuite(suite)
                    .with_context(vec![VC_V2.to_string(), VC_EXAMPLES.to_string()]),
            )
            .await
            .expect("sign");
            proof
                .verify_with_public_key(&doc, secret.get_public_bytes(), VerifyOptions::new())
                .expect("the proof itself is valid");
            let mut signed = doc.clone();
            signed["proof"] = serde_json::to_value(&proof).expect("proof serialises");
            let result = verify_trust_task_proof_signer_only(&signed, &resolver).await;
            if accepted {
                assert_eq!(result.unwrap_or_else(|e| panic!("{suite}: {e:?}")), did);
            } else {
                assert!(
                    matches!(result, Err(DiProofError::VerifyFailed(_))),
                    "{suite}: {result:?}"
                );
            }
        }
    }

    /// A P-256 `did:key` holder (`did:key:zDn…`) signs a Trust Task with
    /// `ecdsa-jcs-2019`, and the shared verifier accepts it with no network:
    /// the suite follows the key, and nothing on this path names Ed25519
    /// (#1988).
    #[tokio::test]
    async fn a_p256_did_key_holder_signs_a_trust_task() {
        use affinidi_data_integrity::{SignOptions, crypto_suites::CryptoSuite};
        use affinidi_secrets_resolver::secrets::Secret;

        let mut secret = Secret::generate_p256(None, None).expect("generate P-256");
        let mb = secret.get_public_keymultibase().expect("multibase");
        let did = format!("did:key:{mb}");
        secret.id = format!("{did}#{mb}");

        let mut doc = serde_json::json!({
            "id": "urn:uuid:33333333-3333-4333-8333-333333333333",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": did,
            "recipient": "did:key:z6MkVta",
            "issuedAt": "2026-10-11T00:00:00Z",
            "payload": {},
        });
        let proof = DataIntegrityProof::sign(&doc, &secret, SignOptions::new())
            .await
            .expect("sign");
        assert_eq!(proof.cryptosuite, CryptoSuite::EcdsaJcs2019);
        doc["proof"] = serde_json::to_value(&proof).expect("proof serialises");

        let signer =
            verify_trust_task_proof_signer_only(&doc, &TrustTaskVmResolver::did_key_only())
                .await
                .expect("a P-256 did:key proof verifies");
        assert_eq!(signer, did);

        doc["payload"] = serde_json::json!({ "tampered": true });
        let err = verify_trust_task_proof_signer_only(&doc, &TrustTaskVmResolver::did_key_only())
            .await
            .expect_err("a changed document must not verify");
        assert!(matches!(err, DiProofError::VerifyFailed(_)), "{err:?}");
    }

    /// An ML-DSA-65 or ML-DSA-87 `did:key` signs a Trust Task under the suite
    /// its key decides (`mldsa65-jcs-2024`, `mldsa87-jcs-2024`), and the
    /// receive pipeline's verifier accepts it; a changed document, or the
    /// proof relabelled with another parameter set's suite, is refused.
    #[tokio::test]
    async fn ml_dsa_65_and_87_did_key_holders_sign_a_trust_task() {
        use affinidi_data_integrity::{SignOptions, crypto_suites::CryptoSuite};
        use affinidi_secrets_resolver::secrets::Secret;

        let _policy = crate::data_integrity_suites::TEST_SUITE_POLICY.lock().await;
        for (mut secret, suite, other) in [
            (
                Secret::generate_ml_dsa_65(None, Some(&[0x65; 32])),
                CryptoSuite::MlDsa65Jcs2024,
                "mldsa87-jcs-2024",
            ),
            (
                Secret::generate_ml_dsa_87(None, Some(&[0x87; 32])),
                CryptoSuite::MlDsa87Jcs2024,
                "mldsa65-jcs-2024",
            ),
        ] {
            // did:key:u…#vm, the did:key form for ML-DSA
            // (w3c-ccg/did-key-spec#78).
            let mb = secret.get_public_multikey().expect("multikey");
            let did = format!("did:key:{mb}");
            secret.id = format!("{did}#vm");
            let mut doc = serde_json::json!({
                "id": "urn:uuid:55555555-5555-4555-8555-555555555555",
                "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
                "issuer": did,
                "recipient": "did:key:z6MkVta",
                "issuedAt": "2026-12-11T00:00:00Z",
                "payload": {},
            });
            let proof = DataIntegrityProof::sign(&doc, &secret, SignOptions::new())
                .await
                .expect("sign");
            assert_eq!(proof.cryptosuite, suite);
            doc["proof"] = serde_json::to_value(&proof).expect("proof serialises");
            let resolver = TrustTaskVmResolver::did_key_only();
            assert_eq!(
                verify_trust_task_proof_signer_only(&doc, &resolver)
                    .await
                    .unwrap_or_else(|e| panic!("{suite}: {e:?}")),
                did
            );

            let mut relabelled = doc.clone();
            relabelled["proof"]["cryptosuite"] = serde_json::json!(other);
            assert!(
                verify_trust_task_proof_signer_only(&relabelled, &resolver)
                    .await
                    .is_err(),
                "{suite} relabelled {other}"
            );

            doc["payload"] = serde_json::json!({ "tampered": true });
            assert!(
                matches!(
                    verify_trust_task_proof_signer_only(&doc, &resolver).await,
                    Err(DiProofError::VerifyFailed(_))
                ),
                "{suite}: tampered"
            );
        }
    }
}
