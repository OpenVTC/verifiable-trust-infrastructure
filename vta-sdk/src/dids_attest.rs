//! The caller's half of `vta/dids/attest/0.1` (VTI-VTA-009, Appendix C.2):
//! building the request and checking what the VTA answers, for a caller that
//! reaches its VTA over a signed Trust Task link of its own rather than a
//! [`VtaClient`](crate::client::VtaClient) session — a VTC's service process
//! (`rooms::community::KeyHolder::ask`), later a witness.
//!
//! # Why a caller checks the answer at all
//!
//! The VTA is the custodian of the identity's `attestation` keys and the caller
//! is the party that publishes what comes back, so the caller is the last one
//! able to notice an answer that is not the artefact it asked for. It is held
//! to four rules before anything is published:
//!
//! 1. the answer echoes the identity and the artefact kind asked for;
//! 2. its `document` is the submitted one with `proof` added and **nothing
//!    else changed** — the VTA adds a proof set to an artefact, it never edits
//!    one;
//! 3. every member of `proof` (one object, or a proof set) is made by a method
//!    the identity's DID document lists under `assertionMethod` — at key
//!    assurance level 2 or 3 exactly its `attestation` keys (VTI-KEY-105,
//!    VTI-KEY-110) — for `assertionMethod`;
//! 4. the set verifies **whole** under the workspace's one proof-set verifier
//!    ([`verify_proof_set`]): every member verifies, all name the identity,
//!    and a member under each algorithm the identity publishes for attestation
//!    is present (VTI-KEY-222), so a proof stripped from a hybrid set is
//!    refused rather than published.
//!
//! What passes is a [`VerifiedAttestation`], constructible only by
//! [`verify_attest_reply`]: code that publishes an attested artefact takes
//! that type, so forgetting the check does not compile.
//!
//! The answer is read as received (never re-serialised from the generated
//! type, which can normalise what it parses): the proofs are verified over
//! that JSON, and the published document is that JSON.

use serde_json::{Map, Value};
#[cfg(feature = "proof-verify")]
use vti_specs::vta::dids::attest::v0_1::Response;
use vti_specs::vta::dids::attest::v0_1::{ArtefactKind, Did, Payload};

#[cfg(feature = "proof-verify")]
use crate::trust_task_proof::{ProofPurpose, PurposeVmResolver, verify_proof_set};

/// The Type URI of the request, from the generated type.
pub const TYPE_URI: &str = <Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// Why an attestation request could not be built, or its answer was refused.
///
/// The detail strings name the rule that failed; they carry verifier output,
/// never a document or key material.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AttestError {
    /// `did` is not a DID the request schema admits.
    #[error("not a DID the request admits: {0}")]
    InvalidDid(String),
    /// The document to attest already carries a `proof`. The VTA makes an
    /// artefact's whole proof set and adds to none
    /// (`vta/dids/attest:proofPresent`).
    #[error("the document already carries a proof; the VTA signs only an unsigned artefact")]
    ProofPresent,
    /// The document's `issuer` is absent or names another DID
    /// (`vta/dids/attest:issuerMismatch`).
    #[error("the document's issuer is not the identity asked to attest it")]
    IssuerMismatch,
    /// The answer does not parse as a `vta/dids/attest/0.1` response.
    #[error("the answer is not a vta/dids/attest/0.1 response: {0}")]
    Malformed(String),
    /// The answer names another identity than the one asked for.
    #[error("the answer names another identity than the one asked to attest")]
    DidMismatch,
    /// The answer names another artefact kind than the one asked for.
    #[error("the answer names another artefact kind than the one asked for")]
    KindMismatch,
    /// The returned document differs from the submitted one other than by
    /// `proof`.
    #[error("the returned document is not the submitted one with a proof added")]
    DocumentAltered,
    /// The returned document carries no `proof`.
    #[error("the returned document carries no proof")]
    ProofMissing,
    /// A member of `proof` is not made by one of the identity's attestation
    /// methods for `assertionMethod`.
    #[error("proof {index} is not made by an attestation method of the identity: {reason}")]
    NotAttestationMethod { index: usize, reason: String },
    /// The proof set does not verify whole (VTI-KEY-222 included).
    #[error("the proof set did not verify: {0}")]
    NotVerified(String),
    /// The answer's `proofs` summary does not describe the document's proofs.
    #[error("the answer's proofs summary does not match the document's proof")]
    SummaryMismatch,
    /// The resolver cannot refresh DID documents
    /// ([`PurposeVmResolver::can_refresh`] is `false`) and the identity is not
    /// a `did:key` / `did:peer`, whose documents never change. Its attestation
    /// methods would be judged against whatever copy the resolver holds, which
    /// may predate a key change (#3368 review L1).
    #[error(
        "the resolver cannot refresh DID documents, so {0}'s attestation methods cannot be judged \
         against its current document"
    )]
    ResolverCannotRefresh(String),
}

/// The `vta/dids/attest/0.1` request payload: attest `document`, an unsigned
/// credential (or, for [`ArtefactKind::StatusList`], a
/// `BitstringStatusListCredential`) whose `issuer` is `did`, as that key-role
/// identity.
///
/// Refuses locally what the VTA would refuse anyway — a document that already
/// carries a `proof`, or whose `issuer` is not `did` — so a caller learns of
/// it without a round trip. Everything else the document must be is the VTA's
/// to decide (its *Conformance* items 3 and 4).
pub fn attest_payload(
    did: &str,
    kind: ArtefactKind,
    document: Map<String, Value>,
) -> Result<Payload, AttestError> {
    let did_value = Did::try_from(did).map_err(|e| AttestError::InvalidDid(e.to_string()))?;
    if document.contains_key("proof") {
        return Err(AttestError::ProofPresent);
    }
    if issuer_of(&document) != Some(did) {
        return Err(AttestError::IssuerMismatch);
    }
    Payload::builder()
        .did(did_value)
        .kind(kind)
        .document(document)
        .try_into()
        .map_err(
            |e: vti_specs::vta::dids::attest::v0_1::error::ConversionError| {
                AttestError::InvalidDid(e.to_string())
            },
        )
}

/// A credential's `issuer`: a DID string, or an object's `id`.
fn issuer_of(document: &Map<String, Value>) -> Option<&str> {
    match document.get("issuer")? {
        Value::String(s) => Some(s.as_str()),
        Value::Object(o) => o.get("id").and_then(Value::as_str),
        _ => None,
    }
}

/// An attested artefact whose answer passed every rule in the module docs —
/// only constructible by [`verify_attest_reply`].
#[cfg(feature = "proof-verify")]
#[derive(Debug, Clone)]
pub struct VerifiedAttestation {
    did: String,
    kind: ArtefactKind,
    document: Map<String, Value>,
    proofs: Vec<affinidi_data_integrity::DataIntegrityProof>,
}

#[cfg(feature = "proof-verify")]
impl VerifiedAttestation {
    /// The identity the artefact is attested as.
    #[must_use]
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The artefact kind.
    #[must_use]
    pub fn kind(&self) -> ArtefactKind {
        self.kind
    }

    /// The signed artefact exactly as the VTA returned it. Publish or deliver
    /// this, unchanged: a verifier accepts the proof set only whole
    /// (VTI-KEY-222).
    #[must_use]
    pub fn document(&self) -> &Map<String, Value> {
        &self.document
    }

    /// The proofs that were verified. A member in a suite this build does not
    /// accept is not among them (it was still required to name an attestation
    /// method of the identity).
    #[must_use]
    pub fn proofs(&self) -> &[affinidi_data_integrity::DataIntegrityProof] {
        &self.proofs
    }

    /// The signed artefact, consuming the verified form.
    #[must_use]
    pub fn into_document(self) -> Map<String, Value> {
        self.document
    }
}

/// Check the VTA's answer to `submitted` — `reply` is the response payload
/// **as received** — against the rules in the module docs, resolving the
/// identity's methods through `resolver` (for a `did:webvh` identity, one that
/// resolves its published document, such as
/// [`TrustTaskVmResolver`](crate::trust_task_proof::TrustTaskVmResolver)).
///
/// The identity's document is asked for fresh before anything is checked
/// ([`PurposeVmResolver::refresh_document`]), so a stale cached copy cannot
/// let a retired attestation key, or a set missing an algorithm the identity
/// now publishes, through. A resolver that caches documents must implement
/// that method (the default refreshes nothing), and a wrapper must forward it
/// and [`PurposeVmResolver::can_refresh`]. A resolver reporting it cannot
/// refresh is refused with [`AttestError::ResolverCannotRefresh`] unless the
/// identity is a `did:key` or `did:peer`, whose documents never change: a
/// resolver that keeps the trait's no-op default would otherwise judge a
/// `did:webvh` / `did:scid` identity against a copy that may be stale. A
/// resolver holding fixed keys for such an identity holds nothing stale, and
/// says so by reporting `true` with a refresh that drops nothing.
///
/// How fresh "fresh" is:
///
/// - **Within the rate limit.** Forced refreshes are limited to one per DID
///   per [`FRESH_RESOLVE_MIN_INTERVAL`](crate::did_refresh::FRESH_RESOLVE_MIN_INTERVAL)
///   (5 s) across the process, shared with the failure-triggered retries. A
///   refresh refused inside that window proceeds, without error, on the
///   cached copy the last refresh fetched: at most about 5 s old. A key change
///   in those seconds is not seen.
/// - **With a remote resolver** (`resolver_url`, the DID cache's network
///   mode), the eviction clears only this process's cache; the remote resolver
///   answers from its own until that entry expires. The guarantee is then only
///   as fresh as the remote copy. A caller that needs it must resolve locally.
#[cfg(feature = "proof-verify")]
pub async fn verify_attest_reply(
    submitted: &Payload,
    reply: &Value,
    resolver: &(dyn PurposeVmResolver + '_),
) -> Result<VerifiedAttestation, AttestError> {
    let did = submitted.did.as_str();

    // The shape, through the generated type; the values below are read from
    // the JSON as received.
    let parsed: Response =
        serde_json::from_value(reply.clone()).map_err(|e| AttestError::Malformed(e.to_string()))?;

    // 1. The identity and the kind are echoed.
    if parsed.did.as_str() != did {
        return Err(AttestError::DidMismatch);
    }
    if parsed.kind != submitted.kind {
        return Err(AttestError::KindMismatch);
    }

    // 2. The document is the submitted one, `proof` added and nothing else.
    let document = reply
        .get("document")
        .and_then(Value::as_object)
        .ok_or_else(|| AttestError::Malformed("`document` is not an object".into()))?;
    let proof = document.get("proof").ok_or(AttestError::ProofMissing)?;
    let mut unsigned = document.clone();
    unsigned.remove("proof");
    if unsigned != submitted.document {
        return Err(AttestError::DocumentAltered);
    }

    // 3. Every member, including one in a suite this build will not evaluate,
    //    is made by an attestation method of the identity, for
    //    `assertionMethod`: the identity's DID document lists it there.
    let members: Vec<&Value> = match proof {
        Value::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    if members.is_empty() {
        return Err(AttestError::ProofMissing);
    }
    let bare_did = crate::did_scid::strip_src(did);

    // Rules 3 and 4 are judged against the identity's current document, never
    // a cached one: a copy from before a key change would accept an
    // attestation key since retired, or publish one algorithm fewer than the
    // identity now does, so VTI-KEY-222 would not be enforced (#3358 review
    // L1). Every spelling of the identity the check resolves (as asked, and as
    // each member names it) is refreshed once; a member naming another DID is
    // refused by rule 3 below and evicts nothing.
    let mut to_refresh: Vec<&str> = vec![did];
    for member in &members {
        if let Some(base) = member
            .get("verificationMethod")
            .and_then(Value::as_str)
            .and_then(|vm| vm.split('#').next())
            && crate::did_scid::strip_src(base) == bare_did
            && !to_refresh.contains(&base)
        {
            to_refresh.push(base);
        }
    }
    // Fail closed (#3368 review L1): a resolver that cannot refresh judges a
    // network-resolved identity against whatever copy it holds. Every identity
    // this task serves is a key-role identity (`did:webvh` / `did:scid`,
    // VTI-KEY-170), so only a self-certifying DID, whose document cannot
    // change, is exempt. A caching resolver outside the workspace that kept
    // the trait's no-op default is the case this refuses.
    if !resolver.can_refresh() && !is_self_certifying(&bare_did) {
        return Err(AttestError::ResolverCannotRefresh(bare_did.to_string()));
    }
    for d in to_refresh {
        resolver.refresh_document(d).await;
    }

    for (index, member) in members.iter().enumerate() {
        let refuse = |reason: &str| AttestError::NotAttestationMethod {
            index,
            reason: reason.to_string(),
        };
        let vm = member
            .get("verificationMethod")
            .and_then(Value::as_str)
            .ok_or_else(|| refuse("it names no verificationMethod"))?;
        let vm_bare = crate::did_scid::strip_src(vm);
        if vm_bare.split('#').next() != Some(bare_did.as_ref()) {
            return Err(refuse(
                "its verificationMethod is not one of the identity's",
            ));
        }
        if member.get("proofPurpose").and_then(Value::as_str)
            != Some(ProofPurpose::AssertionMethod.as_str())
        {
            return Err(refuse("its proofPurpose is not assertionMethod"));
        }
        resolver
            .resolve_vm_for_purpose(vm, ProofPurpose::AssertionMethod)
            .await
            .map_err(|e| refuse(&e.to_string()))?;
    }

    // 4. The set verifies whole, VTI-KEY-222 included, and names the identity.
    let verified = verify_proof_set(
        &Value::Object(document.clone()),
        ProofPurpose::AssertionMethod,
        resolver,
    )
    .await
    .map_err(|e| AttestError::NotVerified(e.to_string()))?;
    if crate::did_scid::strip_src(verified.signer()) != bare_did {
        return Err(AttestError::NotVerified(
            "the proofs are not made by the identity asked to attest".into(),
        ));
    }

    // The summary describes the proofs the document carries, in order.
    let summary = reply
        .get("proofs")
        .and_then(Value::as_array)
        .ok_or(AttestError::SummaryMismatch)?;
    let described = summary.len() == members.len()
        && summary.iter().zip(&members).all(|(s, m)| {
            s.get("verificationMethod") == m.get("verificationMethod")
                && s.get("cryptosuite") == m.get("cryptosuite")
        });
    if !described {
        return Err(AttestError::SummaryMismatch);
    }

    Ok(VerifiedAttestation {
        did: did.to_string(),
        kind: submitted.kind,
        document: document.clone(),
        proofs: verified.proofs().to_vec(),
    })
}

/// A DID whose document is derived from the identifier itself and so never
/// changes: `did:key` and `did:peer`.
#[cfg(feature = "proof-verify")]
fn is_self_certifying(did: &str) -> bool {
    did.starts_with("did:key:") || did.starts_with("did:peer:")
}

#[cfg(all(test, feature = "proof-verify"))]
#[path = "dids_attest_tests.rs"]
mod tests;
