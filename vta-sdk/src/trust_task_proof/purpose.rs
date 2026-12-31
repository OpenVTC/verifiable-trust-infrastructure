//! A proof's key must be authorised for the purpose the proof declares.
//!
//! **VTI-KEY-022**: a verifier MUST check that the key used is authorised for
//! the purpose the material is relied on for, and MUST refuse where it is not.
//! For a W3C Data Integrity proof that purpose is its `proofPurpose`, and the
//! authorisation is the DID document's verification relationship of the same
//! name (Controlled Identifiers v1.0 §3.3, *Retrieve Verification Method*,
//! steps 10 and 11; restated for Trust Task documents by the framework's
//! "Proof Purpose and Verification Relationship").
//!
//! # Why this is not left to the upstream resolver trait
//!
//! `affinidi_data_integrity::VerificationMethodResolver::resolve_vm` receives
//! only the method URI. A resolver behind it cannot know what the proof claims
//! to be for, so every resolver here used to accept any key the DID document
//! listed — including one published for key agreement, or authorised only to
//! authenticate — as a key that could make any assertion. [`PurposeVmResolver`]
//! carries the purpose, and [`PurposeBound`] hands the upstream `verify` a
//! resolver fixed to one proof's purpose.
//!
//! # What is checked
//!
//! [`authorised_method`] requires, of the resolved document:
//!
//! 1. its `id` is the DID the method URI names;
//! 2. the relationship `proofPurpose` names lists the method — by absolute DID
//!    URL, by `#fragment` relative to the document id, or embedded;
//! 3. the method's `controller` is that DID;
//! 4. the document does not mark the method as ended: it has no `revoked`,
//!    whatever time that states, and no `expires` that has passed.
//!
//! Rule 4 is judged now, never by the proof's `created`, which whoever holds
//! the key writes (VTI-KEY-135). A verifier with evidence of the issuance time
//! that the signer cannot backdate (VTI-KEY-131) needs a check of its own: no
//! caller has such evidence, and until its form is specified VTI-KEY-133
//! refuses everything under a key revoked for compromise.
//!
//! `keyAgreement` is never a signing purpose; [`ProofPurpose::parse`] refuses
//! it along with any unknown value. `did:key` has implicit relationships: its
//! one verification method — `did:key:<id>#<id>`, or `did:key:<id>#vm` for an
//! ML-DSA / SLH-DSA key (w3c-ccg/did-key-spec#78) — is authorised for all four
//! signing purposes.
//!
//! Refusals name the rule that failed, never the document, a DID or key
//! material — they reach logs.

use affinidi_data_integrity::{
    DataIntegrityError, DataIntegrityProof, ResolvedKey, VerificationMethodResolver,
};
use affinidi_did_common::Document;
use affinidi_did_common::verification_method::{VerificationMethod, VerificationRelationship};
use affinidi_secrets_resolver::secrets::KeyType;

/// A verification relationship a signature can be made under — the values a
/// proof's `proofPurpose` may take. `keyAgreement` is deliberately absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProofPurpose {
    /// `assertionMethod` — an attestation a third party may rely on.
    AssertionMethod,
    /// `authentication` — the signer proves control of the identifier.
    Authentication,
    /// `capabilityInvocation`.
    CapabilityInvocation,
    /// `capabilityDelegation`.
    CapabilityDelegation,
}

impl ProofPurpose {
    /// Every purpose a signature can carry.
    pub const ALL: [ProofPurpose; 4] = [
        ProofPurpose::AssertionMethod,
        ProofPurpose::Authentication,
        ProofPurpose::CapabilityInvocation,
        ProofPurpose::CapabilityDelegation,
    ];

    /// The `proofPurpose` value, which is also the DID-document property
    /// naming the relationship.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            ProofPurpose::AssertionMethod => "assertionMethod",
            ProofPurpose::Authentication => "authentication",
            ProofPurpose::CapabilityInvocation => "capabilityInvocation",
            ProofPurpose::CapabilityDelegation => "capabilityDelegation",
        }
    }

    /// Parse a proof's `proofPurpose`, refusing `keyAgreement`, an empty
    /// value and anything naming no signing relationship.
    pub fn parse(value: &str) -> Result<Self, DataIntegrityError> {
        match value {
            "assertionMethod" => Ok(ProofPurpose::AssertionMethod),
            "authentication" => Ok(ProofPurpose::Authentication),
            "capabilityInvocation" => Ok(ProofPurpose::CapabilityInvocation),
            "capabilityDelegation" => Ok(ProofPurpose::CapabilityDelegation),
            "keyAgreement" => Err(DataIntegrityError::MalformedProof(
                "proofPurpose keyAgreement never authorises a signature".to_string(),
            )),
            _ => Err(DataIntegrityError::MalformedProof(
                "proofPurpose names no signing verification relationship".to_string(),
            )),
        }
    }
}

impl std::fmt::Display for ProofPurpose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Slugs whose documents record an approver's own decision, or a subject's
/// confirmation, and whose proof purpose is therefore decided **by version**:
///
/// - `auth/step-up/approve-response` — the approver's decision on a step-up;
/// - `task-consent/decision` — the approver's decision on a parked task;
/// - `confirm/response` — the subject's signed confirmation;
/// - `auth/oob/grant` — the member's decision on a wallet sign-in.
///
/// Membership alone no longer decides the purpose: the versions in
/// [`ASSERTION_METHOD_VERSIONS`] are signed for `assertionMethod`, the
/// versions in [`AUTHENTICATION_APPROVAL_VERSIONS`] for `authentication`
/// (VTI-KEY-089), and any other version of these slugs is not classified at
/// all ([`required_proof_purpose`]).
///
/// `auth/oob/identify` is deliberately **not** listed: it grants no authority
/// on its own ("I am this DID and I hold this lock") and is signed for
/// `authentication`, as the service verifies it.
///
/// Every other document is operational and is signed for `authentication`
/// (VTI-KEY-106, VTI-KEY-022).
pub const ATTESTATION_SLUGS: [&str; 4] = [
    "auth/step-up/approve-response",
    "task-consent/decision",
    "confirm/response",
    "auth/oob/grant",
];

/// The versions of the [`ATTESTATION_SLUGS`] whose specifications require the
/// document to verify under `assertionMethod`: `(slug, last minor)`, major 0,
/// minors 1 to that one — `auth/oob/grant` 0.1–0.4,
/// `auth/step-up/approve-response` 0.1–0.7, `task-consent/decision` 0.1–0.2
/// and `confirm/response` 0.1. This is the closed list
/// `vault/sign-trust-task/0.4` item 7 states.
pub const ASSERTION_METHOD_VERSIONS: [(&str, u32); 4] = [
    ("auth/oob/grant", 4),
    ("auth/step-up/approve-response", 7),
    ("task-consent/decision", 2),
    ("confirm/response", 1),
];

/// The versions of the [`ATTESTATION_SLUGS`] whose specifications have the
/// document verify under `authentication` — the versions VTI-KEY-089 names
/// for an approver at key level 2 or 3: `auth/oob/grant/0.5` (carried in
/// `auth/oob/respond/0.5`), `auth/step-up/approve-response/0.8` and
/// `task-consent/decision/0.3`. `(slug, minor)`, major 0. `confirm/response`
/// is retired and has none.
pub const AUTHENTICATION_APPROVAL_VERSIONS: [(&str, u32); 3] = [
    ("auth/oob/grant", 5),
    ("auth/step-up/approve-response", 8),
    ("task-consent/decision", 3),
];

/// A version of an [`ATTESTATION_SLUGS`] task whose proof purpose this build
/// does not know: neither in [`ASSERTION_METHOD_VERSIONS`] nor in
/// [`AUTHENTICATION_APPROVAL_VERSIONS`].
///
/// Refused rather than guessed. Either guess is wrong in a way a signer cannot
/// see: `assertionMethod` would put an approver's `attestation` key on a
/// document that is operational material (VTI-KEY-089, VTI-VTA-009), and
/// `authentication` would sign or accept an approval under a relationship its
/// specification may not name. Until the version is pinned and listed here,
/// nothing signs it and nothing accepts it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the proof purpose of {type_uri} is not known to this build: it is a version of an \
     approval task that is neither one signed for assertionMethod nor one signed for \
     authentication"
)]
#[non_exhaustive]
pub struct UnclassifiedVersion {
    /// The bare Type URI that was not classified.
    pub type_uri: String,
}

/// Whether `type_uri` names a document of the registry itself (not a private
/// registry's reuse of a slug, not a lookalike authority).
fn on_registry(type_uri: &trust_tasks_rs::TypeUri) -> bool {
    trust_tasks_rs::TypeUri::canonical(type_uri.slug(), type_uri.major(), type_uri.minor())
        .is_ok_and(|canonical| canonical == type_uri.bare())
}

/// Whether `type_uri` is a request document of an [`ATTESTATION_SLUGS`] task
/// on the registry — an approver's decision or a subject's confirmation, in
/// any version. VTI-KEY-235 binds every receiver of these, whatever version.
#[must_use]
pub fn is_approval_document_type(type_uri: &trust_tasks_rs::TypeUri) -> bool {
    !type_uri.is_response() && on_registry(type_uri) && ATTESTATION_SLUGS.contains(&type_uri.slug())
}

/// The purpose a Trust Task document of type `type_uri` must be signed for,
/// and the one its receiver verifies it under.
///
/// - A request document of an [`ATTESTATION_SLUGS`] task on the registry:
///   `assertionMethod` for a version in [`ASSERTION_METHOD_VERSIONS`],
///   `authentication` for one in [`AUTHENTICATION_APPROVAL_VERSIONS`]
///   (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7), and
///   [`UnclassifiedVersion`] for any other version — see that type for why
///   this fails closed rather than guessing.
/// - Everything else: `authentication`, including the `#response` variant of
///   such a slug (the executor's reply, an operational message) and a private
///   registry's reuse of the slug (only `https://trusttasks.org` slugs are
///   classified).
///
/// Nothing a requester supplies other than the type decides it, so an
/// operational document can never be signed as an attestation.
pub fn required_proof_purpose(
    type_uri: &trust_tasks_rs::TypeUri,
) -> Result<ProofPurpose, UnclassifiedVersion> {
    if !is_approval_document_type(type_uri) {
        return Ok(ProofPurpose::Authentication);
    }
    let (slug, major, minor) = (type_uri.slug(), type_uri.major(), type_uri.minor());
    if major == 0 {
        if ASSERTION_METHOD_VERSIONS
            .iter()
            .any(|&(s, last)| s == slug && (1..=last).contains(&minor))
        {
            return Ok(ProofPurpose::AssertionMethod);
        }
        if AUTHENTICATION_APPROVAL_VERSIONS
            .iter()
            .any(|&(s, m)| s == slug && m == minor)
        {
            return Ok(ProofPurpose::Authentication);
        }
    }
    Err(UnclassifiedVersion {
        type_uri: type_uri.bare().to_string(),
    })
}

/// The purpose a Trust Task document of type `type_uri` must be signed for,
/// for a caller that cannot refuse: [`required_proof_purpose`], with an
/// [`UnclassifiedVersion`] answered `authentication`.
///
/// Prefer [`required_proof_purpose`], which refuses a version it does not
/// know; this form remains for callers that predate it. Its answer for an
/// unknown version is `vault/sign-trust-task/0.4` item 7's ("later versions
/// are signed for authentication"), and the safe one of the two: it never
/// puts an approver's `attestation` key on a Trust Task document
/// (VTI-KEY-089, VTI-VTA-009), and a receiver whose version needs another
/// purpose refuses the proof rather than relying on it.
#[must_use]
pub fn purpose_for_document_type(type_uri: &trust_tasks_rs::TypeUri) -> ProofPurpose {
    required_proof_purpose(type_uri).unwrap_or(ProofPurpose::Authentication)
}

/// Resolves a verification method to its key **only if** the DID that names
/// it authorised it for `purpose` (see the module docs for the rules).
#[async_trait::async_trait]
pub trait PurposeVmResolver: Send + Sync {
    /// Resolve `vm` — an absolute DID URL — for a proof declaring `purpose`.
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError>;

    /// The key algorithms `did`'s current document binds to `purpose`, each
    /// once (VTI-KEY-222).
    ///
    /// Where a document binds `assertionMethod` keys of more than one
    /// algorithm, those keys are its publication of the cryptosuites its
    /// attestation artefacts carry (VTI-KEY-105), and
    /// [`verify_proof_set`](super::proof_set::verify_proof_set) requires a
    /// verifying proof under each one this build implements — so a proof
    /// stripped from a hybrid set is refused rather than unnoticed.
    ///
    /// Required, with no default: a resolver that answered "nothing
    /// published" by default would switch the policy off silently. One that
    /// serves fixed keys returns their algorithms; one whose identities each
    /// hold a single key may return that one.
    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError>;

    /// Replace or drop any cached copy of `did`'s DID document, so the next
    /// resolution gives the current one or fails (VTI-KEY-062). Returns
    /// whether a copy was replaced or dropped.
    ///
    /// A verifier whose verdict must hold against the identity's *current*
    /// document calls this before verifying: a cached document from before a
    /// key change would accept a key since retired, or publish one algorithm
    /// fewer than the identity now does (VTI-KEY-222).
    /// [`verify_attest_reply`](crate::dids_attest::verify_attest_reply) does.
    ///
    /// The default drops nothing, which is right for a resolver that caches
    /// nothing (fixed keys, `did:key`). A resolver that caches documents
    /// overrides it, and a wrapper forwards it to what it wraps, together with
    /// [`Self::can_refresh`]. `vta-service`'s `purpose_vm_resolver_census`
    /// fails on a workspace resolver that does neither.
    ///
    /// `false` does not say why: nothing was cached, the DID was refreshed
    /// within [`FRESH_RESOLVE_MIN_INTERVAL`](crate::did_refresh::FRESH_RESOLVE_MIN_INTERVAL)
    /// (the cached copy is then at most that old, since that refresh fetched
    /// it anew), or the resolver cannot refresh at all, which
    /// [`Self::can_refresh`] tells apart.
    async fn refresh_document(&self, did: &str) -> bool {
        let _ = did;
        false
    }

    /// Whether [`Self::refresh_document`] can bring this resolver's view of a
    /// network-resolved identity up to date: `true` for a resolver that
    /// resolves documents over the network and refreshes its cache on request,
    /// and for a wrapper over one.
    ///
    /// The default is `false`, so a resolver that predates the method reads
    /// as unable to refresh rather than as fresh.
    /// [`verify_attest_reply`](crate::dids_attest::verify_attest_reply)
    /// refuses a `did:webvh` / `did:scid` identity when it is `false`
    /// (only a `did:key` / `did:peer`, whose documents never change, passes).
    /// A fixed-key resolver (a test's, or a caller that pinned the identity's
    /// keys itself) holds nothing stale: it reports `true`, and its
    /// [`Self::refresh_document`] honestly drops nothing.
    ///
    /// `true` is about this process's cache only: with a remote resolver
    /// (`resolver_url`, the cache's network mode) a refresh reaches only the
    /// local copy, and the remote resolver keeps answering from its own until
    /// that entry expires ([`crate::did_refresh::refresh_or_drop`]).
    fn can_refresh(&self) -> bool {
        false
    }
}

/// The key algorithms `doc` binds to `purpose` for `did`, each once: the
/// methods listed under that relationship (by reference or embedded) whose
/// controller is `did` and which it does not mark as ended.
///
/// A method this build cannot read is an error, never left out: what it holds
/// is unknown, so an answer without it would say "no key of that algorithm"
/// about a document that may list one. A well-formed key of a type this build
/// does not implement is left out and logged — no requirement can be stated for
/// a suite it does not implement, and a DID that lists one beside the keys it
/// signs with is not refused for it ([`super::method_key`]).
pub fn read_published_key_types(
    doc: &Document,
    did: &str,
    purpose: ProofPurpose,
) -> Result<Vec<KeyType>, DataIntegrityError> {
    use super::method_key::{MethodKeyType, method_key_type};
    let mut out: Vec<KeyType> = Vec::new();
    for method in own_methods(doc, did, purpose) {
        let id = method.id.as_str();
        match method_key_type(&method) {
            Ok(MethodKeyType::Known(key_type)) => {
                if !out.contains(&key_type) {
                    out.push(key_type);
                }
            }
            Ok(MethodKeyType::Unknown(what)) => tracing::info!(
                method = %id, purpose = purpose.as_str(), key = %what,
                "a DID document lists a key of a type this build does not implement; it is \
                 left out of the algorithms the DID publishes"
            ),
            Err(unreadable) => {
                return Err(DataIntegrityError::Resolver(format!(
                    "the key types {did} publishes under {} cannot be established: {id}: \
                     {unreadable}",
                    purpose.as_str()
                )));
            }
        }
    }
    Ok(out)
}

/// [`read_published_key_types`] with an unreadable method left out.
#[deprecated(
    note = "an unreadable method is silently left out, so a key the document may list reads as \
            absent; use `read_published_key_types`"
)]
pub fn published_key_types(doc: &Document, did: &str, purpose: ProofPurpose) -> Vec<KeyType> {
    let mut out: Vec<KeyType> = Vec::new();
    for method in own_methods(doc, did, purpose) {
        if let Ok(super::method_key::MethodKeyType::Known(key_type)) =
            super::method_key::method_key_type(&method)
            && !out.contains(&key_type)
        {
            out.push(key_type);
        }
    }
    out
}

/// The methods `doc` lists under `purpose` whose controller is `did` and which
/// it does not mark as ended; none when `doc` is another DID's document. A
/// reference to a method the document does not define names no key, and none
/// can sign as it ([`authorised_method`]), so it is left out.
fn own_methods(doc: &Document, did: &str, purpose: ProofPurpose) -> Vec<VerificationMethod> {
    let did = crate::did_scid::strip_src(did);
    let did = did.as_ref();
    if doc.id.as_str() != did {
        return Vec::new();
    }
    relationship(doc, purpose)
        .iter()
        .filter_map(|r| match r {
            VerificationRelationship::Reference(id) => {
                let absolute = match id.strip_prefix('#') {
                    Some(fragment) => format!("{did}#{fragment}"),
                    None => id.clone(),
                };
                doc.verification_method
                    .iter()
                    .find(|m| m.id.as_str() == absolute)
                    .cloned()
            }
            VerificationRelationship::VerificationMethod(m) => Some((**m).clone()),
            _ => None,
        })
        .filter(|m| m.controller.as_str() == did && !has_ended(m))
        .collect()
}

#[async_trait::async_trait]
impl<R: PurposeVmResolver + ?Sized> PurposeVmResolver for &R {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        (**self).resolve_vm_for_purpose(vm, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        (**self).published_key_types(did, purpose).await
    }

    async fn refresh_document(&self, did: &str) -> bool {
        (**self).refresh_document(did).await
    }

    fn can_refresh(&self) -> bool {
        (**self).can_refresh()
    }
}

#[async_trait::async_trait]
impl<R: PurposeVmResolver + ?Sized> PurposeVmResolver for std::sync::Arc<R> {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        (**self).resolve_vm_for_purpose(vm, purpose).await
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        (**self).published_key_types(did, purpose).await
    }

    async fn refresh_document(&self, did: &str) -> bool {
        (**self).refresh_document(did).await
    }

    fn can_refresh(&self) -> bool {
        (**self).can_refresh()
    }
}

/// A [`PurposeVmResolver`] fixed to one proof's purpose, as the upstream
/// [`VerificationMethodResolver`] `DataIntegrityProof::verify` takes:
///
/// ```ignore
/// proof.verify(&doc, &PurposeBound::for_proof(&resolver, &proof)?, options).await?;
/// ```
pub struct PurposeBound<R> {
    resolver: R,
    purpose: ProofPurpose,
}

impl<R> PurposeBound<R> {
    /// Bind `resolver` to `purpose`.
    pub fn new(resolver: R, purpose: ProofPurpose) -> Self {
        Self { resolver, purpose }
    }

    /// Bind `resolver` to the purpose `proof` declares, refusing a purpose no
    /// signature can carry.
    pub fn for_proof(resolver: R, proof: &DataIntegrityProof) -> Result<Self, DataIntegrityError> {
        Ok(Self::new(
            resolver,
            ProofPurpose::parse(&proof.proof_purpose)?,
        ))
    }

    /// The purpose every resolution is checked against.
    pub fn purpose(&self) -> ProofPurpose {
        self.purpose
    }
}

#[async_trait::async_trait]
impl<R: PurposeVmResolver> VerificationMethodResolver for PurposeBound<R> {
    async fn resolve_vm(&self, vm: &str) -> Result<ResolvedKey, DataIntegrityError> {
        self.resolver.resolve_vm_for_purpose(vm, self.purpose).await
    }
}

/// Split an absolute verification-method DID URL into its DID and fragment.
/// A relative reference, or a DID URL with no fragment, names no method.
pub fn split_vm(vm: &str) -> Result<(&str, &str), DataIntegrityError> {
    match vm.split_once('#') {
        Some((did, fragment)) if did.starts_with("did:") && !fragment.is_empty() => {
            Ok((did, fragment))
        }
        _ => Err(DataIntegrityError::Resolver(
            "verificationMethod must be an absolute DID URL with a fragment".to_string(),
        )),
    }
}

/// `did:key`'s implicit relationships: the only method is the DID's own key,
/// authorised for every signing purpose. Its fragment is fixed by the key type
/// (w3c-ccg/did-key-spec#78): `did:key:<id>#<id>` for a classical key,
/// `did:key:<id>#vm` for ML-DSA / SLH-DSA (the pre-#78 `#<id>` of those is
/// still accepted, as `affinidi-data-integrity` accepts it). Refuses any other
/// method URI, a DID URL with no fragment, and a did:key whose multibase header
/// is not its key type's.
pub fn check_did_key_method(vm: &str) -> Result<(), DataIntegrityError> {
    let (did, _) = split_vm(vm)?;
    if !did.starts_with("did:key:") {
        return Err(DataIntegrityError::Resolver(
            "verificationMethod is not a did:key".to_string(),
        ));
    }
    // The did:key rules live in one place: the resolver the proof's key is
    // decoded with checks the header, the key and the fragment.
    affinidi_data_integrity::did_vm::resolve_did_key(vm).map_err(|_| {
        DataIntegrityError::Resolver(
            "verificationMethod is not the did:key's own key (wrong fragment, or not a valid did:key signing key)"
                .to_string(),
        )
    })?;
    Ok(())
}

fn relationship(doc: &Document, purpose: ProofPurpose) -> &[VerificationRelationship] {
    match purpose {
        ProofPurpose::AssertionMethod => &doc.assertion_method,
        ProofPurpose::Authentication => &doc.authentication,
        ProofPurpose::CapabilityInvocation => &doc.capability_invocation,
        ProofPurpose::CapabilityDelegation => &doc.capability_delegation,
    }
}

/// The verification method `vm` names in `doc`, provided `doc` is `did`'s
/// document, the relationship `purpose` names lists the method, the method's
/// controller is `did`, and the document does not mark it as ended.
///
/// A did:scid `did` and `vm` may carry the `src` locator; they are matched by
/// DID and fragment without it, since the identity's document lists its keys
/// under the bare DID (VTI-KEY-161, VTI-KEY-163). Nothing else is loosened.
pub fn authorised_method(
    doc: &Document,
    did: &str,
    vm: &str,
    purpose: ProofPurpose,
) -> Result<VerificationMethod, DataIntegrityError> {
    let did = crate::did_scid::strip_src(did);
    let did = did.as_ref();
    let vm = crate::did_scid::strip_src(vm);
    let vm = vm.as_ref();
    if doc.id.as_str() != did {
        return Err(DataIntegrityError::Resolver(
            "the resolved DID document's id is not the verificationMethod's DID".to_string(),
        ));
    }
    // A reference is an absolute DID URL or a fragment relative to `did`.
    let names_vm = |id: &str| match id.strip_prefix('#') {
        Some(fragment) => {
            vm.strip_prefix(did).and_then(|rest| rest.strip_prefix('#')) == Some(fragment)
        }
        None => id == vm,
    };
    let embedded = |r: &VerificationRelationship| match r {
        VerificationRelationship::VerificationMethod(m) if names_vm(m.id.as_str()) => {
            Some((**m).clone())
        }
        _ => None,
    };

    // `Some(None)`: listed by reference; `Some(Some(m))`: embedded.
    let listed = relationship(doc, purpose).iter().find_map(|r| match r {
        VerificationRelationship::Reference(id) if names_vm(id) => Some(None),
        other => embedded(other).map(Some),
    });
    let method = match listed {
        None => {
            return Err(DataIntegrityError::Resolver(format!(
                "verificationMethod is not listed under {purpose} in its DID document"
            )));
        }
        Some(Some(method)) => method,
        // A reference names a method defined in the document's
        // `verificationMethod` set. It is never resolved to a method embedded
        // under another relationship: that method is authorised for that
        // relationship only, and borrowing it here would let the purpose's
        // list vouch for a key defined for a different purpose.
        Some(None) => doc
            .verification_method
            .iter()
            .find(|m| names_vm(m.id.as_str()))
            .cloned()
            .ok_or_else(|| {
                DataIntegrityError::Resolver(
                    "verificationMethod is referenced but not defined under verificationMethod \
                     in its DID document"
                        .to_string(),
                )
            })?,
    };
    if method.controller.as_str() != did {
        return Err(DataIntegrityError::Resolver(
            "verificationMethod's controller is not the DID that names it".to_string(),
        ));
    }
    if has_ended(&method) {
        return Err(DataIntegrityError::Resolver(
            "verificationMethod is revoked or expired in its DID document".to_string(),
        ));
    }
    Ok(method)
}

/// Whether the document marks `method` as revoked, or as expired by now. Any
/// `revoked` counts, one that is not a time or still to come included; so does
/// an `expires` that is not a time.
///
/// For a verifier that reads the document itself; [`authorised_method`]
/// already refuses such a method.
#[must_use]
pub fn has_ended(method: &VerificationMethod) -> bool {
    method.revoked.is_some()
        || method.expires.as_deref().is_some_and(|at| {
            affinidi_time::parse_rfc3339(at).map_or(true, |at| at <= affinidi_time::now())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:web:issuer.example";

    fn doc(v: serde_json::Value) -> Document {
        serde_json::from_value(v).expect("DID document")
    }

    fn method(id: &str, controller: &str) -> serde_json::Value {
        json!({ "id": id, "type": "Multikey", "controller": controller,
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" })
    }

    fn vm() -> String {
        format!("{DID}#key-1")
    }

    /// VTI-KEY-161/163: a did:scid signer may name its key with the `src`
    /// locator; its document lists the key under the bare DID. Another SCID's
    /// document is still not this DID's.
    #[test]
    fn a_did_scid_key_named_with_its_src_is_its_own() {
        let bare = "did:scid:vh:1:QmScid";
        let kid = format!("{bare}#key-0");
        let d = doc(
            json!({ "id": bare, "verificationMethod": [method(&kid, bare)],
                             "assertionMethod": [kid] }),
        );
        for (signer, vm) in [
            (bare.to_string(), kid.clone()),
            (
                format!("{bare}?src=example.com"),
                format!("{bare}?src=example.com#key-0"),
            ),
        ] {
            authorised_method(&d, &signer, &vm, ProofPurpose::AssertionMethod)
                .unwrap_or_else(|e| panic!("{vm}: {e}"));
        }
        let other = "did:scid:vh:1:QmOther?src=example.com";
        assert!(
            authorised_method(
                &d,
                other,
                &format!("{other}#key-0"),
                ProofPurpose::AssertionMethod
            )
            .is_err()
        );
    }

    /// The document publishes what it lists under the relationship asked about.
    /// A well-formed key of an unimplemented type changes nothing; a method that
    /// cannot be read there, and only there, is an error.
    #[test]
    fn published_key_types_refuse_a_method_that_cannot_be_read() {
        use affinidi_crypto::ml_dsa::{ParameterSet, public_jwk};
        let kp = ParameterSet::MlDsa65.generate(Some(&[0x5a; 32]));
        let jwk =
            serde_json::to_value(public_jwk(ParameterSet::MlDsa65, &kp.public_bytes).unwrap())
                .unwrap();
        let with = |controller: &str, jwk: serde_json::Value| {
            doc(json!({
                "id": DID,
                "verificationMethod": [
                    method(&vm(), DID),
                    { "id": format!("{DID}#other"), "type": "JsonWebKey",
                      "controller": controller, "publicKeyJwk": jwk },
                ],
                "authentication": [vm(), "#other"],
                "assertionMethod": [vm()],
            }))
        };
        let authentication =
            |d: &Document| read_published_key_types(d, DID, ProofPurpose::Authentication);

        assert_eq!(
            authentication(&with(DID, jwk.clone())).unwrap(),
            [KeyType::Ed25519, KeyType::MlDsa65]
        );
        assert_eq!(
            authentication(&with(
                DID,
                json!({ "kty": "RSA", "n": "AQAB", "e": "AQAB" })
            ))
            .unwrap(),
            [KeyType::Ed25519]
        );

        let mut short = jwk;
        short.as_object_mut().unwrap().remove("pub");
        let d = with(DID, short.clone());
        let err = authentication(&d).unwrap_err().to_string();
        assert!(err.contains(&format!("{DID}#other")), "{err}");
        assert_eq!(
            read_published_key_types(&d, DID, ProofPurpose::AssertionMethod).unwrap(),
            [KeyType::Ed25519],
            "not listed under assertionMethod"
        );
        assert_eq!(
            authentication(&with("did:web:someone.example", short)).unwrap(),
            [KeyType::Ed25519],
            "another controller's method is not the DID's"
        );
    }

    #[test]
    fn a_method_in_the_wrong_relationship_is_refused() {
        let d = doc(
            json!({ "id": DID, "verificationMethod": [method(&vm(), DID)],
                             "authentication": [vm()] }),
        );
        let err = authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).unwrap_err();
        assert!(
            err.to_string().contains("not listed under assertionMethod"),
            "{err}"
        );
        authorised_method(&d, DID, &vm(), ProofPurpose::Authentication).expect("listed");
    }

    #[test]
    fn a_key_agreement_key_is_never_a_signing_key() {
        let d = doc(
            json!({ "id": DID, "verificationMethod": [method(&vm(), DID)],
                             "keyAgreement": [vm()] }),
        );
        for p in ProofPurpose::ALL {
            assert!(authorised_method(&d, DID, &vm(), p).is_err(), "{p}");
        }
        assert!(ProofPurpose::parse("keyAgreement").is_err());
        assert!(ProofPurpose::parse("").is_err());
        assert!(ProofPurpose::parse("assertion").is_err());
    }

    #[test]
    fn a_method_of_another_did_is_refused() {
        // Embedded under the issuer's DID but controlled by someone else.
        let d =
            doc(json!({ "id": DID, "assertionMethod": [method(&vm(), "did:web:other.example")] }));
        let err = authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).unwrap_err();
        assert!(err.to_string().contains("controller"), "{err}");

        // A document that is not the DID's own.
        let d = doc(json!({ "id": "did:web:other.example",
                             "verificationMethod": [method(&vm(), DID)],
                             "assertionMethod": [vm()] }));
        let err = authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).unwrap_err();
        assert!(err.to_string().contains("document's id"), "{err}");

        // Another DID's key listed by the issuer.
        let other = "did:web:other.example#key-1";
        let d = doc(
            json!({ "id": DID, "verificationMethod": [method(other, "did:web:other.example")],
                             "assertionMethod": [other] }),
        );
        assert!(authorised_method(&d, DID, other, ProofPurpose::AssertionMethod).is_err());
    }

    #[test]
    fn a_relative_reference_resolves_against_the_document_id() {
        let d = doc(
            json!({ "id": DID, "verificationMethod": [method(&vm(), DID)],
                             "assertionMethod": ["#key-1"] }),
        );
        authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).expect("#key-1");
        let d = doc(
            json!({ "id": DID, "verificationMethod": [method(&vm(), DID)],
                             "assertionMethod": ["#key-2"] }),
        );
        assert!(authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).is_err());
    }

    #[test]
    fn an_embedded_method_counts_for_its_own_relationship() {
        let d = doc(json!({ "id": DID, "authentication": [method(&vm(), DID)] }));
        authorised_method(&d, DID, &vm(), ProofPurpose::Authentication).expect("embedded");
        assert!(authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).is_err());
    }

    /// A method the document still lists, but marks as ended, signs nothing.
    #[test]
    fn a_method_marked_as_ended_is_refused() {
        for (member, at, ended) in [
            ("revoked", "2026-01-01T00:00:00Z", true),
            ("revoked", "9999-01-01T00:00:00Z", true),
            ("revoked", "not a time", true),
            ("expires", "2026-01-01T00:00:00Z", true),
            ("expires", "not a time", true),
            ("expires", "9999-01-01T00:00:00Z", false),
        ] {
            let mut m = method(&vm(), DID);
            m[member] = json!(at);
            let d = doc(json!({ "id": DID, "verificationMethod": [m],
                                 "assertionMethod": [m], "authentication": [vm()] }));
            for p in [ProofPurpose::AssertionMethod, ProofPurpose::Authentication] {
                let result = authorised_method(&d, DID, &vm(), p);
                let refused = result.is_err_and(|e| e.to_string().contains("revoked or expired"));
                assert_eq!(refused, ended, "{member} {at} {p}");
            }
            assert_eq!(
                read_published_key_types(&d, DID, ProofPurpose::Authentication)
                    .expect("readable")
                    .is_empty(),
                ended,
                "{member} {at}"
            );
        }
    }

    #[test]
    fn a_did_key_names_only_its_own_key() {
        let id = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        check_did_key_method(&format!("did:key:{id}#{id}")).expect("its own key");
        assert!(check_did_key_method(&format!("did:key:{id}#key-0")).is_err());
        assert!(check_did_key_method(&format!("did:key:{id}#vm")).is_err());
        assert!(check_did_key_method(&format!("did:key:{id}")).is_err());
        let other = "z6MkiToqovww7vYtxm1xNM15u9JzqzUFZ1k7s7MazYJUyAxv";
        assert!(check_did_key_method(&format!("did:key:{id}#{other}")).is_err());
    }

    /// An ML-DSA did:key's method is `did:key:u…#vm` (w3c-ccg/did-key-spec#78);
    /// the pre-#78 `#u…` still counts, any other fragment and a base58btc (`z`)
    /// ML-DSA did:key do not.
    #[test]
    fn a_post_quantum_did_key_names_its_vm_method() {
        let secret =
            affinidi_secrets_resolver::secrets::Secret::generate_ml_dsa_44(None, Some(&[0x44; 32]));
        let u = secret.get_public_multikey().expect("multikey");
        let z = secret.get_public_keymultibase().expect("multikey");
        check_did_key_method(&format!("did:key:{u}#vm")).expect("spec form");
        check_did_key_method(&format!("did:key:{u}#{u}")).expect("legacy form");
        assert!(check_did_key_method(&format!("did:key:{u}#key-0")).is_err());
        assert!(check_did_key_method(&format!("did:key:{z}#vm")).is_err());
        assert!(check_did_key_method(&format!("did:key:{z}#{z}")).is_err());
    }

    #[test]
    fn refusals_carry_no_identifier() {
        let d = doc(json!({ "id": DID, "verificationMethod": [method(&vm(), DID)] }));
        let err = authorised_method(&d, DID, &vm(), ProofPurpose::AssertionMethod).unwrap_err();
        assert!(!err.to_string().contains(DID), "{err}");
    }
}
