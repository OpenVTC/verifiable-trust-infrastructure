//! Verification-method resolution for Trust Task Data-Integrity proofs — the
//! one place a proof's `verificationMethod` becomes public-key bytes.
//!
//! A Trust Task proof may be made by **any DID that can name a key**:
//! `did:key:z6Mk…#z6Mk…`, `did:webvh:<scid>:example.com:glenn#key-0`,
//! `did:web:example.com#key-1`. The DID method is not the authorization —
//! resolving the verification method and checking the signature is.
//!
//! Before this existed, both services verified with `DidKeyResolver`, which
//! refuses everything but `did:key`. That is a smaller rule than it looks:
//! every DID this workspace provisions for an integration is a `did:webvh`, so
//! "`did:key` only" meant a provisioned integration could not sign a Trust
//! Task at all — and 210 of the 344 published request payloads declare a proof
//! REQUIRED.
//!
//! # `did:key` stays local; everything else needs a resolver
//!
//! `did:key` is self-describing: the key is *in* the identifier, so it resolves
//! with no I/O. Every other method requires a DID document, which means the
//! configured [`DIDCacheClient`] — and therefore network I/O, on a path that on
//! the login routes is reachable before the caller is anybody.
//!
//! That widening is deliberate but not free, so it is bounded rather than
//! assumed away:
//!
//! - The `did:key` fast path is checked **first**, so the common case never
//!   touches the network however the resolver is configured.
//! - Resolution goes through the shared [`DIDCacheClient`], which caches and
//!   carries its own timeouts — a flood of repeats costs one resolution.
//! - The unauthenticated routes that verify proofs are already behind the
//!   per-source-IP rate limiter.
//! - A resolver is **optional**. Construct with `None` and this is exactly the
//!   old `did:key`-only verifier, which is what a deployment that wants no
//!   outbound resolution on an unauthenticated route should configure.
//!
//! The alternative to accepting that surface is that no `did:webvh` holder can
//! ever authenticate, which is not a security property — it is the absence of a
//! feature the rest of the stack already assumes.

use crate::did_refresh::{Refreshed, refresh_cached, refresh_or_drop, resolve_for_vm};
use affinidi_data_integrity::did_vm::resolve_did_key;
use affinidi_data_integrity::{DataIntegrityError, ResolvedKey};

use super::purpose::{
    ProofPurpose, PurposeVmResolver, authorised_method, check_did_key_method, split_vm,
};
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use affinidi_secrets_resolver::secrets::KeyType;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

/// Marks a [`DataIntegrityError::Resolver`] that means the signer's key could
/// not be *retrieved*: no resolver is configured for the method, or the DID
/// did not resolve. Every other `Resolver` refusal — a key not listed under the
/// proof's purpose, a controller mismatch, a malformed or unsupported method —
/// is a verdict on the proof itself, and must stay an invalid proof.
///
/// `DataIntegrityError` is upstream and has no variant for this, so the
/// distinction rides on a prefix that only [`unretrievable`] writes and only
/// [`is_unretrievable`] reads.
const UNRETRIEVABLE: &str = "the signer's key could not be retrieved: ";

/// A refusal meaning the signer's key could not be retrieved (see
/// [`UNRETRIEVABLE`]): no resolver for the method, or the DID did not resolve.
/// Public so a resolver wrapping this one can say the same, and a test can.
pub fn unretrievable(detail: impl std::fmt::Display) -> DataIntegrityError {
    DataIntegrityError::Resolver(format!("{UNRETRIEVABLE}{detail}"))
}

/// Prefix of the refusal for a signer whose DID method this build does not
/// resolve (VTI-KEY-009); the method follows it.
const UNSUPPORTED_METHOD: &str = "the signer's DID method is not one this party resolves: ";

/// The method of a refusal for a DID method this build does not resolve, if
/// `e` is one.
pub(crate) fn unsupported_method(e: &DataIntegrityError) -> Option<&str> {
    match e {
        DataIntegrityError::Resolver(msg) => msg.strip_prefix(UNSUPPORTED_METHOD),
        _ => None,
    }
}

/// Whether `e` means the signer's key could not be retrieved, as opposed to
/// the proof being wrong.
///
/// Every other [`DataIntegrityError::Resolver`] this resolver returns — a key
/// not listed under the proof's purpose, a controller mismatch, a `did:key`
/// fragment that does not match, a malformed method, an unsupported key type —
/// is a verdict on the proof. A caller that treats retrieval failures more
/// leniently than verdicts (a retry, a separate budget) must ask this, never
/// match the variant.
pub fn is_unretrievable(e: &DataIntegrityError) -> bool {
    matches!(e, DataIntegrityError::Resolver(msg) if msg.starts_with(UNRETRIEVABLE))
}

/// Resolves a Trust Task proof's `verificationMethod` to its public key.
///
/// `did:key` resolves locally through the upstream multicodec decoder, so every
/// key type that build supports is covered without listing them here. Any other
/// method resolves its DID document through the cache and pulls the named
/// verification method's key with the upstream extractor, which handles
/// `Multikey`, `Ed25519VerificationKey2020` and `publicKeyJwk` uniformly.
///
/// Cheap to clone — [`DIDCacheClient`] is `Arc`-backed.
#[derive(Clone, Default)]
pub struct TrustTaskVmResolver {
    resolver: Option<DIDCacheClient>,
    /// DIDs whose document this resolver was handed **from the cache**, so a
    /// verification that fails against one can ask for it fresh
    /// ([`Self::refresh_if_cached`]). A document just fetched is not refetched:
    /// it is as current as a second fetch would be.
    served_from_cache: Arc<Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for TrustTaskVmResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustTaskVmResolver")
            .field("network_resolution", &self.resolver.is_some())
            .finish()
    }
}

impl TrustTaskVmResolver {
    /// A resolver that can reach DID documents over the network for methods
    /// that need one. `did:key` still resolves locally.
    #[must_use]
    pub fn new(resolver: DIDCacheClient) -> Self {
        Self {
            resolver: Some(resolver),
            served_from_cache: Arc::default(),
        }
    }

    /// A resolver that performs **no I/O**: `did:key` and `did:peer`, both of which carry
    /// their keys in the identifier.
    ///
    /// The guarantee is about the network, not about the method — a caller choosing this is
    /// saying no unauthenticated request may make it fetch. `did:peer` satisfies that as
    /// fully as `did:key` does, and excluding it only refused credentials this could have
    /// checked.
    #[must_use]
    pub fn did_key_only() -> Self {
        Self::default()
    }

    /// A resolver from an optional cache client — network resolution when
    /// `Some`, `did:key`-only when `None`.
    #[must_use]
    pub fn from_optional(resolver: Option<DIDCacheClient>) -> Self {
        Self {
            resolver,
            served_from_cache: Arc::default(),
        }
    }

    /// Fetch `did`'s document again if — and only if — this resolver was
    /// handed its document from the cache. Returns whether it was fetched, i.e.
    /// whether a retry could see a different document. A fetch that fails
    /// leaves the cached document in place ([`refresh_cached`]).
    ///
    /// For a verification that failed against a listed key: the key id is
    /// unchanged but its material was replaced, which [`resolve_for_vm`]
    /// cannot notice because the method is still listed.
    pub async fn refresh_if_cached(&self, did: &str) -> bool {
        let Some(resolver) = self.resolver.as_ref() else {
            return false;
        };
        let was_cached = self
            .served_from_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(did);
        was_cached && matches!(refresh_cached(resolver, did).await, Refreshed::Fetched)
    }

    /// Fetch `did`'s document again whenever the cache holds it, whether or
    /// not this resolver was handed that copy: for a verifier that must judge
    /// against the current document before it verifies, rather than only retry
    /// after a failure ([`Self::refresh_if_cached`]). Returns whether the
    /// cached copy was replaced or dropped.
    ///
    /// A document that could not be fetched is dropped, so the verification
    /// that follows is refused rather than judged against a stale copy
    /// ([`refresh_or_drop`]).
    ///
    /// Rate-limited per DID as every forced refresh is
    /// ([`crate::did_refresh::FRESH_RESOLVE_MIN_INTERVAL`], 5 s), and the limit
    /// is one per process, shared with the failure-triggered retries
    /// (VTI-KEY-134). A refresh asked for within that window of one that
    /// succeeded returns `false`, and the caller proceeds on the cached copy,
    /// which that last refresh fetched: so it is at most about 5 s old (plus
    /// its fetch time).
    ///
    /// The refresh is of this process's cache. With a remote resolver
    /// (`resolver_url`, the cache's network mode) the remote resolver keeps
    /// answering from its own cache until that entry expires, so the document
    /// is fresh only as far as the remote copy is. This resolver still reports
    /// [`PurposeVmResolver::can_refresh`] as `true` in that mode: the refresh
    /// is real for the local cache and does nothing for the remote one.
    pub async fn refresh_now(&self, did: &str) -> bool {
        let Some(resolver) = self.resolver.as_ref() else {
            return false;
        };
        self.served_from_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(did);
        refresh_or_drop(resolver, did).await
    }

    /// Whether this resolver can resolve a method other than `did:key`.
    #[must_use]
    pub fn resolves_over_the_network(&self) -> bool {
        self.resolver.is_some()
    }

    /// The signer's current DID document, as this verifier resolves it: `None`
    /// for a `did:key`, which is one key and has no document to read.
    pub(crate) async fn signer_document(
        &self,
        did: &str,
    ) -> Result<Option<affinidi_did_common::Document>, DataIntegrityError> {
        if did.starts_with("did:key:") {
            return Ok(None);
        }
        if did.starts_with("did:peer:") {
            use affinidi_did_common::DID;
            use affinidi_did_resolver_traits::{PeerResolver, Resolver};
            let parsed = DID::try_from(did).map_err(|e| {
                DataIntegrityError::Resolver(format!("the signer's DID is not well-formed: {e}"))
            })?;
            return PeerResolver
                .resolve(&parsed)
                .ok_or_else(|| {
                    DataIntegrityError::Resolver(
                        "the signer's did:peer is not one this build resolves".to_string(),
                    )
                })?
                .map(Some)
                .map_err(|e| {
                    DataIntegrityError::Resolver(format!("the signer's DID did not resolve: {e}"))
                });
        }
        let resolver = self.resolver.as_ref().ok_or_else(|| {
            unretrievable(
                "reading the signer's published keys needs a DID resolver, but this \
                 verifier is configured for did:key only",
            )
        })?;
        Ok(Some(
            resolver
                .resolve(did)
                .await
                .map_err(|e| unretrievable(format_args!("the signer's DID did not resolve: {e}")))?
                .doc,
        ))
    }

    /// The signer's current DID document as JSON, members outside the core
    /// model (`keyRoles`, `keyAssurance`) included: `None` for a `did:key`.
    /// Read by the approval verifier to judge the approver's method by role
    /// (VTI-KEY-101, VTI-KEY-234), and by a client that holds a service's
    /// answers to the same rule (VTI-KEY-087, VTI-KEY-088) with
    /// [`crate::key_assurance::approver::require_approver_method`]: both judge
    /// the document this verifier resolved, not a second fetch. Fails closed,
    /// as [`Self::declares_pq`].
    pub async fn signer_document_value(
        &self,
        did: &str,
    ) -> Result<Option<serde_json::Value>, DataIntegrityError> {
        self.signer_document(did)
            .await?
            .map(|doc| {
                serde_json::to_value(doc).map_err(|e| {
                    DataIntegrityError::Resolver(format!(
                        "the signer's DID document could not be read: {e}"
                    ))
                })
            })
            .transpose()
    }

    /// Whether `did`'s current document declares the `pq` cryptographic
    /// posture, capped at what it publishes (`vta/dids/_shared/0.5` §21.1). Such
    /// a signer must carry a proof under every algorithm it publishes for the
    /// proof's relationship. A `did:key` never does.
    ///
    /// Fails closed: a document that cannot be read is an error, never "not
    /// `pq`", so a resolver outage cannot waive the rule.
    pub async fn declares_pq(&self, did: &str) -> Result<bool, DataIntegrityError> {
        Ok(self.signer_document(did).await?.is_some_and(|doc| {
            affinidi_did_common::posture::crypto_posture(&doc).effective
                == affinidi_did_common::posture::CryptoPosture::Pq
        }))
    }

    async fn resolve(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        let (base_did, _) = split_vm(vm)?;

        // First, and unconditionally: the key is in the identifier. did:key's
        // relationships are implicit — its one method signs for every purpose
        // (VTI-KEY-022 is met by naming that method exactly) — and an X25519
        // did:key is a key-agreement key that signs for nothing.
        if base_did.starts_with("did:key:") {
            check_did_key_method(vm)?;
            let key = resolve_did_key(vm)?;
            if key.key_type == KeyType::X25519 {
                return Err(DataIntegrityError::Resolver(
                    "a did:key X25519 key is authorised for keyAgreement only".to_string(),
                ));
            }
            return Ok(key);
        }

        // So is a `did:peer`'s, and that matters more than it looks.
        //
        // A `did:peer:2` encodes its keys and its services inline, so resolving one is —
        // in `PeerResolver`'s own words — "pure computation (no IO)". Treating it as
        // needing a network resolver made `did_key_only()` mean "did:key only" when what
        // it exists to promise is that **no unauthenticated request can make this verifier
        // fetch**. Those are different guarantees, and the narrower one refuses credentials
        // it could have checked without touching the network.
        //
        // Concretely: a room identified by `did:peer:2` can advertise a mediator, which is
        // how a member reaches its owner — a `did:key` cannot, having no service block. So
        // a host wanting to serve such a room had to enable network resolution it does not
        // need, and accept the exposure that flag exists to gate.
        if base_did.starts_with("did:peer:") {
            return resolve_did_peer(vm, base_did, purpose);
        }

        // VTI-KEY-009: material that can be relied on only by resolving a
        // method this party does not resolve is refused as that, by name,
        // before any resolver is asked — never as a lookup that happened to
        // fail. The method is in the identifier, so naming it discloses
        // nothing the producer did not send.
        if let Some(method) = crate::resolved_methods::method_name(base_did)
            && !crate::resolved_methods::resolves(method)
        {
            return Err(DataIntegrityError::Resolver(format!(
                "{UNSUPPORTED_METHOD}{method}"
            )));
        }

        let resolver = self.resolver.as_ref().ok_or_else(|| {
            unretrievable(
                "resolving this verificationMethod needs a DID resolver, but this verifier is \
                 configured for did:key only",
            )
        })?;
        // VTI-KEY-134: a cached document that does not define the method is
        // re-resolved once, fresh, before the method is refused.
        let resolved = resolve_for_vm(resolver, base_did, vm).await.map_err(|e| {
            unretrievable(format_args!(
                "the verificationMethod's DID did not resolve: {e}"
            ))
        })?;
        // Recorded before the purpose check, so a refusal against a cached
        // document (a key moved into this relationship since it was cached)
        // can still be retried fresh by `refresh_if_cached`.
        if resolved.cache_hit {
            self.served_from_cache
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(base_did.to_string());
        }
        // `authorised_method` accepts the method by absolute DID URL or by
        // `#fragment`, in the relationship and in `verificationMethod` alike.
        key_of(&resolved.doc, base_did, vm, purpose)
    }
}

/// Resolve a `did:peer` verification method with no I/O.
///
/// The document is derived from the identifier and its keys expanded, then the method is
/// checked exactly as the network path checks one.
/// The longest `did:peer` this verifier will parse (VTI-B065).
///
/// A `did:peer` is parsed inline, on routes reachable before the caller is
/// anybody, by an upstream resolver whose cost in the identifier's length is
/// not this crate's to promise. Bounded before parsing so that cost is bounded
/// too. A `did:peer:2` carrying a few keys and a mediator service is well under
/// 2 KiB; 8 KiB leaves room for any real one.
const MAX_DID_PEER_LEN: usize = 8 * 1024;

fn resolve_did_peer(
    vm: &str,
    base_did: &str,
    purpose: ProofPurpose,
) -> Result<ResolvedKey, DataIntegrityError> {
    use affinidi_did_common::DID;
    use affinidi_did_resolver_traits::{PeerResolver, Resolver};

    if base_did.len() > MAX_DID_PEER_LEN {
        return Err(DataIntegrityError::Resolver(format!(
            "the verificationMethod's did:peer is {} bytes, over the {MAX_DID_PEER_LEN}-byte \
             limit",
            base_did.len()
        )));
    }

    let did = DID::try_from(base_did).map_err(|e| {
        DataIntegrityError::Resolver(format!(
            "the verificationMethod's DID is not well-formed: {e}"
        ))
    })?;
    let doc = PeerResolver
        .resolve(&did)
        .ok_or_else(|| {
            DataIntegrityError::Resolver(
                "the verificationMethod's did:peer is not one this build resolves".to_string(),
            )
        })?
        .map_err(|e| {
            DataIntegrityError::Resolver(format!(
                "the verificationMethod's DID did not resolve: {e}"
            ))
        })?;
    key_of(&doc, base_did, vm, purpose)
}

/// The key of the method `vm` names in `doc`, once [`authorised_method`] has
/// established it is `did`'s own and listed under `purpose`.
pub(crate) fn key_of(
    doc: &affinidi_did_common::Document,
    did: &str,
    vm: &str,
    purpose: ProofPurpose,
) -> Result<ResolvedKey, DataIntegrityError> {
    let entry = authorised_method(doc, did, vm, purpose)?;
    let key_type = declared_key_type(&entry, vm)?;
    // A Multikey is read as it always was. A `publicKeyJwk` goes through the
    // upstream decoder that understands it; an EC key comes back as an
    // uncompressed SEC1 point, which every EC consumer here accepts.
    let bytes = if entry.property_set.contains_key("publicKeyMultibase") {
        entry.get_public_key_bytes()
    } else {
        entry.decode_public_key().map(|(_, bytes)| bytes)
    }
    .map_err(|e| {
        DataIntegrityError::Resolver(format!(
            "the verificationMethod's public key could not be extracted: {e}"
        ))
    })?;
    Ok(ResolvedKey::new(key_type, bytes))
}

/// The key type a verification method actually declares, read from its
/// `publicKeyMultibase` multicodec prefix — or, for a method published as a
/// `publicKeyJwk`, from the JWK's `kty`/`crv`.
///
/// # Why this is not `KeyType::Ed25519`
///
/// It was. Both resolution paths ended `ResolvedKey::new(KeyType::Ed25519,
/// bytes)` regardless of what the document said, because every key this stack
/// minted was Ed25519 and the type was therefore never wrong.
///
/// That stops being true the moment a DID carries an ML-DSA key, and the
/// failure is the bad kind: the key is extracted successfully and handed to the
/// verifier **labelled Ed25519**, so what should be "this proof uses a suite I
/// must check differently" becomes "this Ed25519 signature does not verify".
/// A hardcoded type cannot be wrong in a way anyone notices until it is wrong
/// in a way nobody can debug.
///
/// `get_public_key_bytes` cannot answer this — it decodes the multikey and
/// returns the payload, dropping the prefix that names the algorithm — so the
/// multibase string is read directly.
pub(crate) fn declared_key_type(
    entry: &affinidi_did_common::verification_method::VerificationMethod,
    _vm: &str,
) -> Result<KeyType, DataIntegrityError> {
    let Some(multibase) = entry
        .property_set
        .get("publicKeyMultibase")
        .and_then(|v| v.as_str())
    else {
        return jwk_key_type(entry);
    };

    let (_base, bytes) = multibase::decode(multibase).map_err(|e| {
        DataIntegrityError::Resolver(format!(
            "the verificationMethod's public key is not valid multibase: {e}"
        ))
    })?;

    // Matched against this workspace's own codec table rather than a second
    // copy of the prefixes. `multicodec_public()` is the one place these bytes
    // are written down, and `affinidi-tdk-rs#798` pins it against a named
    // revision of the multicodec registry — so a prefix that is wrong here is
    // wrong in exactly one place, and a test already says so.
    for candidate in [
        crate::keys::KeyType::Ed25519,
        crate::keys::KeyType::X25519,
        crate::keys::KeyType::P256,
        crate::keys::KeyType::MlDsa44,
        crate::keys::KeyType::MlDsa65,
        crate::keys::KeyType::MlDsa87,
        crate::keys::KeyType::MlKem1024,
        crate::keys::KeyType::MlKem768X25519,
    ] {
        let prefix = candidate.multicodec_public();
        if !prefix.is_empty() && bytes.starts_with(prefix) {
            return Ok(match candidate {
                crate::keys::KeyType::Ed25519 => KeyType::Ed25519,
                crate::keys::KeyType::X25519 => KeyType::X25519,
                crate::keys::KeyType::P256 => KeyType::P256,
                crate::keys::KeyType::MlDsa44 => KeyType::MlDsa44,
                crate::keys::KeyType::MlDsa65 => KeyType::MlDsa65,
                crate::keys::KeyType::MlDsa87 => KeyType::MlDsa87,
                // Classified so the verifier refuses it as a key that cannot sign.
                crate::keys::KeyType::MlKem1024 => KeyType::MlKem1024,
                // Likewise: a TSP KEM key encapsulates and never signs.
                crate::keys::KeyType::MlKem768X25519 => KeyType::MlKem768X25519,
                // No wildcard: `#[non_exhaustive]` binds other crates, not the
                // one that defines the type, and this module is inside it. So
                // adding a `KeyType` variant breaks this match on purpose —
                // whoever adds a key type is made to say how a verifier should
                // read it, rather than having it silently fall to a default.
                //
                // No multicodec, so never read by prefix and unreachable here;
                // refuse rather than invent a verifier type.
                crate::keys::KeyType::MlKem1024P384 => {
                    return Err(DataIntegrityError::Resolver(
                        "mlkem1024p384 is a key-agreement key and cannot sign".to_string(),
                    ));
                }
            });
        }
    }

    // secp256k1 (`secp256k1-pub`, 0xe7) is verified but never minted here, so
    // it has no entry in the local `KeyType` table above; its registry prefix
    // is named here instead. ES256K SD-JWT-VC issuers and holders use it
    // (#1988).
    if bytes.starts_with(&[0xe7, 0x01]) {
        return Ok(KeyType::Secp256k1);
    }

    // Named rather than silently defaulted. A verifier that cannot check a
    // suite must say so, because the operator's next step is to publish a key
    // this build understands — and "signature did not verify" does not lead
    // there.
    Err(DataIntegrityError::Resolver(
        "the verificationMethod carries a key whose multicodec prefix this build does not \
         recognise, so its signature suite cannot be determined"
            .to_string(),
    ))
}

/// The key type of a method published as a `publicKeyJwk` — the form swiyu
/// and EUDI issuers' DID documents use for P-256 keys (#1988).
///
/// Recognises the classical curves — Ed25519, X25519, P-256 and secp256k1 —
/// and an RFC 9964 `AKP` key, whose `alg` (`ML-DSA-44`, `-65`, `-87`) names
/// its parameter set, so an ML-DSA key may be published as a JWK as well as a
/// Multikey. Anything else is refused by name.
fn jwk_key_type(
    entry: &affinidi_did_common::verification_method::VerificationMethod,
) -> Result<KeyType, DataIntegrityError> {
    let jwk = entry.property_set.get("publicKeyJwk").ok_or_else(|| {
        DataIntegrityError::Resolver(
            "the verificationMethod has neither `publicKeyMultibase` nor `publicKeyJwk`, so \
             its algorithm cannot be read"
                .to_string(),
        )
    })?;
    let jwk: affinidi_crypto::JWK = serde_json::from_value(jwk.clone()).map_err(|e| {
        DataIntegrityError::Resolver(format!(
            "the verificationMethod's publicKeyJwk is malformed: {e}"
        ))
    })?;
    match jwk.key_type() {
        affinidi_crypto::KeyType::Ed25519 => Ok(KeyType::Ed25519),
        affinidi_crypto::KeyType::X25519 => Ok(KeyType::X25519),
        affinidi_crypto::KeyType::P256 => Ok(KeyType::P256),
        affinidi_crypto::KeyType::Secp256k1 => Ok(KeyType::Secp256k1),
        // An RFC 9964 AKP key: `alg` names the parameter set, so it fixes the
        // cryptosuite as a Multikey's prefix does. That `pub` has that set's
        // length, and that the JWK carries no `priv`, is checked when the key
        // is decoded.
        affinidi_crypto::KeyType::MlDsa44 => Ok(KeyType::MlDsa44),
        affinidi_crypto::KeyType::MlDsa65 => Ok(KeyType::MlDsa65),
        affinidi_crypto::KeyType::MlDsa87 => Ok(KeyType::MlDsa87),
        _ => Err(DataIntegrityError::Resolver(
            "the verificationMethod's publicKeyJwk is a key type this build does not verify \
             (Ed25519, X25519, P-256, secp256k1 and AKP ML-DSA-44/65/87 are)"
                .to_string(),
        )),
    }
}

/// Deliberately **not** the upstream `VerificationMethodResolver`, which has no
/// purpose to check: verify through [`PurposeBound`](super::purpose::PurposeBound).
#[async_trait::async_trait]
impl PurposeVmResolver for TrustTaskVmResolver {
    async fn resolve_vm_for_purpose(
        &self,
        vm: &str,
        purpose: ProofPurpose,
    ) -> Result<ResolvedKey, DataIntegrityError> {
        self.resolve(vm, purpose).await
    }

    /// [`TrustTaskVmResolver::refresh_now`]: replaces or drops this process's DID cache
    /// entry. In network mode (`resolver_url`) that does **not** reach the
    /// remote resolver's copy, which keeps answering until its own entry
    /// expires.
    async fn refresh_document(&self, did: &str) -> bool {
        self.refresh_now(did).await
    }

    /// `true` whenever a DID resolver is configured, **including network mode
    /// (`resolver_url`)**, where a refresh changes only the local cache and the
    /// remote resolver may still serve a stale copy. So `true` means "this
    /// process will not answer from its own stale copy", not "the next
    /// resolution is current". A caller that needs the latter must resolve
    /// locally, not through a remote resolver.
    fn can_refresh(&self) -> bool {
        self.resolves_over_the_network()
    }

    async fn published_key_types(
        &self,
        did: &str,
        purpose: ProofPurpose,
    ) -> Result<Vec<KeyType>, DataIntegrityError> {
        // A did:key is one key, so it publishes one algorithm and no proof
        // set requirement follows from it.
        let Some(doc) = self.signer_document(did).await? else {
            return Ok(Vec::new());
        };
        Ok(super::purpose::published_key_types(&doc, did, purpose))
    }
}

#[cfg(test)]
mod tests {
    use super::declared_key_type;
    use crate::keys::KeyType as LocalKeyType;
    use affinidi_did_common::verification_method::VerificationMethod;
    use affinidi_secrets_resolver::secrets::KeyType;

    /// A verification method carrying `key_type`'s public multicodec prefix.
    fn vm_with(key_type: LocalKeyType, payload_len: usize) -> VerificationMethod {
        let mut bytes = key_type.multicodec_public().to_vec();
        bytes.extend(std::iter::repeat_n(0x42u8, payload_len));
        let mb = multibase::encode(multibase::Base::Base58Btc, &bytes);

        let mut vm: VerificationMethod = serde_json::from_value(serde_json::json!({
            "id": "did:example:alice#key-0",
            "type": "Multikey",
            "controller": "did:example:alice",
        }))
        .expect("a Multikey verification method");
        vm.property_set
            .insert("publicKeyMultibase".to_string(), serde_json::json!(mb));
        vm
    }

    /// **The regression this exists for.** An ML-DSA key must not come back
    /// labelled Ed25519.
    ///
    /// Both resolution paths used to end `ResolvedKey::new(KeyType::Ed25519,
    /// bytes)` unconditionally. That is not a rejection — the key is extracted
    /// successfully and handed to the verifier under the wrong algorithm, so a
    /// "this suite needs different checking" problem presents as "this Ed25519
    /// signature is invalid", which points at the signature rather than the
    /// key.
    #[test]
    fn an_ml_dsa_key_is_not_reported_as_ed25519() {
        // FIPS 204 public key sizes, so the fixture is the real shape.
        let vm44 = vm_with(LocalKeyType::MlDsa44, 1312);
        assert_eq!(
            declared_key_type(&vm44, "did:example:alice#key-0").expect("ML-DSA-44 is recognised"),
            KeyType::MlDsa44,
        );

        let vm65 = vm_with(LocalKeyType::MlDsa65, 1952);
        assert_eq!(
            declared_key_type(&vm65, "did:example:alice#key-0").expect("ML-DSA-65 is recognised"),
            KeyType::MlDsa65,
        );

        let vm87 = vm_with(LocalKeyType::MlDsa87, 2592);
        assert_eq!(
            declared_key_type(&vm87, "did:example:alice#key-0").expect("ML-DSA-87 is recognised"),
            KeyType::MlDsa87,
        );
    }

    /// The common case still reads as it always did.
    #[test]
    fn an_ed25519_key_is_still_ed25519() {
        let vm = vm_with(LocalKeyType::Ed25519, 32);
        assert_eq!(
            declared_key_type(&vm, "did:example:alice#key-0").expect("Ed25519 is recognised"),
            KeyType::Ed25519,
        );
    }

    /// An unrecognised suite is named, not defaulted.
    ///
    /// Defaulting is what produced the original defect. The operator's next
    /// step is to publish a key this build understands, and only an error that
    /// says "I cannot determine the suite" leads there.
    #[test]
    fn an_unknown_prefix_is_refused_rather_than_assumed() {
        let mut vm = vm_with(LocalKeyType::Ed25519, 32);
        // A prefix belonging to no key type this build knows.
        let mb = multibase::encode(multibase::Base::Base58Btc, [0xff, 0xfe, 0x01, 0x02]);
        vm.property_set
            .insert("publicKeyMultibase".to_string(), serde_json::json!(mb));

        let err = declared_key_type(&vm, "did:example:alice#key-0")
            .expect_err("an unknown suite must not resolve");
        let text = err.to_string();
        assert!(
            text.contains("suite cannot be determined") || text.contains("does not recognise"),
            "the error must say the suite is undetermined, not blame the signature: {text}"
        );
    }

    /// #1988: swiyu and EUDI DID documents publish P-256 keys as
    /// `publicKeyJwk`. Such a method resolves, as P-256, to a key an ES256
    /// signature verifies against — and only for the relationship it is
    /// listed under.
    #[test]
    fn a_publickeyjwk_p256_method_resolves_and_verifies_es256() {
        use crate::jws::JwsKey;
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let kp = affinidi_crypto::p256::generate(Some(&[0x51; 32])).unwrap();
        let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
        jwk.as_object_mut().unwrap().remove("d");
        let did = "did:web:issuer.example";
        let doc: affinidi_did_common::Document = serde_json::from_value(serde_json::json!({
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#assert-key-01"),
                "type": "JsonWebKey2020",
                "controller": did,
                "publicKeyJwk": jwk,
            }],
            "assertionMethod": [format!("{did}#assert-key-01")],
        }))
        .expect("a DID document");

        let vm = format!("{did}#assert-key-01");
        let resolved = key_of(&doc, did, &vm, ProofPurpose::AssertionMethod)
            .expect("a JWK P-256 assertion key resolves");
        assert_eq!(resolved.key_type, KeyType::P256);

        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#),
            URL_SAFE_NO_PAD.encode(br#"{"iss":"did:web:issuer.example"}"#)
        );
        let sig = affinidi_crypto::p256::sign(&kp.private_bytes, input.as_bytes()).unwrap();
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig));
        JwsKey::from_resolved(&resolved)
            .unwrap()
            .verify_compact(&token)
            .expect("ES256 under the resolved key");

        assert!(
            key_of(&doc, did, &vm, ProofPurpose::Authentication).is_err(),
            "listed under assertionMethod only"
        );
    }

    #[test]
    fn jwk_and_multikey_secp256k1_methods_are_secp256k1() {
        let kp = affinidi_crypto::secp256k1::generate(Some(&[0x52; 32])).unwrap();
        let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
        jwk.as_object_mut().unwrap().remove("d");
        let vm: VerificationMethod = serde_json::from_value(serde_json::json!({
            "id": "did:example:alice#k1",
            "type": "JsonWebKey2020",
            "controller": "did:example:alice",
            "publicKeyJwk": jwk,
        }))
        .unwrap();
        assert_eq!(declared_key_type(&vm, "").unwrap(), KeyType::Secp256k1);

        let mut multikey = vm_with(LocalKeyType::Ed25519, 0);
        let mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0xe7, 0x01][..], &[0x02; 33][..]].concat(),
        );
        multikey
            .property_set
            .insert("publicKeyMultibase".to_string(), serde_json::json!(mb));
        assert_eq!(
            declared_key_type(&multikey, "").unwrap(),
            KeyType::Secp256k1
        );
    }

    /// RFC 9964: an ML-DSA key published as an AKP `publicKeyJwk` resolves
    /// to its parameter set's key type, which fixes the suite it verifies;
    /// a `pub` of the wrong length for its `alg`, or a JWK carrying `priv`,
    /// does not resolve.
    #[test]
    fn an_akp_publickeyjwk_resolves_to_its_ml_dsa_parameter_set() {
        use affinidi_crypto::ml_dsa::{ParameterSet, private_jwk, public_jwk};
        let did = "did:web:issuer.example";
        let vm = format!("{did}#pq");
        let doc_with = |jwk: serde_json::Value| -> affinidi_did_common::Document {
            serde_json::from_value(serde_json::json!({
                "id": did,
                "verificationMethod": [{
                    "id": vm,
                    "type": "JsonWebKey",
                    "controller": did,
                    "publicKeyJwk": jwk,
                }],
                "assertionMethod": [vm],
            }))
            .expect("a DID document")
        };
        for (set, key_type) in [
            (ParameterSet::MlDsa44, KeyType::MlDsa44),
            (ParameterSet::MlDsa65, KeyType::MlDsa65),
            (ParameterSet::MlDsa87, KeyType::MlDsa87),
        ] {
            let kp = set.generate(Some(&[0x5a; 32]));
            let jwk = serde_json::to_value(public_jwk(set, &kp.public_bytes).unwrap()).unwrap();
            let resolved = key_of(
                &doc_with(jwk.clone()),
                did,
                &vm,
                ProofPurpose::AssertionMethod,
            )
            .unwrap_or_else(|e| panic!("{set}: {e}"));
            assert_eq!(resolved.key_type, key_type, "{set}");
            assert_eq!(resolved.public_key_bytes, kp.public_bytes, "{set}");

            let mut short = jwk;
            let encoded = short["pub"].as_str().unwrap().to_string();
            short["pub"] = serde_json::json!(&encoded[..encoded.len() - 8]);
            assert!(
                key_of(&doc_with(short), did, &vm, ProofPurpose::AssertionMethod).is_err(),
                "{set}: a key of the wrong length"
            );

            let private = serde_json::to_value(private_jwk(set, &[0x5a; 32])).unwrap();
            assert!(
                key_of(&doc_with(private), did, &vm, ProofPurpose::AssertionMethod).is_err(),
                "{set}: a private JWK"
            );
        }
    }

    #[test]
    fn a_method_with_no_key_material_names_both_forms() {
        let vm: VerificationMethod = serde_json::from_value(serde_json::json!({
            "id": "did:example:alice#k1",
            "type": "JsonWebKey2020",
            "controller": "did:example:alice",
        }))
        .unwrap();
        let err = declared_key_type(&vm, "").unwrap_err().to_string();
        assert!(err.contains("neither"), "{err}");
    }

    use super::*;

    /// A P-256 or secp256k1 `did:key` — what an ES256 / ES256K holder or
    /// issuer is named by (#1988) — resolves locally to the same key.
    #[tokio::test]
    async fn p256_and_secp256k1_did_keys_resolve_to_their_key() {
        use crate::jws::JwsKey;
        let p256 = affinidi_crypto::p256::generate(Some(&[0x61; 32])).unwrap();
        let k256 = affinidi_crypto::secp256k1::generate(Some(&[0x62; 32])).unwrap();
        for (kt, public) in [
            (KeyType::P256, p256.public_bytes.clone()),
            (KeyType::Secp256k1, k256.public_bytes.clone()),
        ] {
            let key = JwsKey::from_resolved(&ResolvedKey::new(kt, public)).unwrap();
            let did = key.did_key();
            let id = did.strip_prefix("did:key:").unwrap();
            let resolved = TrustTaskVmResolver::did_key_only()
                .resolve_vm_for_purpose(&format!("{did}#{id}"), ProofPurpose::AssertionMethod)
                .await
                .unwrap_or_else(|e| panic!("{kt:?} did:key resolves: {e}"));
            assert_eq!(resolved.key_type, kt);
            assert_eq!(JwsKey::from_resolved(&resolved).unwrap(), key);
        }
    }

    /// `did:key` never needs the network, so the `did:key`-only resolver and a
    /// network-capable one must agree on it — and the fast path must come
    /// first, or a misconfigured resolver would break the common case.
    #[tokio::test]
    async fn did_key_resolves_with_no_resolver_configured() {
        // did:key for the all-0x11 Ed25519 seed.
        let sk = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]);
        let mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0xed, 0x01][..], &sk.verifying_key().to_bytes()[..]].concat(),
        );
        let vm = format!("did:key:{mb}#{mb}");

        let key = TrustTaskVmResolver::did_key_only()
            .resolve_vm_for_purpose(&vm, ProofPurpose::AssertionMethod)
            .await
            .expect("did:key resolves with no cache client");
        assert_eq!(key.public_key_bytes, sk.verifying_key().to_bytes().to_vec());
    }

    #[cfg(feature = "client")] // `affinidi_tdk` (did:peer resolution) comes with `client`
    /// A `did:peer` resolves with **no resolver configured**, which is the point.
    ///
    /// Its keys are in its identifier, so this needs no network — and a verifier configured
    /// to do no I/O should therefore accept it. Before this it did not, and a host wanting
    /// to serve a `did:peer` room had to turn on network resolution it never used.
    ///
    /// A `did:peer:2` is used rather than a `did:peer:0` because that is the shape a room
    /// needs: only numalgo 2 carries a service block, which is how a room advertises the
    /// mediator its members reach its owner through.
    #[tokio::test]
    async fn did_peer_resolves_with_no_resolver_configured() {
        use affinidi_tdk::dids::{DID, KeyType};

        let (did, secrets) = DID::generate_did_peer(
            vec![
                (
                    affinidi_tdk::dids::PeerKeyRole::Verification,
                    KeyType::Ed25519,
                ),
                (affinidi_tdk::dids::PeerKeyRole::Encryption, KeyType::X25519),
            ],
            None,
        )
        .expect("mint a did:peer");

        let vm = format!("{did}#key-1");
        let resolved = TrustTaskVmResolver::did_key_only()
            .resolve_vm_for_purpose(&vm, ProofPurpose::AssertionMethod)
            .await
            .expect("a did:peer carries its keys in its identifier, so this needs no network");

        // The same key the minting side holds — resolution is not merely succeeding, it is
        // returning the right bytes.
        let expected = secrets
            .iter()
            .find(|s| s.id.ends_with("#key-1"))
            .expect("the verification secret");
        assert_eq!(
            resolved.public_key_bytes,
            expected.get_public_bytes(),
            "the resolved key must be the one the DID names"
        );
    }

    /// VTI-B065: an oversized `did:peer` is refused before it is parsed.
    #[tokio::test]
    async fn an_oversized_did_peer_is_refused_before_parsing() {
        let did = format!("did:peer:2.Vz{}", "6".repeat(super::MAX_DID_PEER_LEN));
        let err = TrustTaskVmResolver::did_key_only()
            .resolve_vm_for_purpose(&format!("{did}#key-1"), ProofPurpose::AssertionMethod)
            .await
            .expect_err("an oversized did:peer must be refused");
        assert!(err.to_string().contains("limit"), "{err}");
    }

    /// The refusal has to say *why* it refused, because "did not resolve" and
    /// "this verifier will not resolve that method" send an operator to
    /// completely different places.
    #[tokio::test]
    async fn a_did_key_only_resolver_names_its_own_limit() {
        let err = TrustTaskVmResolver::did_key_only()
            .resolve_vm_for_purpose(
                "did:webvh:QmScid:example.com:glenn#key-0",
                ProofPurpose::AssertionMethod,
            )
            .await
            .expect_err("did:webvh needs a resolver");
        let msg = err.to_string();
        assert!(
            msg.contains("did:key only"),
            "the error must name the configuration, got: {msg}"
        );
    }

    /// The resolver is what decides which methods may sign, so a Trust Task
    /// proof naming a `did:webvh` key must be *refused for that reason* by the
    /// narrow verifier — not quietly accepted, and not refused as a bad
    /// signature. Those are three different operator problems.
    #[tokio::test]
    async fn a_did_webvh_proof_is_refused_by_the_narrow_verifier_for_the_right_reason() {
        use trust_tasks_rs::TrustTask;

        let doc: TrustTask<serde_json::Value> = serde_json::from_value(serde_json::json!({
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

        let err = crate::trust_task_proof::verify::verify_trust_task_proof(&doc)
            .await
            .expect_err("did:key-only cannot resolve a did:webvh key");
        let cause = err.cause().unwrap_or_default();
        assert!(
            cause.contains("did:key only"),
            "the operator-facing cause must name the resolver's configuration, not the \
             signature, got: {cause}"
        );
    }

    fn ed25519_did_key(seed: u8) -> String {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mb = multibase::encode(
            multibase::Base::Base58Btc,
            [&[0xed, 0x01][..], &sk.verifying_key().to_bytes()[..]].concat(),
        );
        format!("did:key:{mb}")
    }

    /// VTI-KEY-022, did:key: its one key is authorised for every signing
    /// purpose, and only that method URI names it.
    #[tokio::test]
    async fn a_did_key_resolves_for_every_signing_purpose_and_only_as_itself() {
        let did = ed25519_did_key(0x21);
        let id = did.strip_prefix("did:key:").unwrap();
        let vm = format!("{did}#{id}");
        let r = TrustTaskVmResolver::did_key_only();
        for purpose in ProofPurpose::ALL {
            r.resolve_vm_for_purpose(&vm, purpose)
                .await
                .unwrap_or_else(|e| panic!("did:key for {purpose}: {e}"));
        }
        let err = r
            .resolve_vm_for_purpose(&format!("{did}#key-0"), ProofPurpose::Authentication)
            .await
            .expect_err("a did:key has no #key-0");
        assert!(
            err.to_string().contains("not the did:key's own key"),
            "{err}"
        );
    }

    #[cfg(feature = "client")] // `affinidi_tdk` (did:peer resolution) comes with `client`
    /// VTI-KEY-022, did:peer: a V key is listed under authentication and
    /// assertionMethod only, and an E key under keyAgreement only — so the
    /// E key signs for nothing and the V key cannot invoke a capability.
    #[tokio::test]
    async fn a_did_peer_key_resolves_only_for_its_relationships() {
        use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
        let (did, _) = DID::generate_did_peer(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            None,
        )
        .expect("mint a did:peer");
        let r = TrustTaskVmResolver::did_key_only();
        let v = format!("{did}#key-1");
        let e = format!("{did}#key-2");

        for purpose in [ProofPurpose::Authentication, ProofPurpose::AssertionMethod] {
            r.resolve_vm_for_purpose(&v, purpose)
                .await
                .unwrap_or_else(|err| panic!("V key for {purpose}: {err}"));
        }
        let err = r
            .resolve_vm_for_purpose(&v, ProofPurpose::CapabilityInvocation)
            .await
            .expect_err("a V key is not a capabilityInvocation key");
        assert!(
            err.to_string()
                .contains("not listed under capabilityInvocation"),
            "{err}"
        );

        for purpose in ProofPurpose::ALL {
            let err = r
                .resolve_vm_for_purpose(&e, purpose)
                .await
                .expect_err("a key-agreement key signs for nothing");
            assert!(err.to_string().contains("not listed under"), "{err}");
            assert!(
                !err.to_string().contains(&did),
                "no DID in the refusal: {err}"
            );
        }
    }

    #[cfg(feature = "client")] // `affinidi_tdk` (did:peer resolution) comes with `client`
    /// End to end: a Trust Task proof declaring a purpose its key is not
    /// listed under is refused, although the signature itself is genuine.
    #[tokio::test]
    async fn a_trust_task_proof_for_the_wrong_purpose_is_refused() {
        use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
        use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
        use trust_tasks_rs::TrustTask;

        let (did, secrets) =
            DID::generate_did_peer(vec![(PeerKeyRole::Verification, KeyType::Ed25519)], None)
                .expect("mint a did:peer");
        let secret = secrets.into_iter().next().expect("the V key");
        let unsigned = serde_json::json!({
            "id": "urn:uuid:11111111-1111-4111-8111-111111111112",
            "type": "https://trusttasks.org/spec/vta/contexts/create/1.0",
            "issuer": did,
            "recipient": "did:key:z6MkVta",
            "payload": {},
        });
        let verify = |purpose: &'static str| {
            let unsigned = unsigned.clone();
            let secret = secret.clone();
            async move {
                let proof = DataIntegrityProof::sign(
                    &unsigned,
                    &secret,
                    SignOptions::new().with_proof_purpose(purpose),
                )
                .await
                .expect("sign");
                let mut doc = unsigned;
                doc["proof"] = serde_json::to_value(proof).unwrap();
                let doc: TrustTask<serde_json::Value> = serde_json::from_value(doc).unwrap();
                crate::trust_task_proof::verify::verify_trust_task_proof_with(
                    &doc,
                    &TrustTaskVmResolver::did_key_only(),
                )
                .await
            }
        };
        verify("authentication")
            .await
            .expect("listed under authentication");
        verify("assertionMethod")
            .await
            .expect("listed under assertionMethod");
        assert!(verify("capabilityInvocation").await.is_err());
        assert!(verify("keyAgreement").await.is_err());
    }

    #[test]
    fn the_debug_rendering_says_whether_it_can_reach_the_network() {
        let s = format!("{:?}", TrustTaskVmResolver::did_key_only());
        assert!(s.contains("network_resolution: false"), "got {s}");
    }

    /// `refresh_document` replaces a cached document whether or not this
    /// resolver was the one handed it, so a verifier asking before it verifies
    /// resolves the current document (#3358 review L1), and drops it when the
    /// host does not answer; a DID not cached is left alone, and a resolver
    /// with no network refreshes nothing.
    #[tokio::test]
    async fn refresh_document_replaces_or_drops_a_cached_document() {
        use super::super::purpose::PurposeVmResolver;

        let host = crate::did_refresh::scripted_host::ScriptedHost::default();
        let cache = host.client().await;
        let (did, down) = (
            "did:web:refresh-now.example",
            "did:web:refresh-down.example",
        );
        for did in [down, did] {
            host.serve(Some(affinidi_did_common::Document::new(did).unwrap()));
            cache.resolve(did).await.unwrap();
        }

        let resolver = super::TrustTaskVmResolver::new(cache.clone());
        assert!(resolver.can_refresh(), "a network resolver can refresh");
        assert!(!super::TrustTaskVmResolver::did_key_only().can_refresh());
        assert!(resolver.refresh_document(did).await, "fetched again");
        assert!(!resolver.refresh_document(did).await, "fetched just now");
        assert!(cache.resolve(did).await.unwrap().cache_hit);

        host.serve(None);
        assert!(resolver.refresh_document(down).await, "dropped");
        assert!(!resolver.refresh_document(down).await, "nothing left");
        assert!(cache.resolve(down).await.is_err());
        assert!(
            !super::TrustTaskVmResolver::did_key_only()
                .refresh_document(did)
                .await
        );
    }

    /// A caller outside the crate reads a signer's document, `keyRoles` and
    /// `keyAssurance` included, from the same resolver that verified its proof;
    /// a `did:key` has none, and a resolver without a network fails closed for
    /// any other method.
    #[tokio::test]
    async fn the_signer_document_carries_the_members_outside_the_core_model() {
        use affinidi_did_resolver_cache_sdk::DIDCacheClient;
        use affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder;

        let key = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        let mut doc = serde_json::to_value(cache.resolve(key).await.unwrap().doc).unwrap();
        let did = format!("did:web:signer-document-{}.example", std::process::id());
        doc["id"] = serde_json::json!(did);
        doc["keyAssurance"] = serde_json::json!({ "level": 2 });
        doc["keyRoles"] = serde_json::json!({ "operational": ["#key-1"] });
        cache
            .add_did_document(&did, serde_json::from_value(doc).unwrap())
            .await;

        let resolver = super::TrustTaskVmResolver::new(cache);
        let read = resolver
            .signer_document_value(&did)
            .await
            .unwrap()
            .expect("a document");
        assert_eq!(read["keyAssurance"]["level"], 2);
        assert_eq!(read["keyRoles"]["operational"][0], "#key-1");
        assert_eq!(resolver.signer_document_value(key).await.unwrap(), None);
        assert!(
            super::TrustTaskVmResolver::did_key_only()
                .signer_document_value(&did)
                .await
                .is_err()
        );
    }
}
