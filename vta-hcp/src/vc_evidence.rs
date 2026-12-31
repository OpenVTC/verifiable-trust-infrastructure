//! The VC Evidence Profile (HCP 14; hcp-plan.md §3.4, phase H3): verifying
//! the W3C Verifiable Credentials an entry carries in `evidence`, and the
//! acceptance rules for a write that carries them.
//!
//! Requirements:
//!
//! - HCP 14.5: a content credential is secured with an embedded Data Integrity
//!   proof, cryptosuite `eddsa-rdfc-2022`, the one mechanism every conforming
//!   provider verifies. It is the only one this provider verifies: any other
//!   (`eddsa-jcs-2022`, `ecdsa-sd-2023`, an `EnvelopedVerifiableCredential`, a
//!   proof set) is a mechanism it does not verify, so a content credential
//!   secured with it is `credential-invalid` and a supporting one is kept as
//!   `failed` (HCP 14.5, 14.8).
//! - JSON-LD contexts are pinned ([`PINNED_CONTEXTS`]): canonicalization runs
//!   over contexts bundled in `affinidi-rdf-encoding`, safe-mode expansion,
//!   and nothing is fetched. A credential naming any other context, or an
//!   inline one, is refused before the proof is checked, so an issuer cannot
//!   make the provider dereference a URL, and a substituted context version
//!   cannot change what the proof covers (HCP 14.2). `@context` appears only
//!   at the top and in the proof: a nested one (inside `credentialSubject`,
//!   say) is refused too.
//! - What the checks read is what the proof covers ([`check_terms`]): the
//!   proof is over the RDF dataset, the checks over JSON members, and a
//!   member written under its absolute IRI (`https://www.w3.org/2018/
//!   credentials#validUntil`) or a compact IRI canonicalizes the same as the
//!   term while hiding it from a JSON read. So every key at every depth is a
//!   plain term or one of `@id`, `@type`, `@value`; no value is `null` and no
//!   array is empty (both dropped from the signed dataset). A key that could
//!   hide `credentialStatus` fails as `status`, one that could hide the
//!   validity period as `validity period`, any other as `credential form`.
//! - HCP 14.6: the issuer is a DID, resolved through the VTA's DID resolver to
//!   the verification method the proof names, which must be under the issuer
//!   DID and authorized by its DID document for `assertionMethod`
//!   (VTI-KEY-022), with an Ed25519 key. The proof purpose is
//!   `assertionMethod`.
//! - VC Data Model 2.0: `validFrom` is not in the future (five minutes of
//!   skew) and `validUntil` has not passed.
//! - HCP 14.7: a `credentialStatus` must be a Bitstring Status List v1.0
//!   `BitstringStatusListEntry` with purpose `revocation` or `suspension`. The
//!   status list is fetched whole through the VTA's status-list resolver
//!   ([`StatusLists`]; `vta-vault`'s hardened foreign-fetch client: HTTPS
//!   only, public addresses only, no redirects, a finite timeout and a capped
//!   body), its own Data Integrity proof verified and its issuer bound to the
//!   credential's. A set bit, an unsupported mechanism, or a list that cannot
//!   be obtained fails the credential. The failure detail is `status` and
//!   never names the list or the index (HCP 5.5).
//! - HCP 4.2.2: the provider sets `verification` itself, never from a request
//!   ([`shape`] strips it), and only on a credential it verified.
//! - Bounded input: at most [`MAX_EVIDENCE_ITEMS`] items, each credential at
//!   most [`MAX_CREDENTIAL_BYTES`] serialized and [`MAX_DEPTH`] deep, a status
//!   list at most [`MAX_STATUS_LIST_BITS`] entries.
//! - Bounded work per write ([`Budget`]): the outbound fetches one write can
//!   cause go to hosts its credentials name, so a write gets at most
//!   [`MAX_STATUS_FETCHES_PER_WRITE`] status-list fetches (each URL fetched
//!   once per write), [`MAX_RESOLUTIONS_PER_WRITE`] distinct verification
//!   methods resolved, and [`WRITE_VERIFICATION_DEADLINE`] in all. The content
//!   credential is verified first; whatever is over budget fails (a
//!   supporting credential is kept as `failed`).
//!
//! Every failure fails closed. Nothing about a credential, its proof or its
//! status list is logged above `debug`, and no key material is logged at all.

use std::sync::Arc;

use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, crypto_suites::CryptoSuite};
use affinidi_status_list::{BitstringStatusList, StatusPurpose};
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use std::time::{Duration, SystemTime};
use vta_sdk::trust_task_proof::{ProofPurpose, PurposeVmResolver};

use crate::ctx::{HcpCtx, Vid};
use crate::error::{HcpError, NotPermittedCause};

/// The VC Evidence Profile's identifier, and the `content.profile` of an
/// entry whose content is a credential (HCP 1.7, 14.1).
pub const VC_EVIDENCE_PROFILE: &str = "https://hcp.example/spec/profiles/vc-evidence/2.0";

/// The evidence `type` of a W3C Verifiable Credential (HCP 4.2.2).
pub const VERIFIABLE_CREDENTIAL: &str = "verifiable-credential";

/// The JSON-LD contexts a credential may name: VC Data Model 2.0 (which
/// carries the Data Integrity terms) and Data Integrity 2.0. Each is bundled
/// in `affinidi-rdf-encoding`, so canonicalization never fetches one.
pub const PINNED_CONTEXTS: &[&str] = &[
    "https://www.w3.org/ns/credentials/v2",
    "https://w3id.org/security/data-integrity/v2",
];

/// The VC Data Model 2.0 base context, which must come first (VCDM 2.0
/// §4.3).
const VCDM_2: &str = "https://www.w3.org/ns/credentials/v2";

/// The most evidence items one write may carry.
pub const MAX_EVIDENCE_ITEMS: usize = 8;

/// The largest credential verified, serialized, in bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 64 * 1024;

/// The largest status list read, in entries (as `vta-vault` reads).
pub const MAX_STATUS_LIST_BITS: usize = 1 << 22;

/// The longest `encodedList` decoded, in characters.
pub const MAX_ENCODED_LIST_CHARS: usize = 1 << 22;

/// How far in the future a `validFrom` may sit and still be accepted.
const VALID_FROM_SKEW: Duration = Duration::from_secs(5 * 60);

/// `assertion.declarationType` for a credential's issuer (HCP 4.4).
pub const ISSUER_ATTESTED: &str = "issuer-attested";

/// The `message` refusing an `issuer-attested` write with no content
/// credential: this provider takes an issuer's word only as a credential it
/// can verify (HCP 4.4 permits more; the VTA narrows it, hcp.md §6).
pub const ISSUER_ATTESTED_NEEDS_CREDENTIAL: &str =
    "this provider accepts issuer-attested entries only with a content credential";

/// The `message` refusing a revision of a `revoked` or `suspended` entry
/// that carries no verified content credential: a revision leaves either
/// state only with a new credential (HCP 4.2.4, 14.7).
pub const REVOKED_NEEDS_CREDENTIAL: &str =
    "a revoked or suspended entry is revised only with a new content credential";

/// A status list as the VTA's resolver hands it over, its own proof already
/// verified and its issuer bound to the credential's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusListDoc {
    /// The list's `encodedList`: multibase base64url of the GZIP bitstring.
    pub encoded_list: String,
    /// The number of entries in the list.
    pub size: usize,
    /// The list's `statusPurpose`.
    pub purpose: String,
}

/// Fetches a Bitstring Status List credential whole (HCP 14.7).
///
/// `vta-service` implements this over `vta-vault`'s status-list resolver: the
/// one hardened outbound client (HTTPS only, public addresses, no redirects,
/// a finite timeout, a capped body). An implementation MUST verify the list
/// credential's own proof and bind its `issuer` to `issuer` before answering,
/// and MUST fetch the list whole, never a per-credential query.
#[async_trait]
pub trait StatusLists: Send + Sync {
    /// The status list at `url`, issued by `issuer`. The error is for the
    /// log only.
    async fn fetch(&self, url: &str, issuer: &str) -> Result<StatusListDoc, String>;
}

/// What a credential is verified with: the VTA's DID resolver and,
/// optionally, its status-list resolver. Without a status resolver a
/// credential with a `credentialStatus` fails (its status cannot be kept,
/// HCP 14.7).
#[derive(Clone)]
pub struct CredentialSources {
    vm: Arc<dyn PurposeVmResolver>,
    status: Option<Arc<dyn StatusLists>>,
    cache: Option<Arc<StatusCache>>,
}

impl CredentialSources {
    /// Sources over `vm` (verification methods, resolved for a purpose) and
    /// `status`.
    #[must_use]
    pub fn new(vm: Arc<dyn PurposeVmResolver>, status: Option<Arc<dyn StatusLists>>) -> Self {
        Self {
            vm,
            status,
            cache: None,
        }
    }

    /// The same sources, keeping each status list fetched in `cache`, which
    /// disclosure reads (HCP 14.7). Without one, no entry whose content
    /// credential carries a status is disclosed (fail closed).
    #[must_use]
    pub fn with_cache(mut self, cache: Arc<StatusCache>) -> Self {
        self.cache = Some(cache);
        self
    }

    /// The status-list cache, where one is kept.
    #[must_use]
    pub fn cache(&self) -> Option<&StatusCache> {
        self.cache.as_deref()
    }
}

/// The most status lists the cache holds; the oldest fetched is dropped
/// first. Each is at most [`MAX_STATUS_LIST_BITS`] bits (512 KiB).
pub const MAX_CACHED_LISTS: usize = 128;

/// One status list as fetched, decoded, with whose it is and when it was
/// fetched.
#[derive(Clone)]
struct CachedList {
    issuer: String,
    purpose: String,
    bits: Arc<BitstringStatusList>,
    fetched_at: SystemTime,
}

/// The status lists the provider holds (HCP 14.7): each fetched whole, its
/// proof verified by the [`StatusLists`] implementation, decoded, and kept
/// by URL. Disclosure reads only this cache, never the network, so no fetch
/// is timed to a disclosure; the provider's status sweep
/// ([`refresh_statuses`]) and ingest fill it. Bounded at
/// [`MAX_CACHED_LISTS`]. The lock is never held across an await.
#[derive(Default)]
pub struct StatusCache {
    lists: std::sync::Mutex<std::collections::HashMap<String, CachedList>>,
}

impl std::fmt::Debug for StatusCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusCache").finish_non_exhaustive()
    }
}

impl StatusCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&self, url: &str) -> Option<CachedList> {
        self.lists.lock().ok()?.get(url).cloned()
    }

    fn put(&self, url: &str, list: CachedList) {
        let Ok(mut lists) = self.lists.lock() else {
            return;
        };
        if !lists.contains_key(url) && lists.len() >= MAX_CACHED_LISTS {
            let oldest = lists
                .iter()
                .min_by_key(|(_, l)| l.fetched_at)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                lists.remove(&k);
            }
        }
        lists.insert(url.to_owned(), list);
    }

    /// How many lists are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lists.lock().map_or(0, |l| l.len())
    }

    /// Whether no list is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A credential's status, as its status lists say (HCP 14.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialState {
    /// No status entry has its bit set.
    Valid,
    /// A `suspension` entry has its bit set (and no `revocation` one).
    Suspended,
    /// A `revocation` entry has its bit set.
    Revoked,
}

impl CredentialState {
    /// The `context.credentialStatus` `status` value (HCP 8.2).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Suspended => "suspended",
            Self::Revoked => "revoked",
        }
    }
}

impl std::fmt::Debug for CredentialSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialSources")
            .field("status", &self.status.is_some())
            .finish_non_exhaustive()
    }
}

/// Which check a credential failed (HCP 5.5, 14.6). Its [`detail`](Self::detail)
/// is the `credentialInvalid` message; it never names a status list or index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Failure {
    /// Not a credential this provider reads: not an object, too large, no
    /// `VerifiableCredential` type, no issuer, a malformed member.
    Form,
    /// A JSON-LD context that is not pinned, or not VC Data Model 2.0.
    Context,
    /// Secured with a mechanism this provider does not verify (HCP 14.5).
    Mechanism,
    /// The proof does not verify.
    Proof,
    /// The verification method cannot be obtained, or is not the issuer's
    /// for `assertionMethod`.
    VerificationMethod,
    /// Outside its validity period.
    Validity,
    /// Revoked, suspended, or its status cannot be established (HCP 14.7).
    Status,
}

impl Failure {
    /// The public detail.
    #[must_use]
    pub const fn detail(self) -> &'static str {
        match self {
            Self::Form => "credential form",
            Self::Context => "credential context",
            Self::Mechanism => "securing mechanism",
            Self::Proof => "proof",
            Self::VerificationMethod => "verification method",
            Self::Validity => "validity period",
            Self::Status => "status",
        }
    }
}

/// How deep a credential's JSON may nest.
pub const MAX_DEPTH: usize = 32;

/// The JSON-LD keywords a credential may use as keys besides `@context`
/// (which [`check_terms`] admits only at the top and in the proof).
const ALLOWED_KEYWORDS: &[&str] = &["@id", "@type", "@value"];

/// Whether `key` is a plain JSON-LD term: no IRI, compact IRI or keyword.
fn plain_term(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// The failure for a key that is not a plain term, named for the member it
/// could hide from the checks.
fn hidden_member(key: &str) -> Failure {
    match key.rsplit(['#', '/', ':']).next().unwrap_or(key) {
        "credentialStatus" => Failure::Status,
        "validFrom" | "validUntil" => Failure::Validity,
        _ => Failure::Form,
    }
}

/// Hold the JSON the checks read to the dataset the proof covers: every key
/// a plain term or an allowed keyword, `@context` only where `context_allowed`
/// (the top, and the proof), no `null`, no empty array, at most
/// [`MAX_DEPTH`] deep.
fn check_terms(value: &Value, depth: usize, context_allowed: bool) -> Result<(), Failure> {
    if depth > MAX_DEPTH {
        return Err(Failure::Form);
    }
    match value {
        Value::Null => Err(Failure::Form),
        Value::Array(a) if a.is_empty() => Err(Failure::Form),
        Value::Array(a) => a
            .iter()
            .try_for_each(|v| check_terms(v, depth + 1, context_allowed)),
        Value::Object(o) => {
            for (key, v) in o {
                if key == "@context" {
                    if !context_allowed {
                        return Err(Failure::Context);
                    }
                    // Its members are checked against the pins.
                    continue;
                }
                let allowed = if key.starts_with('@') {
                    ALLOWED_KEYWORDS.contains(&key.as_str())
                } else {
                    plain_term(key)
                };
                if !allowed {
                    return Err(hidden_member(key));
                }
                check_terms(v, depth + 1, depth == 0 && key == "proof")?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The longest one write's verification may take, in all.
pub const WRITE_VERIFICATION_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);
/// The most status lists one write may cause to be fetched.
pub const MAX_STATUS_FETCHES_PER_WRITE: usize = 4;
/// The most distinct verification methods one write may cause to be resolved.
pub const MAX_RESOLUTIONS_PER_WRITE: usize = 4;

/// What one write's verification may still spend on outbound work: a
/// deadline, status-list fetches (each URL once, its answer kept for the
/// write) and verification-method resolutions.
pub struct Budget {
    deadline: tokio::time::Instant,
    lists: std::collections::HashMap<(String, String), Option<Arc<StatusListDoc>>>,
    resolved: Vec<String>,
}

impl Budget {
    /// A fresh budget, ending [`WRITE_VERIFICATION_DEADLINE`] from now.
    #[must_use]
    pub fn new() -> Self {
        Self::until(tokio::time::Instant::now() + WRITE_VERIFICATION_DEADLINE)
    }

    /// A fresh budget ending at `deadline`.
    #[must_use]
    pub fn until(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            lists: std::collections::HashMap::new(),
            resolved: Vec::new(),
        }
    }

    /// How many status lists this budget has fetched.
    #[must_use]
    pub fn fetches(&self) -> usize {
        self.lists.len()
    }

    /// Whether the deadline has passed (a ready future still completes
    /// under `timeout_at`, so this is asked before starting one).
    fn spent(&self) -> bool {
        tokio::time::Instant::now() >= self.deadline
    }

    /// May `vm` be resolved: before the deadline, one already resolved or a
    /// new one within [`MAX_RESOLUTIONS_PER_WRITE`].
    fn resolve(&mut self, vm: &str) -> bool {
        if self.spent() {
            return false;
        }
        if self.resolved.iter().any(|r| r == vm) {
            return true;
        }
        if self.resolved.len() >= MAX_RESOLUTIONS_PER_WRITE {
            return false;
        }
        self.resolved.push(vm.to_owned());
        true
    }

    /// The list at `url` for `issuer`: as fetched earlier in this write, or
    /// fetched now within the budget; `None` where it cannot be had.
    async fn list(
        &mut self,
        status: &dyn StatusLists,
        url: &str,
        issuer: &str,
    ) -> Option<Arc<StatusListDoc>> {
        let key = (url.to_owned(), issuer.to_owned());
        if let Some(known) = self.lists.get(&key) {
            return known.clone();
        }
        if self.lists.len() >= MAX_STATUS_FETCHES_PER_WRITE || self.spent() {
            return None;
        }
        let got = match tokio::time::timeout_at(self.deadline, status.fetch(url, issuer)).await {
            Ok(Ok(doc)) => Some(Arc::new(doc)),
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "credential status list not obtained");
                None
            }
            Err(_) => {
                tracing::debug!("credential status list not obtained within the write's deadline");
                None
            }
        };
        self.lists.insert(key, got.clone());
        got
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}

/// What a verified credential establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCredential {
    /// The issuer DID.
    pub issuer: String,
    /// `credentialSubject.id`, where the credential names one.
    pub subject_id: Option<String>,
    /// `validUntil`, where the credential has one.
    pub valid_until: Option<SystemTime>,
}

/// The issuer of `credential`: `issuer` as a string, or its `id`.
#[must_use]
pub fn credential_issuer(credential: &Value) -> Option<&str> {
    let issuer = credential.get("issuer")?;
    issuer
        .as_str()
        .or_else(|| issuer.get("id").and_then(Value::as_str))
}

fn instant(credential: &Value, member: &str) -> Result<Option<SystemTime>, Failure> {
    match credential.get(member) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(crate::clock::parse)
            .map(Some)
            .ok_or(Failure::Validity),
    }
}

/// `credential`'s `validUntil`, where it has a readable one.
#[must_use]
pub fn credential_valid_until(credential: &Value) -> Option<SystemTime> {
    instant(credential, "validUntil").ok().flatten()
}

fn strings(v: &Value) -> Option<Vec<&str>> {
    match v {
        Value::String(s) => Some(vec![s.as_str()]),
        Value::Array(a) => a.iter().map(Value::as_str).collect(),
        _ => None,
    }
}

/// The form checks, no I/O: an object within bounds, pinned contexts with
/// VC Data Model 2.0 first, a `VerifiableCredential` type, a DID issuer, one
/// `credentialSubject` object, and a validity period that holds at `now`.
fn check_form(credential: &Value, now: SystemTime) -> Result<String, Failure> {
    let obj = credential.as_object().ok_or(Failure::Form)?;
    let size = serde_json::to_vec(credential).map_or(usize::MAX, |b| b.len());
    if size > MAX_CREDENTIAL_BYTES {
        return Err(Failure::Form);
    }
    let contexts = obj
        .get("@context")
        .and_then(Value::as_array)
        .ok_or(Failure::Context)?;
    let names: Vec<&str> = contexts
        .iter()
        .map(Value::as_str)
        .collect::<Option<_>>()
        .ok_or(Failure::Context)?;
    if names.first() != Some(&VCDM_2) || names.iter().any(|c| !PINNED_CONTEXTS.contains(c)) {
        return Err(Failure::Context);
    }
    check_terms(credential, 0, true)?;
    let types = obj.get("type").and_then(strings).ok_or(Failure::Form)?;
    if types.contains(&"EnvelopedVerifiableCredential") {
        return Err(Failure::Mechanism);
    }
    if !types.contains(&"VerifiableCredential") {
        return Err(Failure::Form);
    }
    let issuer = credential_issuer(credential).ok_or(Failure::Form)?;
    if !issuer.starts_with("did:") || issuer.contains('#') {
        // Only a DID issuer can be resolved to its verification method.
        return Err(Failure::VerificationMethod);
    }
    if !obj.get("credentialSubject").is_some_and(Value::is_object) {
        return Err(Failure::Form);
    }
    let valid_from = instant(credential, "validFrom")?;
    let valid_until = instant(credential, "validUntil")?;
    if let (Some(from), Some(until)) = (valid_from, valid_until)
        && from > until
    {
        return Err(Failure::Validity);
    }
    if valid_from.is_some_and(|from| from > crate::clock::add(now, VALID_FROM_SKEW))
        || valid_until.is_some_and(|until| until <= now)
    {
        return Err(Failure::Validity);
    }
    Ok(issuer.to_owned())
}

/// Verify `credential`'s embedded proof: one `DataIntegrityProof`, cryptosuite
/// `eddsa-rdfc-2022`, purpose `assertionMethod`, by a verification method
/// under `issuer` that `vm` resolves for `assertionMethod` to an Ed25519 key,
/// over the credential less its `proof`, at `now`. Contexts are not checked
/// here ([`verify_credential`] does that first); canonicalization fails on
/// any context that is not bundled, so nothing is fetched either way.
pub async fn verify_proof(
    credential: &Value,
    issuer: &str,
    vm: &dyn PurposeVmResolver,
    now: SystemTime,
) -> Result<(), Failure> {
    verify_proof_within(credential, issuer, vm, now, &mut Budget::new()).await
}

async fn verify_proof_within(
    credential: &Value,
    issuer: &str,
    vm: &dyn PurposeVmResolver,
    now: SystemTime,
    budget: &mut Budget,
) -> Result<(), Failure> {
    let obj = credential.as_object().ok_or(Failure::Form)?;
    // A proof set or chain is a mechanism this provider does not verify.
    let proof_value = obj.get("proof").ok_or(Failure::Mechanism)?;
    if !proof_value.is_object() {
        return Err(Failure::Mechanism);
    }
    let suite = proof_value.get("cryptosuite").and_then(Value::as_str);
    if proof_value.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || suite != Some("eddsa-rdfc-2022")
    {
        return Err(Failure::Mechanism);
    }
    if let Some(ctx) = proof_value.get("@context") {
        let names = strings(ctx).ok_or(Failure::Context)?;
        if names.iter().any(|c| !PINNED_CONTEXTS.contains(c)) {
            return Err(Failure::Context);
        }
    }
    let proof: DataIntegrityProof =
        serde_json::from_value(proof_value.clone()).map_err(|_| Failure::Proof)?;
    if proof.cryptosuite != CryptoSuite::EddsaRdfc2022 {
        return Err(Failure::Mechanism);
    }
    if proof.proof_purpose != "assertionMethod" {
        return Err(Failure::Proof);
    }
    // The key must be the issuer's: checked before anything is resolved, so
    // a credential cannot make the provider resolve a foreign DID.
    let (vm_did, fragment) = proof
        .verification_method
        .split_once('#')
        .ok_or(Failure::VerificationMethod)?;
    if vm_did != issuer || fragment.is_empty() {
        return Err(Failure::VerificationMethod);
    }
    if !budget.resolve(&proof.verification_method) {
        return Err(Failure::VerificationMethod);
    }
    let key = tokio::time::timeout_at(
        budget.deadline,
        vm.resolve_vm_for_purpose(&proof.verification_method, ProofPurpose::AssertionMethod),
    )
    .await
    .map_err(|_| Failure::VerificationMethod)?
    .map_err(|e| {
        tracing::debug!(error = %e, "credential verification method not resolved");
        Failure::VerificationMethod
    })?;
    if key.key_type != affinidi_secrets_resolver::secrets::KeyType::Ed25519 {
        return Err(Failure::VerificationMethod);
    }
    let mut unsigned: Map<String, Value> = obj.clone();
    unsigned.remove("proof");
    proof
        .verify_with_public_key(
            &Value::Object(unsigned),
            &key.public_key_bytes,
            VerifyOptions::new()
                .with_allowed_suites(vec![CryptoSuite::EddsaRdfc2022])
                .with_verification_time(now),
        )
        .map_err(|e| {
            tracing::debug!(error = %e, "credential proof did not verify");
            Failure::Proof
        })
}

/// One parsed `BitstringStatusListEntry`.
struct StatusEntry<'a> {
    url: &'a str,
    index: usize,
    purpose: &'a str,
}

fn status_entries(status: &Value) -> Result<Vec<StatusEntry<'_>>, Failure> {
    let items: Vec<&Value> = match status {
        Value::Array(a) if !a.is_empty() && a.len() <= 4 => a.iter().collect(),
        Value::Object(_) => vec![status],
        _ => return Err(Failure::Status),
    };
    items
        .into_iter()
        .map(|e| {
            if e.get("type").and_then(Value::as_str) != Some("BitstringStatusListEntry") {
                return Err(Failure::Status);
            }
            let purpose = e
                .get("statusPurpose")
                .and_then(Value::as_str)
                .filter(|p| matches!(*p, "revocation" | "suspension"))
                .ok_or(Failure::Status)?;
            match e.get("statusSize") {
                None => {}
                Some(v) if v.as_u64() == Some(1) => {}
                Some(_) => return Err(Failure::Status),
            }
            let index = match e.get("statusListIndex") {
                Some(Value::String(s)) if !s.is_empty() && s.len() <= 10 => s.parse::<usize>().ok(),
                Some(Value::Number(n)) => n.as_u64().and_then(|n| usize::try_from(n).ok()),
                _ => None,
            }
            .filter(|i| *i < MAX_STATUS_LIST_BITS)
            .ok_or(Failure::Status)?;
            let url = e
                .get("statusListCredential")
                .and_then(Value::as_str)
                .filter(|u| u.starts_with("https://") && u.len() <= 2048)
                .ok_or(Failure::Status)?;
            Ok(StatusEntry {
                url,
                index,
                purpose,
            })
        })
        .collect()
}

/// Check every status entry of `credential` against its list (HCP 14.7):
/// any set bit, or any list that cannot be obtained, verified or read, is
/// [`Failure::Status`].
async fn check_status(
    credential: &Value,
    issuer: &str,
    sources: &CredentialSources,
    now: SystemTime,
    budget: &mut Budget,
) -> Result<(), Failure> {
    match credential_state_within(
        credential,
        issuer,
        sources,
        Some(INGEST_LIST_REUSE),
        now,
        budget,
    )
    .await?
    {
        CredentialState::Valid => Ok(()),
        _ => Err(Failure::Status),
    }
}

/// Fetch the list at `url` through `sources` (verified by the
/// implementation), decode it within bounds, and keep it in the cache.
async fn fetch_list(
    url: &str,
    issuer: &str,
    sources: &CredentialSources,
    now: SystemTime,
    budget: &mut Budget,
) -> Result<CachedList, Failure> {
    let status = sources.status.as_deref().ok_or(Failure::Status)?;
    let list = budget
        .list(status, url, issuer)
        .await
        .ok_or(Failure::Status)?;
    if list.size == 0
        || list.size > MAX_STATUS_LIST_BITS
        || list.encoded_list.is_empty()
        || list.encoded_list.len() > MAX_ENCODED_LIST_CHARS
    {
        return Err(Failure::Status);
    }
    let purpose = match list.purpose.as_str() {
        "revocation" => StatusPurpose::Revocation,
        "suspension" => StatusPurpose::Suspension,
        _ => return Err(Failure::Status),
    };
    let bits = BitstringStatusList::decode(&list.encoded_list, list.size, purpose)
        .map_err(|_| Failure::Status)?;
    let cached = CachedList {
        issuer: issuer.to_owned(),
        purpose: list.purpose.clone(),
        bits: Arc::new(bits),
        fetched_at: now,
    };
    if let Some(cache) = sources.cache() {
        cache.put(url, cached.clone());
    }
    Ok(cached)
}

/// The bit `entry` names in `list`, checked against the entry's purpose and
/// the credential's issuer.
fn read_bit(entry: &StatusEntry<'_>, issuer: &str, list: &CachedList) -> Result<bool, Failure> {
    if list.purpose != entry.purpose || list.issuer != issuer || entry.index >= list.bits.size() {
        return Err(Failure::Status);
    }
    list.bits.get(entry.index).map_err(|_| Failure::Status)
}

/// The fold of each entry's bit into one state: revoked over suspended over
/// valid.
fn fold_state(state: CredentialState, purpose: &str, set: bool) -> CredentialState {
    match (state, purpose, set) {
        (_, _, false) | (CredentialState::Revoked, _, _) => state,
        (_, "revocation", true) => CredentialState::Revoked,
        _ => CredentialState::Suspended,
    }
}

/// `credential`'s status (HCP 14.7), every status list read from the cache
/// where fetched within `fresh_within`, fetched (and cached) otherwise; with
/// `fresh_within` `None`, always fetched (ingest reuses one fetched within
/// [`INGEST_LIST_REUSE`]). A credential with no
/// `credentialStatus` is [`CredentialState::Valid`]; one whose status cannot
/// be established is [`Failure::Status`].
pub async fn credential_state(
    credential: &Value,
    issuer: &str,
    sources: &CredentialSources,
    fresh_within: Option<Duration>,
    now: SystemTime,
) -> Result<CredentialState, Failure> {
    credential_state_within(
        credential,
        issuer,
        sources,
        fresh_within,
        now,
        &mut Budget::new(),
    )
    .await
}

/// How long a cached list is reused at ingest rather than fetched again, so
/// that a burst of writes naming one list fetches it once.
pub const INGEST_LIST_REUSE: Duration = Duration::from_secs(5 * 60);

/// [`credential_state`], spending from `budget`.
async fn credential_state_within(
    credential: &Value,
    issuer: &str,
    sources: &CredentialSources,
    fresh_within: Option<Duration>,
    now: SystemTime,
    budget: &mut Budget,
) -> Result<CredentialState, Failure> {
    let Some(value) = credential.get("credentialStatus") else {
        return Ok(CredentialState::Valid);
    };
    let mut state = CredentialState::Valid;
    for entry in status_entries(value)? {
        let cached = fresh_within.and_then(|max_age| {
            sources
                .cache()
                .and_then(|c| c.get(entry.url))
                .filter(|l| crate::clock::since(now, l.fetched_at) <= max_age && l.issuer == issuer)
        });
        let list = match cached {
            Some(l) => l,
            None => fetch_list(entry.url, issuer, sources, now, budget).await?,
        };
        state = fold_state(state, entry.purpose, read_bit(&entry, issuer, &list)?);
    }
    Ok(state)
}

/// Whether `write`'s content credential may be disclosed at `now` as far as
/// its status goes (HCP 14.7, "Before disclosure"): it carries no
/// `credentialStatus`, or every list it names is in `cache`, fetched within
/// `interval`, and none has its bit set. Reads the cache only: a disclosure
/// never fetches. With no cache, a credential with a status is withheld.
#[must_use]
pub fn status_established(
    write: &Value,
    cache: Option<&StatusCache>,
    interval: Duration,
    now: SystemTime,
) -> bool {
    let Some(credential) = content_credential(write) else {
        return true;
    };
    let Some(value) = credential.get("credentialStatus") else {
        return true;
    };
    let (Some(cache), Some(issuer)) = (cache, credential_issuer(credential)) else {
        return false;
    };
    let Ok(entries) = status_entries(value) else {
        return false;
    };
    entries.iter().all(|entry| {
        cache
            .get(entry.url)
            .filter(|l| crate::clock::since(now, l.fetched_at) <= interval)
            .is_some_and(|l| read_bit(entry, issuer, &l) == Ok(false))
    })
}

/// Verify `credential` whole, as the VC Evidence Profile requires of a
/// content credential (HCP 14.5 to 14.7): its form and pinned contexts, its
/// validity period at `now`, its `eddsa-rdfc-2022` proof by its DID issuer's
/// `assertionMethod` key, and its status. The first check failed is the
/// answer; `sources` absent fails the verification method.
pub async fn verify_credential(
    credential: &Value,
    sources: Option<&CredentialSources>,
    now: SystemTime,
) -> Result<VerifiedCredential, Failure> {
    verify_credential_within(credential, sources, now, &mut Budget::new()).await
}

/// [`verify_credential`], spending from `budget`, which one write's
/// credentials share.
pub async fn verify_credential_within(
    credential: &Value,
    sources: Option<&CredentialSources>,
    now: SystemTime,
    budget: &mut Budget,
) -> Result<VerifiedCredential, Failure> {
    let issuer = check_form(credential, now)?;
    let sources = sources.ok_or(Failure::VerificationMethod)?;
    verify_proof_within(credential, &issuer, &*sources.vm, now, budget).await?;
    check_status(credential, &issuer, sources, now, budget).await?;
    Ok(VerifiedCredential {
        subject_id: credential
            .pointer("/credentialSubject/id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        valid_until: instant(credential, "validUntil")?,
        issuer,
    })
}

/// Who is writing, for the issuer rule (HCP 3.7, 14.6).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Writer<'a> {
    /// A Context Client, by its authenticated VID.
    Client(&'a Vid),
    /// The person, through the Management Client.
    Person,
}

/// The evidence a write carries, after [`shape`]: the index of its content
/// credential, with that credential's issuer, and of each supporting
/// credential.
#[derive(Debug, Default)]
pub(crate) struct Shape {
    content: Option<(usize, String)>,
    supports: Vec<usize>,
}

/// The index of the content evidence item of `write` (an entry's write, as
/// JSON), where its content is a credential.
fn content_index(write: &Value) -> Option<usize> {
    if write.pointer("/content/profile").and_then(Value::as_str) != Some(VC_EVIDENCE_PROFILE) {
        return None;
    }
    write
        .pointer("/content/evidence")
        .and_then(Value::as_u64)
        .and_then(|i| usize::try_from(i).ok())
}

/// The content credential of a stored write, where its content is one.
#[must_use]
pub fn content_credential(write: &Value) -> Option<&Value> {
    let i = content_index(write)?;
    let item = write.get("evidence")?.get(i)?;
    (item.get("role").and_then(Value::as_str) == Some("content"))
        .then(|| item.get("credential"))
        .flatten()
}

/// Whether the content credential of a stored write was verified here.
#[must_use]
pub fn content_verified(write: &Value) -> bool {
    content_index(write)
        .and_then(|i| write.get("evidence")?.get(i))
        .and_then(|item| item.pointer("/verification/result"))
        .and_then(Value::as_str)
        == Some("verified")
}

/// `write` with every evidence item's `verification` removed: what a request
/// for it carried, for comparing a re-delivery with what was stored.
pub(crate) fn without_verification(mut write: Value) -> Value {
    if let Some(items) = write.get_mut("evidence").and_then(Value::as_array_mut) {
        for item in items {
            if let Some(o) = item.as_object_mut() {
                o.remove("verification");
            }
        }
    }
    write
}

/// The structural rules of HCP 4.2.2 and 14.2 on `write` (a create, or the
/// revised version, as JSON), with no I/O, normalizing it as stored:
///
/// - `evidence` is a list of at most [`MAX_EVIDENCE_ITEMS`] objects; every
///   `verification` is removed (the provider sets it, HCP 4.2.2);
/// - at most one item has `role` `content`; where one does, `content` is the
///   VC Evidence Profile, names it in `content.evidence` and carries no
///   `value`, the declaration type is `issuer-attested`, the item is a
///   `verifiable-credential` with an issuer, and `assertedBy.id`, if given,
///   is that issuer, and is set to it if not (HCP 14.6);
/// - with no content item, `content` is not the VC Evidence Profile and the
///   declaration type is not `issuer-attested`
///   ([`ISSUER_ATTESTED_NEEDS_CREDENTIAL`]).
///
/// Each broken rule is `malformedRequest`, except a content credential the
/// provider cannot read at all, which is `credentialInvalid`.
pub(crate) fn shape(write: &mut Value) -> Result<Shape, HcpError> {
    let declared = write
        .pointer("/assertion/declarationType")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let profile_is_vc =
        write.pointer("/content/profile").and_then(Value::as_str) == Some(VC_EVIDENCE_PROFILE);
    let mut shape = Shape::default();
    let mut content_item: Option<usize> = None;
    match write.get_mut("evidence") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            if items.len() > MAX_EVIDENCE_ITEMS {
                return Err(HcpError::Malformed("too many evidence items"));
            }
            for (i, item) in items.iter_mut().enumerate() {
                let Some(o) = item.as_object_mut() else {
                    return Err(HcpError::Malformed("an evidence item is an object"));
                };
                o.remove("verification");
                let is_vc = o.get("type").and_then(Value::as_str) == Some(VERIFIABLE_CREDENTIAL);
                match o.get("role").and_then(Value::as_str) {
                    Some("content") => {
                        if content_item.replace(i).is_some() {
                            return Err(HcpError::Malformed(
                                "an entry carries at most one content evidence item",
                            ));
                        }
                    }
                    Some("supports") if is_vc => shape.supports.push(i),
                    Some("supports") => {}
                    _ => {
                        return Err(HcpError::Malformed(
                            "an evidence item's role is content or supports",
                        ));
                    }
                }
            }
        }
        Some(_) => return Err(HcpError::Malformed("evidence is a list")),
    }
    let Some(i) = content_item else {
        if profile_is_vc {
            return Err(HcpError::Malformed(
                "content under the VC Evidence Profile names a content evidence item",
            ));
        }
        if declared.as_deref() == Some(ISSUER_ATTESTED) {
            return Err(HcpError::Malformed(ISSUER_ATTESTED_NEEDS_CREDENTIAL));
        }
        return Ok(shape);
    };
    if !profile_is_vc
        || content_index(write) != Some(i)
        || write.pointer("/content/value").is_some()
    {
        return Err(HcpError::Malformed(
            "a content credential's entry has content.profile VC Evidence, content.evidence naming it, and no value",
        ));
    }
    if declared.as_deref() != Some(ISSUER_ATTESTED) {
        return Err(HcpError::Malformed(
            "an entry whose content is a credential is issuer-attested",
        ));
    }
    let item = &write["evidence"][i];
    if item.get("type").and_then(Value::as_str) != Some(VERIFIABLE_CREDENTIAL) {
        return Err(HcpError::CredentialInvalid(Failure::Mechanism.detail()));
    }
    let issuer = item
        .get("credential")
        .and_then(credential_issuer)
        .ok_or(HcpError::CredentialInvalid(Failure::Form.detail()))?
        .to_owned();
    match write.pointer("/record/provenance/assertedBy/id") {
        None | Some(Value::Null) => {
            let record = write
                .as_object_mut()
                .ok_or_else(|| HcpError::Internal("write".into()))?
                .entry("record")
                .or_insert_with(|| json!({}));
            if !record.is_object() {
                return Err(HcpError::Malformed("record is an object"));
            }
            let provenance = record
                .as_object_mut()
                .map(|r| r.entry("provenance").or_insert_with(|| json!({})))
                .filter(|p| p.is_object())
                .ok_or(HcpError::Malformed("record.provenance is an object"))?;
            let asserted_by = provenance
                .as_object_mut()
                .map(|p| p.entry("assertedBy").or_insert_with(|| json!({})))
                .filter(|a| a.is_object())
                .ok_or(HcpError::Malformed("assertedBy is an object"))?;
            asserted_by["id"] = json!(issuer);
        }
        Some(Value::String(given)) if *given == issuer => {}
        Some(_) => {
            return Err(HcpError::Malformed(
                "assertedBy.id is not the content credential's issuer",
            ));
        }
    }
    shape.content = Some((i, issuer));
    Ok(shape)
}

/// The issuer an `issuer-attested` entry's current version rests on, where
/// it rests on a content credential: only that issuer revises it (HCP 3.7,
/// 4.2.6: "Only an issuer revises an `issuer-attested` entry").
pub(crate) fn recorded_issuer(entry: &crate::model::EntryRecord) -> Option<String> {
    let write = serde_json::to_value(&entry.write).ok()?;
    let attested = write
        .pointer("/assertion/declarationType")
        .and_then(Value::as_str)
        == Some(ISSUER_ATTESTED);
    let issuer = content_credential(&write)
        .and_then(credential_issuer)
        .map(str::to_owned);
    match (attested, issuer) {
        (_, Some(i)) => Some(i),
        // Attested with no credential cannot be stored here; held to no one.
        (true, None) => Some(String::new()),
        (false, None) => None,
    }
}

/// Refuse a revision of `entry` by `writer` unless it is not
/// `issuer-attested` or `writer` is its recorded issuer (HCP 3.7, 4.2.6).
/// The person withdraws such an entry; they do not rewrite the issuer's
/// statement.
pub(crate) fn check_reviser(
    entry: &crate::model::EntryRecord,
    writer: Writer<'_>,
) -> Result<(), HcpError> {
    match (recorded_issuer(entry), writer) {
        (None, _) => Ok(()),
        (Some(issuer), Writer::Client(vid)) if vid.as_str() == issuer => Ok(()),
        _ => Err(HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
    }
}

/// Re-verify the credentials an imported entry carries (HCP 5.4.3: a
/// credential that fails re-verification is rejected as credential invalid;
/// 14.8): `record`'s write is shaped as a create's (every `verification`
/// dropped), its content credential verified whole ([`verify_credential`])
/// and stamped `verified`, each supporting credential stamped `verified` or
/// `failed`. No issuer rule (the person imports their own export) and no
/// subject binding (the exporter's `subject.id` is pairwise to it). `Err`
/// names the content credential's failed check; nothing is changed then.
pub(crate) async fn reverify_imported(
    ctx: &HcpCtx<'_>,
    record: &mut crate::model::EntryRecord,
) -> Result<(), HcpError> {
    let mut write = serde_json::to_value(&record.write)
        .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
    if write.get("evidence").is_none_or(Value::is_null) {
        return Ok(());
    }
    let shape = shape(&mut write)?;
    let now = ctx.now();
    let sources = ctx.credentials();
    let mut budget = Budget::new();
    let stamp =
        |result: &str| json!({ "result": result, "at": crate::entries::at(now), "by": "provider" });
    if let Some((i, _)) = &shape.content {
        let credential = write["evidence"][*i]["credential"].clone();
        verify_credential_within(&credential, sources, now, &mut budget)
            .await
            .map_err(|f| HcpError::CredentialInvalid(f.detail()))?;
        write["evidence"][*i]["verification"] = stamp("verified");
    }
    for i in &shape.supports {
        let credential = write["evidence"][*i]
            .get("credential")
            .cloned()
            .unwrap_or(Value::Null);
        let result = if verify_credential_within(&credential, sources, now, &mut budget)
            .await
            .is_ok()
        {
            "verified"
        } else {
            "failed"
        };
        write["evidence"][*i]["verification"] = stamp(result);
    }
    record.write = serde_json::from_value(write)
        .map_err(|_| HcpError::Malformed("the imported entry does not make a valid entry"))?;
    Ok(())
}

/// Verify the credentials [`shape`] found in `write` and record each outcome
/// as the item's `verification` (HCP 4.2.2, 14.6, 14.8):
///
/// - a content credential is accepted only from a Context Client
///   authenticated as its issuer (HCP 3.7, 14.6; attestation authorizations,
///   HCP 14.10, are not built), else `permissionDenied`; then it must verify
///   ([`verify_credential`]), else `credentialInvalid` naming the check; its
///   `credentialSubject.id` must be the entry's `subject.id` (HCP 14.2), and
///   the entry's `assertion.validUntil` no later than its `validUntil`, else
///   `malformedRequest`;
/// - a supporting credential is verified the same way and kept whatever the
///   outcome, `verified` or `failed` (HCP 14.8).
///
/// Answers whether another party was asked: who issued a credential, or who
/// serves its status. A caller that was made to wait for one is asked about
/// again before anything is written ([`crate::check::recheck`]).
pub(crate) async fn verify_evidence(
    ctx: &HcpCtx<'_>,
    write: &mut Value,
    shape: &Shape,
    writer: Writer<'_>,
) -> Result<bool, HcpError> {
    let now = ctx.now();
    let sources = ctx.credentials();
    let mut budget = Budget::new();
    let stamp =
        |result: &str| json!({ "result": result, "at": crate::entries::at(now), "by": "provider" });
    if let Some((i, issuer)) = &shape.content {
        match writer {
            Writer::Client(vid) if vid.as_str() == issuer => {}
            _ => return Err(HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
        }
        let credential = write["evidence"][*i]["credential"].clone();
        let verified = verify_credential_within(&credential, sources, now, &mut budget)
            .await
            .map_err(|f| HcpError::CredentialInvalid(f.detail()))?;
        let subject = write.pointer("/subject/id").and_then(Value::as_str);
        if verified.subject_id.as_deref() != subject || subject.is_none() {
            return Err(HcpError::Malformed(
                "the content credential's credentialSubject.id is not the entry's subject",
            ));
        }
        let asserted_until = write
            .pointer("/assertion/validUntil")
            .and_then(Value::as_str)
            .map(crate::clock::parse);
        if let (Some(Some(asserted)), Some(cred_until)) = (asserted_until, verified.valid_until)
            && asserted > cred_until
        {
            return Err(HcpError::Malformed(
                "assertion.validUntil is later than the content credential's validUntil",
            ));
        }
        write["evidence"][*i]["verification"] = stamp("verified");
    }
    for i in &shape.supports {
        let credential = write["evidence"][*i]
            .get("credential")
            .cloned()
            .unwrap_or(Value::Null);
        let result = match verify_credential_within(&credential, sources, now, &mut budget).await {
            Ok(_) => "verified",
            Err(f) => {
                tracing::debug!(
                    check = f.detail(),
                    "supporting credential failed verification"
                );
                "failed"
            }
        };
        write["evidence"][*i]["verification"] = stamp(result);
    }
    Ok(shape.content.is_some() || !shape.supports.is_empty())
}
