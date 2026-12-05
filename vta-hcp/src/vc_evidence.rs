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
//!   cannot change what the proof covers (HCP 14.2).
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
//!   most [`MAX_CREDENTIAL_BYTES`] serialized, a status list at most
//!   [`MAX_STATUS_LIST_BITS`] entries.
//!
//! Every failure fails closed. Nothing about a credential, its proof or its
//! status list is logged above `debug`, and no key material is logged at all.

use std::sync::Arc;

use affinidi_data_integrity::{DataIntegrityProof, VerifyOptions, crypto_suites::CryptoSuite};
use affinidi_status_list::{BitstringStatusList, StatusPurpose};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde_json::{Map, Value, json};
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
const VALID_FROM_SKEW: Duration = Duration::minutes(5);

/// `assertion.declarationType` for a credential's issuer (HCP 4.4).
pub const ISSUER_ATTESTED: &str = "issuer-attested";

/// The `message` refusing an `issuer-attested` write with no content
/// credential: this provider takes an issuer's word only as a credential it
/// can verify (HCP 4.4 permits more; the VTA narrows it, hcp.md §6).
pub const ISSUER_ATTESTED_NEEDS_CREDENTIAL: &str =
    "this provider accepts issuer-attested entries only with a content credential";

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
}

impl CredentialSources {
    /// Sources over `vm` (verification methods, resolved for a purpose) and
    /// `status`.
    #[must_use]
    pub fn new(vm: Arc<dyn PurposeVmResolver>, status: Option<Arc<dyn StatusLists>>) -> Self {
        Self { vm, status }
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

/// What a verified credential establishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCredential {
    /// The issuer DID.
    pub issuer: String,
    /// `credentialSubject.id`, where the credential names one.
    pub subject_id: Option<String>,
    /// `validUntil`, where the credential has one.
    pub valid_until: Option<DateTime<Utc>>,
}

/// The issuer of `credential`: `issuer` as a string, or its `id`.
#[must_use]
pub fn credential_issuer(credential: &Value) -> Option<&str> {
    let issuer = credential.get("issuer")?;
    issuer
        .as_str()
        .or_else(|| issuer.get("id").and_then(Value::as_str))
}

fn instant(credential: &Value, member: &str) -> Result<Option<DateTime<Utc>>, Failure> {
    match credential.get(member) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|t| Some(t.with_timezone(&Utc)))
            .ok_or(Failure::Validity),
    }
}

/// `credential`'s `validUntil`, where it has a readable one.
#[must_use]
pub fn credential_valid_until(credential: &Value) -> Option<DateTime<Utc>> {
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
fn check_form(credential: &Value, now: DateTime<Utc>) -> Result<String, Failure> {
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
    if valid_from.is_some_and(|from| from > now + VALID_FROM_SKEW)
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
    now: DateTime<Utc>,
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
    let key = vm
        .resolve_vm_for_purpose(&proof.verification_method, ProofPurpose::AssertionMethod)
        .await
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
    status: Option<&dyn StatusLists>,
) -> Result<(), Failure> {
    let Some(value) = credential.get("credentialStatus") else {
        return Ok(());
    };
    let entries = status_entries(value)?;
    let status = status.ok_or(Failure::Status)?;
    for entry in entries {
        let list = status.fetch(entry.url, issuer).await.map_err(|e| {
            tracing::debug!(error = %e, "credential status list not obtained");
            Failure::Status
        })?;
        if list.purpose != entry.purpose
            || list.size == 0
            || list.size > MAX_STATUS_LIST_BITS
            || entry.index >= list.size
            || list.encoded_list.is_empty()
            || list.encoded_list.len() > MAX_ENCODED_LIST_CHARS
        {
            return Err(Failure::Status);
        }
        let purpose = match entry.purpose {
            "revocation" => StatusPurpose::Revocation,
            _ => StatusPurpose::Suspension,
        };
        let bits = BitstringStatusList::decode(&list.encoded_list, list.size, purpose)
            .map_err(|_| Failure::Status)?;
        if bits.get(entry.index).map_err(|_| Failure::Status)? {
            return Err(Failure::Status);
        }
    }
    Ok(())
}

/// Verify `credential` whole, as the VC Evidence Profile requires of a
/// content credential (HCP 14.5 to 14.7): its form and pinned contexts, its
/// validity period at `now`, its `eddsa-rdfc-2022` proof by its DID issuer's
/// `assertionMethod` key, and its status. The first check failed is the
/// answer; `sources` absent fails the verification method.
pub async fn verify_credential(
    credential: &Value,
    sources: Option<&CredentialSources>,
    now: DateTime<Utc>,
) -> Result<VerifiedCredential, Failure> {
    let issuer = check_form(credential, now)?;
    let sources = sources.ok_or(Failure::VerificationMethod)?;
    verify_proof(credential, &issuer, &*sources.vm, now).await?;
    check_status(credential, &issuer, sources.status.as_deref()).await?;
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
pub(crate) async fn verify_evidence(
    ctx: &HcpCtx<'_>,
    write: &mut Value,
    shape: &Shape,
    writer: Writer<'_>,
) -> Result<(), HcpError> {
    let now = ctx.now();
    let sources = ctx.credentials();
    let stamp =
        |result: &str| json!({ "result": result, "at": crate::entries::at(now), "by": "provider" });
    if let Some((i, issuer)) = &shape.content {
        match writer {
            Writer::Client(vid) if vid.as_str() == issuer => {}
            _ => return Err(HcpError::NotPermitted(NotPermittedCause::NotIssuer)),
        }
        let credential = write["evidence"][*i]["credential"].clone();
        let verified = verify_credential(&credential, sources, now)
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
            .map(|s| DateTime::parse_from_rfc3339(s).map(|t| t.with_timezone(&Utc)));
        if let (Some(Ok(asserted)), Some(cred_until)) = (asserted_until, verified.valid_until)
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
        let result = match verify_credential(&credential, sources, now).await {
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
    Ok(())
}
