//! `VtaAuthorizationCredential` — the VC the VTA issues to a holder at
//! integration bootstrap.
//!
//! See `docs/02-vta/provision-integration.md` §"VC" for the full
//! shape. Summary:
//!
//! - `credentialSubject.adminOf.{vta, context, role}` — always present.
//! - `credentialSubject.operatorOf.{did, template}` — present when the
//!   template minted a DID for the holder.
//! - `validUntil` — short (~1h). No `credentialStatus`; revocation is
//!   ACL removal on the VTA.

use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_data_integrity::{DataIntegrityProof, SignOptions, crypto_suites::CryptoSuite};
use affinidi_secrets_resolver::secrets::{KeyType, Secret};
use affinidi_vc::{CredentialBuilder, SubjectValue, VerifiableCredential};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;

use super::{ProvisionIntegrationError, VTA_AUTHORIZATION_CONTEXT_URL};

/// Default validity window for a freshly-issued
/// `VtaAuthorizationCredential`. Operators may override via
/// `VtaAuthorizationParams::validity`. Chosen to cover a typical
/// operator-carries-bundle latency with margin; tightly bounded so a
/// leaked bundle has a short blast-radius window.
pub const DEFAULT_VALIDITY: Duration = std::time::Duration::from_secs(3_600);

/// Top-level `credentialSubject` for the VTA authorization VC.
///
/// Matches the shape declared in `contexts/vta-authorization-v1.jsonld`
/// — wire JSON uses camelCase (`adminOf`, `operatorOf`) to line up with
/// the context's term mappings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct VtaAuthorizationClaim {
    /// Subject DID — the holder's `client_did`. Serialized as `id` to
    /// match the VC Data Model 2.0 `credentialSubject.id` convention.
    pub id: String,

    /// ACL claim: "this holder is `role` within `context` at `vta`".
    pub admin_of: AdminOfClaim,

    /// Optional: "this holder operates the given agent DID, rendered
    /// from `template`". Present when the template minted an
    /// integration DID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_of: Option<OperatorOfClaim>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AdminOfClaim {
    /// The VTA's DID. Same as the VC's `issuer` — duplicated here for
    /// claim clarity ("admin of *this* VTA").
    pub vta: String,
    pub context: String,
    /// Role string matching the workspace's existing ACL vocabulary
    /// (`"admin"`, `"super_admin"`, etc.).
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct OperatorOfClaim {
    /// The agent DID the template rendered (e.g. the mediator's own
    /// `did:webvh`).
    pub did: String,
    /// Name of the template that produced this DID.
    pub template: String,
}

/// Parameters for issuing a VC.
pub struct VtaAuthorizationParams {
    pub subject: VtaAuthorizationClaim,
    pub validity: Duration,
}

impl VtaAuthorizationParams {
    pub fn new(subject: VtaAuthorizationClaim) -> Self {
        Self {
            subject,
            validity: DEFAULT_VALIDITY,
        }
    }

    pub fn with_validity(mut self, validity: Duration) -> Self {
        self.validity = validity;
        self
    }
}

/// Issue a `VtaAuthorizationCredential`, signing with the VTA's
/// `assertionMethod` key.
///
/// The resulting VC has:
/// - `@context`: VC-DM 2.0 + `vta-authorization-v1`.
/// - `type`: `["VerifiableCredential", "VtaAuthorizationCredential"]`.
/// - `issuer`: `vta_did` (the `issuer_secret`'s DID is derived from
///   `issuer_secret.id`, which must be of the form `<vta_did>#<vm-id>`).
/// - `validFrom` / `validUntil`: signed over.
/// - `proof`: Data Integrity, `eddsa-jcs-2022`, `proofPurpose =
///   "assertionMethod"`.
///
/// # Errors
///
/// - [`ProvisionIntegrationError::Parse`] if the issuer secret id is
///   not a DID URL with a `#` fragment.
/// - [`ProvisionIntegrationError::DataIntegrity`] if signing fails
///   (wrong key type, canonicalization error, etc.).
pub async fn issue_vta_authorization_credential(
    issuer_secret: &Secret,
    params: VtaAuthorizationParams,
) -> Result<VerifiableCredential, ProvisionIntegrationError> {
    issue_vta_authorization_credential_with_signer(issuer_secret, params).await
}

/// [`issue_vta_authorization_credential`] signed by any Data Integrity
/// [`Signer`](affinidi_data_integrity::signer::Signer), so an issuer whose key
/// stays in custody (the VTA's own) signs without handing over the secret. The
/// issuer is the DID of the signer's verification method, which must be a DID
/// URL with a `#` fragment.
///
/// # Errors
///
/// As [`issue_vta_authorization_credential`].
pub async fn issue_vta_authorization_credential_with_signer(
    signer: &dyn affinidi_data_integrity::signer::Signer,
    params: VtaAuthorizationParams,
) -> Result<VerifiableCredential, ProvisionIntegrationError> {
    issue_at(signer, params, affinidi_time::now()).await
}

/// [`issue_vta_authorization_credential_with_signer`] on a given clock.
async fn issue_at(
    signer: &dyn affinidi_data_integrity::signer::Signer,
    params: VtaAuthorizationParams,
    now: std::time::SystemTime,
) -> Result<VerifiableCredential, ProvisionIntegrationError> {
    // The verification method is `did:...#vm-id`; peel the DID off for `issuer`.
    let issuer_did = signer
        .verification_method()
        .split_once('#')
        .map(|(did, _)| did.to_string())
        .ok_or_else(|| {
            ProvisionIntegrationError::Parse(format!(
                "issuer verification method must be a DID URL with a '#' fragment, got '{}'",
                signer.verification_method()
            ))
        })?;
    let mut vc = unsigned_vta_authorization_credential(&issuer_did, params, now)?;

    // Sign the VC document (absent the `proof` field).
    let proof = DataIntegrityProof::sign(&vc, signer, SignOptions::new())
        .await
        .map_err(|e| ProvisionIntegrationError::DataIntegrity(format!("sign VC: {e}")))?;

    vc.proof =
        Some(serde_json::to_value(&proof).map_err(|e| {
            ProvisionIntegrationError::DataIntegrity(format!("serialize proof: {e}"))
        })?);

    Ok(vc)
}

/// A `VtaAuthorizationCredential` issued by `issuer_did` at `now`, **without**
/// a proof: the document an issuer whose key-role identity signs through its
/// attestation door (`vta/dids/attest/0.1`, VTI-VTA-009) hands to that door,
/// which adds the whole proof set. Its members are exactly those
/// [`issue_vta_authorization_credential_with_signer`] signs.
///
/// # Errors
///
/// [`ProvisionIntegrationError::DataIntegrity`] for a validity window RFC 3339
/// cannot write, or a claim that does not serialise.
pub fn unsigned_vta_authorization_credential(
    issuer_did: &str,
    params: VtaAuthorizationParams,
    now: std::time::SystemTime,
) -> Result<VerifiableCredential, ProvisionIntegrationError> {
    let issuer_did = issuer_did.to_string();
    // A window RFC 3339 cannot write is refused, not truncated.
    let out_of_range =
        || ProvisionIntegrationError::DataIntegrity("VC build: validity out of range".into());
    let valid_until = now.checked_add(params.validity).ok_or_else(out_of_range)?;
    let valid_from = rfc3339(now).ok_or_else(out_of_range)?;
    let valid_until = rfc3339(valid_until).ok_or_else(out_of_range)?;

    let subject_value = subject_to_map(&params.subject)?;

    CredentialBuilder::v2()
        .context(VTA_AUTHORIZATION_CONTEXT_URL)
        .issuer_uri(issuer_did)
        .add_type("VtaAuthorizationCredential")
        .valid_from(valid_from)
        .valid_until(valid_until)
        .subject(subject_value)
        .build()
        .map_err(|e| ProvisionIntegrationError::DataIntegrity(format!("VC build: {e}")))
}

/// A `VtaAuthorizationCredential` whose proof, validity window, type, and
/// `credentialSubject` shape have all been verified.
///
/// Constructable only via [`verify_vta_authorization_credential_against`]
/// (or the deprecated [`verify_vta_authorization_credential`]); this
/// makes it impossible to forget the proof check or the claim-shape parse
/// step. Downstream code that takes a `VerifiedAuthorizationCredential`
/// is statically guaranteed to be looking at a verified VC.
#[derive(Debug, Clone)]
pub struct VerifiedAuthorizationCredential {
    vc: VerifiableCredential,
    claim: VtaAuthorizationClaim,
}

impl VerifiedAuthorizationCredential {
    /// The verified VC.
    pub fn vc(&self) -> &VerifiableCredential {
        &self.vc
    }

    /// The parsed `credentialSubject` claim.
    pub fn claim(&self) -> &VtaAuthorizationClaim {
        &self.claim
    }

    /// Decompose into the underlying VC + parsed claim — useful for
    /// callers that need to archive the VC and act on the claim.
    pub fn into_parts(self) -> (VerifiableCredential, VtaAuthorizationClaim) {
        (self.vc, self.claim)
    }
}

/// Verify a `VtaAuthorizationCredential` using the caller's copy of the
/// issuer's public key bytes.
///
/// Checks (in order):
/// 1. `type` contains `VtaAuthorizationCredential`.
/// 2. Proof verifies against the supplied issuer pubkey.
/// 3. `validFrom` <= now + skew.
/// 4. `validUntil` > now - skew.
/// 5. `credentialSubject` parses into [`VtaAuthorizationClaim`].
///
/// Returns a [`VerifiedAuthorizationCredential`] carrying both the VC
/// and the parsed claim. There is no separate "parse claim" step; the
/// typestate guarantees verification and parsing both happened.
///
/// Reads `proof` as one object and verifies it against one key, so it
/// refuses a proof set, and it cannot tell which role the key holds. A VTA at
/// key assurance level 2 signs with every `attestation` key as a set
/// (VTI-KEY-103), and a verifier judges each proof by the issuer's DID
/// document (VTI-KEY-100 – VTI-KEY-102, VTI-KEY-222):
/// [`verify_vta_authorization_credential_against`].
#[deprecated(note = "refuses a proof set and cannot tell the key's role; use \
            verify_vta_authorization_credential_against, which judges the credential by the \
            VTA's DID document (VTI-KEY-100 - VTI-KEY-102, VTI-KEY-222)")]
pub fn verify_vta_authorization_credential(
    vc: &VerifiableCredential,
    issuer_public_key_bytes: &[u8],
    clock_skew: Duration,
) -> Result<VerifiedAuthorizationCredential, ProvisionIntegrationError> {
    if !vc.types.iter().any(|t| t == "VtaAuthorizationCredential") {
        return Err(ProvisionIntegrationError::InvalidClaim(
            "type array must include 'VtaAuthorizationCredential'".into(),
        ));
    }

    let proof_value = vc
        .proof
        .as_ref()
        .ok_or_else(|| ProvisionIntegrationError::BadProof("VC has no proof".into()))?;
    let proof: DataIntegrityProof = serde_json::from_value(proof_value.clone())
        .map_err(|e| ProvisionIntegrationError::BadProof(format!("parse proof: {e}")))?;

    // Reconstruct the VC without its `proof` field for verification.
    let mut vc_without_proof = vc.clone();
    vc_without_proof.proof = None;

    proof
        .verify_with_public_key(
            &vc_without_proof,
            issuer_public_key_bytes,
            crate::data_integrity_suites::verify_options(),
        )
        .map_err(|e| ProvisionIntegrationError::BadProof(format!("verify VC: {e}")))?;

    // Freshness check.
    check_validity_window(
        vc.valid_from.as_deref(),
        vc.valid_until.as_deref(),
        clock_skew,
    )?;

    let claim = parse_claim(vc)?;

    Ok(VerifiedAuthorizationCredential {
        vc: vc.clone(),
        claim,
    })
}

/// Verify a `VtaAuthorizationCredential` as its issuer's DID document judges
/// it: a single proof or a **proof set** (VTI-KEY-100 – VTI-KEY-102,
/// VTI-KEY-222).
///
/// `vta_did` is the issuer the caller expects, pinned out of band, and
/// `vta_document` that DID's current document (a provisioning bundle carries
/// it in `VtaTrustBundle`). Checks, in order, each refusing:
///
/// 1. `type` contains `VtaAuthorizationCredential`, and `issuer` is
///    `vta_did`, as is the document's `id` where it states one.
/// 2. The proof block is read as one proof or a set. A proof whose
///    cryptosuite is outside the accepted set
///    ([`crate::data_integrity_suites`]) is not evaluated, and at least one
///    proof must be (VTI-KEY-102). A malformed proof is refused, naming its
///    index.
/// 3. Every evaluated proof:
///    - declares `assertionMethod` and names a method of `vta_did`, so every
///      proof is by the same controller (VTI-KEY-103);
///    - names a method the document lists under `assertionMethod`
///      (VTI-KEY-100);
///    - where the document binds key roles (level 2 or 3), names a method
///      bound to `attestation` (VTI-KEY-101). A proof under the
///      `operational` key is refused. A document that declares level 2 or 3
///      but binds no `attestation` key is refused rather than judged as
///      level 1;
///    - verifies under the key the document publishes for that method, a key
///      of the proof's suite.
///
///    Every evaluated proof must pass: one failure refuses the credential,
///    whatever the others do (VTI-KEY-102).
/// 4. Where the document binds `attestation` keys of more than one algorithm,
///    the credential carries a verifying proof under each one this verifier
///    accepts a cryptosuite for, so a proof stripped from a hybrid set is
///    refused (VTI-KEY-222).
/// 5. `validFrom` / `validUntil` hold within `clock_skew`, and
///    `credentialSubject` parses as [`VtaAuthorizationClaim`].
///
/// A level-1 VTA's single `eddsa-jcs-2022` proof by its `assertionMethod` key
/// verifies exactly as before.
pub fn verify_vta_authorization_credential_against(
    vc: &VerifiableCredential,
    vta_did: &str,
    vta_document: &Value,
    clock_skew: Duration,
) -> Result<VerifiedAuthorizationCredential, ProvisionIntegrationError> {
    if !vc.types.iter().any(|t| t == "VtaAuthorizationCredential") {
        return Err(ProvisionIntegrationError::InvalidClaim(
            "type array must include 'VtaAuthorizationCredential'".into(),
        ));
    }
    if vc.issuer.id() != vta_did {
        return Err(ProvisionIntegrationError::InvalidClaim(format!(
            "the credential's issuer '{}' is not the expected VTA '{vta_did}'",
            vc.issuer.id()
        )));
    }
    // A DID document always names its subject: one that names none, or names
    // another DID, is not the pinned VTA's document.
    match vta_document.get("id").and_then(Value::as_str) {
        Some(id) if id == vta_did => {}
        Some(id) => {
            return Err(ProvisionIntegrationError::InvalidClaim(format!(
                "the DID document is of '{id}', not of the expected VTA '{vta_did}'"
            )));
        }
        None => {
            return Err(ProvisionIntegrationError::InvalidClaim(format!(
                "the DID document given for the expected VTA '{vta_did}' names no subject \
                 (`id`)"
            )));
        }
    }

    let proof_value = vc
        .proof
        .as_ref()
        .ok_or_else(|| ProvisionIntegrationError::BadProof("VC has no proof".into()))?;
    let proofs = evaluated_proofs(proof_value)?;
    let issuer = IssuerDocument::read(vta_did, vta_document)?;

    // Each proof is verified over the credential without its proof block: the
    // proofs of a set are independent (VTI-KEY-103).
    let mut unsigned = vc.clone();
    unsigned.proof = None;

    let mut failures = Vec::new();
    let mut carried = Vec::new();
    for (i, proof) in &proofs {
        match issuer.verify(proof, &unsigned) {
            Ok(key_type) => carried.push(key_type),
            Err(reason) => failures.push(format!("proof {i}: {reason}")),
        }
    }
    if !failures.is_empty() {
        return Err(ProvisionIntegrationError::BadProof(format!(
            "{} of {} evaluated proofs did not verify, and every one must (VTI-KEY-102): {}",
            failures.len(),
            proofs.len(),
            failures.join("; ")
        )));
    }
    issuer.require_published_algorithms(&carried)?;

    check_validity_window(
        vc.valid_from.as_deref(),
        vc.valid_until.as_deref(),
        clock_skew,
    )?;
    let claim = parse_claim(vc)?;
    Ok(VerifiedAuthorizationCredential {
        vc: vc.clone(),
        claim,
    })
}

/// The proofs of `proof_value`, one proof or a set, that this verifier
/// evaluates, each with its index in the block (VTI-KEY-102).
///
/// A Data Integrity proof whose cryptosuite is outside the accepted set
/// ([`crate::data_integrity_suites::is_accepted`]) is set aside. Anything else
/// that does not parse is refused, naming its index. An empty block, or one of
/// which nothing is evaluated, is refused.
fn evaluated_proofs(
    proof_value: &Value,
) -> Result<Vec<(usize, DataIntegrityProof)>, ProvisionIntegrationError> {
    let raw: Vec<&Value> = match proof_value {
        Value::Array(items) => items.iter().collect(),
        single => vec![single],
    };
    if raw.is_empty() {
        return Err(ProvisionIntegrationError::BadProof(
            "the proof block is an empty array; the credential is unsigned".into(),
        ));
    }
    let mut proofs = Vec::with_capacity(raw.len());
    for (i, v) in raw.iter().enumerate() {
        let not_evaluated = v.get("type").and_then(Value::as_str) == Some("DataIntegrityProof")
            && v.get("cryptosuite")
                .and_then(Value::as_str)
                .is_some_and(|name| {
                    CryptoSuite::try_from(name).map_or(true, |suite| {
                        !crate::data_integrity_suites::is_accepted(&suite)
                    })
                });
        if not_evaluated {
            continue;
        }
        let proof = serde_json::from_value((*v).clone()).map_err(|e| {
            ProvisionIntegrationError::BadProof(format!(
                "proof {i} did not parse as a Data Integrity proof: {e}"
            ))
        })?;
        proofs.push((i, proof));
    }
    if proofs.is_empty() {
        return Err(ProvisionIntegrationError::BadProof(
            "no proof uses a cryptosuite this verifier accepts, so none can be checked \
             (VTI-KEY-102)"
                .into(),
        ));
    }
    Ok(proofs)
}

/// The issuer's DID document, read for judging its proofs: the methods it
/// lists under `assertionMethod`, and, where it binds key roles, the methods
/// bound to `attestation`.
struct IssuerDocument<'a> {
    did: &'a str,
    document: &'a Value,
    assertion: Vec<String>,
    /// `Some` where the document binds key roles (level 2 or 3).
    attestation: Option<Vec<String>>,
}

impl<'a> IssuerDocument<'a> {
    fn read(did: &'a str, document: &'a Value) -> Result<Self, ProvisionIntegrationError> {
        // A member that is present is read as what it must be or refused:
        // never read as absent, which would judge a document by less than it
        // binds (VTI-KEY-101).
        let malformed = |member: &str| {
            ProvisionIntegrationError::InvalidClaim(format!(
                "the VTA's DID document has a malformed `{member}`"
            ))
        };
        let ids = |member: &str, list: Option<&Value>| -> Result<Vec<String>, _> {
            let Some(list) = list else {
                return Ok(Vec::new());
            };
            let list = list.as_array().ok_or_else(|| malformed(member))?;
            list.iter()
                .map(|entry| match entry {
                    Value::String(s) => Ok(absolute_id(did, s)),
                    Value::Object(o) => o
                        .get("id")
                        .and_then(Value::as_str)
                        .map(|id| absolute_id(did, id))
                        .ok_or_else(|| malformed(member)),
                    _ => Err(malformed(member)),
                })
                .collect()
        };
        let attestation = match document.get("keyRoles") {
            None => None,
            Some(Value::Object(roles)) => {
                Some(ids("keyRoles.attestation", roles.get("attestation"))?)
            }
            Some(_) => return Err(malformed("keyRoles")),
        };
        let declared = crate::key_assurance::read_declaration(document).map_err(|e| {
            ProvisionIntegrationError::InvalidClaim(format!(
                "the VTA's DID document has an unreadable keyAssurance declaration: {e}"
            ))
        })?;
        // A document claiming level 2 or 3 is judged by role, never as level 1
        // because its role binding is missing (VTI-KEY-101).
        if declared.level > crate::key_assurance::KeyAssuranceLevel::SingleKey
            && attestation.as_ref().is_none_or(Vec::is_empty)
        {
            return Err(ProvisionIntegrationError::InvalidClaim(
                "the VTA's DID document declares key assurance level 2 or 3 but binds no \
                 attestation key (VTI-KEY-101)"
                    .into(),
            ));
        }
        Ok(Self {
            did,
            document,
            assertion: ids("assertionMethod", document.get("assertionMethod"))?,
            attestation,
        })
    }

    /// The method `id` names: a `verificationMethod` entry, or one embedded in
    /// `assertionMethod`.
    fn method(&self, id: &str) -> Option<&'a Value> {
        let document: &'a Value = self.document;
        ["verificationMethod", "assertionMethod"]
            .into_iter()
            .filter_map(|list| document.get(list).and_then(Value::as_array))
            .flatten()
            .filter(|m| m.is_object())
            .find(|m| {
                m.get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|mid| absolute_id(self.did, mid) == id)
            })
    }

    /// The type and bytes of the public key the document publishes for `id`.
    fn public_key(&self, id: &str) -> Result<(KeyType, Vec<u8>), String> {
        let method = self
            .method(id)
            .ok_or_else(|| format!("verification method '{id}' not found in the DID document"))?;
        if let Some(mb) = method.get("publicKeyMultibase").and_then(Value::as_str) {
            let key = vta_signing::PublicKey::from_did_key(mb)
                .map_err(|e| format!("the key of '{id}' cannot be read: {e}"))?;
            let key_type = match key.algorithm() {
                vta_signing::Algorithm::EdDsa => KeyType::Ed25519,
                vta_signing::Algorithm::MlDsa44 => KeyType::MlDsa44,
                vta_signing::Algorithm::MlDsa65 => KeyType::MlDsa65,
                vta_signing::Algorithm::MlDsa87 => KeyType::MlDsa87,
                other => {
                    return Err(format!(
                        "the key of '{id}' is {other:?}, which signs no attestation artefact a \
                         VTA issues"
                    ));
                }
            };
            return Ok((key_type, key.as_bytes().to_vec()));
        }
        crate::node_keys::ed25519_public_key(self.did, self.document, id)
            .map(|k| (KeyType::Ed25519, k.to_vec()))
            .ok_or_else(|| format!("the key of '{id}' is neither multibase nor an Ed25519 JWK"))
    }

    /// Judge one evaluated proof (VTI-KEY-100, VTI-KEY-101, VTI-KEY-103) and
    /// verify it, answering the type of the key it verified under.
    fn verify(
        &self,
        proof: &DataIntegrityProof,
        unsigned: &VerifiableCredential,
    ) -> Result<KeyType, String> {
        if proof.proof_purpose != "assertionMethod" {
            return Err(format!(
                "proofPurpose is {}, but a credential is relied on for assertionMethod",
                proof.proof_purpose
            ));
        }
        let vm = absolute_id(self.did, &proof.verification_method);
        if vm.split_once('#').map(|(did, _)| did) != Some(self.did) {
            return Err(format!(
                "'{vm}' is not a method of the issuer {}; every proof must be by the issuer \
                 (VTI-KEY-103)",
                self.did
            ));
        }
        if !self.assertion.contains(&vm) {
            return Err(format!(
                "'{vm}' is not listed under assertionMethod in the issuer's DID document \
                 (VTI-KEY-100)"
            ));
        }
        if let Some(attestation) = &self.attestation
            && !attestation.contains(&vm)
        {
            return Err(format!(
                "'{vm}' is not bound to the attestation role, and a credential from an issuer at \
                 level 2 or 3 verifies only under an attestation key (VTI-KEY-101)"
            ));
        }
        let (key_type, key) = self.public_key(&vm)?;
        if !proof.cryptosuite.compatible_key_types().contains(&key_type) {
            return Err(format!(
                "a {} proof cannot be made by the {key_type:?} key of '{vm}'",
                proof.cryptosuite
            ));
        }
        proof
            .verify_with_public_key(
                unsigned,
                &key,
                crate::data_integrity_suites::verify_options(),
            )
            .map_err(|e| format!("verify: {e}"))?;
        Ok(key_type)
    }

    /// VTI-KEY-222: where the document binds `attestation` keys of more than
    /// one algorithm, each one a cryptosuite accepted here signs with must be
    /// the algorithm of a verified proof in `carried`.
    fn require_published_algorithms(
        &self,
        carried: &[KeyType],
    ) -> Result<(), ProvisionIntegrationError> {
        let Some(attestation) = &self.attestation else {
            return Ok(());
        };
        let mut published = Vec::new();
        for id in attestation {
            let (key_type, _) = self
                .public_key(id)
                .map_err(ProvisionIntegrationError::InvalidClaim)?;
            if !published.contains(&key_type) {
                published.push(key_type);
            }
        }
        if published.len() < 2 {
            return Ok(());
        }
        let accepted = crate::data_integrity_suites::accepted();
        for algorithm in &published {
            let checkable = accepted
                .iter()
                .any(|suite| suite.compatible_key_types().contains(algorithm));
            if checkable && !carried.contains(algorithm) {
                return Err(ProvisionIntegrationError::BadProof(format!(
                    "the VTA binds a {algorithm:?} attestation key and this verifier accepts a \
                     cryptosuite for it, but the credential carries no proof under it \
                     (VTI-KEY-222: a proof stripped from a hybrid set is refused)"
                )));
            }
        }
        Ok(())
    }
}

/// `id` made absolute under `did`: a document may list `#fragment`.
fn absolute_id(did: &str, id: &str) -> String {
    match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => id.to_string(),
    }
}

/// Parse the VC's `credentialSubject` into a typed
/// [`VtaAuthorizationClaim`]. Internal helper invoked eagerly by
/// [`verify_vta_authorization_credential`] — external consumers should
/// always go through the verified path.
pub(crate) fn parse_claim(
    vc: &VerifiableCredential,
) -> Result<VtaAuthorizationClaim, ProvisionIntegrationError> {
    // `credential_subject` is a `SubjectValue` (Single or Multiple). Our
    // VC carries exactly one subject by construction; reject anything
    // else at the type-shape layer.
    let map = match &vc.credential_subject {
        SubjectValue::Single(map) => map.clone(),
        SubjectValue::Multiple(vec) if vec.len() == 1 => vec[0].clone(),
        SubjectValue::Multiple(vec) => {
            return Err(ProvisionIntegrationError::InvalidClaim(format!(
                "expected single credentialSubject, got {}",
                vec.len()
            )));
        }
    };

    serde_json::from_value(serde_json::Value::Object(map))
        .map_err(|e| ProvisionIntegrationError::InvalidClaim(format!("parse subject: {e}")))
}

// Helpers ---------------------------------------------------------------

fn subject_to_map(
    claim: &VtaAuthorizationClaim,
) -> Result<serde_json::Map<String, Value>, ProvisionIntegrationError> {
    let v = serde_json::to_value(claim)
        .map_err(|e| ProvisionIntegrationError::Parse(format!("serialize claim: {e}")))?;
    match v {
        Value::Object(map) => Ok(map),
        other => Err(ProvisionIntegrationError::Parse(format!(
            "expected object for credentialSubject, got {other:?}"
        ))),
    }
}

/// Whole seconds, `Z`: the form these credentials have always carried.
fn rfc3339(instant: std::time::SystemTime) -> Option<String> {
    crate::tt_time::rfc3339_secs(instant).ok()
}

fn check_validity_window(
    valid_from: Option<&str>,
    valid_until: Option<&str>,
    skew: Duration,
) -> Result<(), ProvisionIntegrationError> {
    let now = affinidi_time::now();

    if let Some(vf) = valid_from {
        let parsed = affinidi_time::parse_rfc3339(vf)
            .map_err(|e| ProvisionIntegrationError::Parse(format!("validFrom: {e}")))?;
        // A skew past what the platform holds refuses rather than admits.
        if now.checked_add(skew).is_none_or(|latest| parsed > latest) {
            return Err(ProvisionIntegrationError::Expired(format!(
                "not yet valid (validFrom {vf} is in the future)"
            )));
        }
    }

    if let Some(vu) = valid_until {
        let parsed = affinidi_time::parse_rfc3339(vu)
            .map_err(|e| ProvisionIntegrationError::Parse(format!("validUntil: {e}")))?;
        if parsed.checked_add(skew).is_none_or(|end| end < now) {
            return Err(ProvisionIntegrationError::Expired(format!(
                "expired at {vu}"
            )));
        }
    }

    Ok(())
}

/// Integer seconds since the Unix epoch, for places that prefer epoch
/// time over ISO 8601 strings.
pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
// The deprecated single-proof verifier keeps its own tests until it is removed.
#[allow(deprecated)]
mod tests {
    use super::*;
    use affinidi_crypto::did_key as did_key_helpers;
    use std::time::Duration;

    /// Derive a `did:key` (Ed25519) + matching `Secret` from a fixed seed.
    /// Returns (did, secret with `id` set to `<did>#<multibase>`, raw pubkey).
    fn test_issuer(seed_byte: u8) -> (String, Secret, Vec<u8>) {
        let seed = [seed_byte; 32];
        let mut secret = Secret::generate_ed25519(None, Some(&seed));
        let pub_mb = secret.get_public_keymultibase().unwrap();
        let did = format!("did:key:{pub_mb}");
        secret.id = format!("{did}#{pub_mb}");
        let pk = secret.get_public_bytes().to_vec();
        (did, secret, pk)
    }

    fn sample_claim(subject_did: &str, vta_did: &str) -> VtaAuthorizationClaim {
        VtaAuthorizationClaim {
            id: subject_did.to_string(),
            admin_of: AdminOfClaim {
                vta: vta_did.to_string(),
                context: "prod-mediator".to_string(),
                role: "admin".to_string(),
            },
            operator_of: Some(OperatorOfClaim {
                did: "did:webvh:mediator.example.com".to_string(),
                template: "didcomm-mediator".to_string(),
            }),
        }
    }

    #[tokio::test]
    async fn issue_and_verify_round_trip() {
        let (vta_did, issuer, pk) = test_issuer(1);
        let (subject_did, _subject_secret, _) = test_issuer(2);
        let claim = sample_claim(&subject_did, &vta_did);

        let vc = issue_vta_authorization_credential(&issuer, VtaAuthorizationParams::new(claim))
            .await
            .unwrap();

        // Roundtrip through JSON — verify should still succeed on the
        // deserialized form, not just the in-memory struct.
        let json = serde_json::to_string(&vc).unwrap();
        let parsed: VerifiableCredential = serde_json::from_str(&json).unwrap();

        let verified = verify_vta_authorization_credential(
            &parsed,
            &pk,
            std::time::Duration::from_secs(60 * 5),
        )
        .expect("verify round-trip VC");

        let claim = verified.claim();
        assert_eq!(claim.id, subject_did);
        assert_eq!(claim.admin_of.vta, vta_did);
        assert_eq!(claim.admin_of.role, "admin");
        assert_eq!(
            claim.operator_of.as_ref().unwrap().did,
            "did:webvh:mediator.example.com"
        );
    }

    #[tokio::test]
    async fn tampered_claim_fails_verification() {
        let (vta_did, issuer, pk) = test_issuer(3);
        let (subject_did, _, _) = test_issuer(4);
        let claim = sample_claim(&subject_did, &vta_did);

        let mut vc =
            issue_vta_authorization_credential(&issuer, VtaAuthorizationParams::new(claim))
                .await
                .unwrap();

        // Attacker edits the role from "admin" to "super_admin".
        if let SubjectValue::Single(ref mut map) = vc.credential_subject
            && let Some(serde_json::Value::Object(admin_of)) = map.get_mut("adminOf")
        {
            admin_of.insert(
                "role".to_string(),
                serde_json::Value::String("super_admin".into()),
            );
        }

        let err =
            verify_vta_authorization_credential(&vc, &pk, std::time::Duration::from_secs(60 * 5))
                .unwrap_err();
        assert!(
            matches!(err, ProvisionIntegrationError::BadProof(_)),
            "expected BadProof, got {err:?}"
        );
    }

    #[tokio::test]
    async fn expired_vc_rejected() {
        let (vta_did, issuer, pk) = test_issuer(5);
        let (subject_did, _, _) = test_issuer(6);
        let claim = sample_claim(&subject_did, &vta_did);

        // Issued three hours ago for one: validUntil is two hours past.
        let vc = issue_at(
            &issuer,
            VtaAuthorizationParams::new(claim).with_validity(Duration::from_secs(3_600)),
            affinidi_time::now() - Duration::from_secs(3 * 3_600),
        )
        .await
        .unwrap();

        let err =
            verify_vta_authorization_credential(&vc, &pk, std::time::Duration::from_secs(60 * 5))
                .unwrap_err();
        assert!(
            matches!(err, ProvisionIntegrationError::Expired(_)),
            "expected Expired, got {err:?}"
        );
    }

    #[tokio::test]
    async fn wrong_issuer_key_rejected() {
        let (vta_did, issuer, _correct_pk) = test_issuer(7);
        let (_, _, wrong_pk) = test_issuer(8);
        let (subject_did, _, _) = test_issuer(9);
        let claim = sample_claim(&subject_did, &vta_did);

        let vc = issue_vta_authorization_credential(&issuer, VtaAuthorizationParams::new(claim))
            .await
            .unwrap();

        let err = verify_vta_authorization_credential(
            &vc,
            &wrong_pk,
            std::time::Duration::from_secs(60 * 5),
        )
        .unwrap_err();
        assert!(
            matches!(err, ProvisionIntegrationError::BadProof(_)),
            "expected BadProof on wrong key, got {err:?}"
        );
    }

    #[tokio::test]
    async fn missing_type_rejected() {
        let (vta_did, issuer, pk) = test_issuer(10);
        let (subject_did, _, _) = test_issuer(11);
        let claim = sample_claim(&subject_did, &vta_did);

        let mut vc =
            issue_vta_authorization_credential(&issuer, VtaAuthorizationParams::new(claim))
                .await
                .unwrap();

        vc.types.retain(|t| t != "VtaAuthorizationCredential");

        let err =
            verify_vta_authorization_credential(&vc, &pk, std::time::Duration::from_secs(60 * 5))
                .unwrap_err();
        assert!(
            matches!(err, ProvisionIntegrationError::InvalidClaim(_)),
            "expected InvalidClaim, got {err:?}"
        );
    }

    // Cross-reference check against affinidi-crypto's did:key helper —
    // confirms the Secret's derived pubkey matches what `did_key_helpers`
    // would decode from the same did:key string. Catches key-shape drift
    // between the two libraries.
    #[test]
    fn test_issuer_pubkey_matches_did_key_decode() {
        let (did, _, pk) = test_issuer(42);
        let decoded = did_key_helpers::did_key_to_ed25519_pub(&did).unwrap();
        assert_eq!(decoded.as_slice(), pk.as_slice());
    }

    // ─── Judged by the VTA's DID document (VTI-KEY-100 – 102, VTI-KEY-222) ──

    const SKEW: Duration = Duration::from_secs(60 * 5);
    const VTA: &str = "did:webvh:QmScid:vta.example";

    fn multikey(id: &str, multibase: &str) -> Value {
        serde_json::json!({
            "id": id, "type": "Multikey", "controller": VTA, "publicKeyMultibase": multibase
        })
    }

    /// The `vta-key-roles` template's keys under [`VTA`]: an Ed25519 and an
    /// ML-DSA-44 `attestation` key and an Ed25519 `operational` key.
    struct LevelTwo {
        ed: Secret,
        ml: Secret,
        op: Secret,
    }

    fn level_two() -> LevelTwo {
        LevelTwo {
            ed: Secret::generate_ed25519(Some(&format!("{VTA}#attest-ed")), Some(&[0x61; 32])),
            ml: Secret::generate_ml_dsa_44(Some(&format!("{VTA}#attest-mldsa")), Some(&[0x62; 32])),
            op: Secret::generate_ed25519(Some(&format!("{VTA}#oper")), Some(&[0x63; 32])),
        }
    }

    fn ml_dsa_44_multibase(secret: &Secret) -> String {
        vta_signing::PublicKey::ml_dsa(vta_signing::Algorithm::MlDsa44, secret.get_public_bytes())
            .unwrap()
            .to_multibase()
    }

    /// A level-2 VTA document as the `vta-key-roles` template shapes it.
    fn level_two_document(keys: &LevelTwo) -> Value {
        serde_json::json!({
            "id": VTA,
            "verificationMethod": [
                multikey(&keys.ed.id, &keys.ed.get_public_keymultibase().unwrap()),
                multikey(&keys.ml.id, &ml_dsa_44_multibase(&keys.ml)),
                multikey(&keys.op.id, &keys.op.get_public_keymultibase().unwrap()),
            ],
            "assertionMethod": ["#attest-ed", "#attest-mldsa"],
            "authentication": ["#oper"],
            "keyRoles": {
                "attestation": ["#attest-ed", "#attest-mldsa"],
                "operational": ["#oper"],
            },
            "keyAssurance": { "level": 2 },
        })
    }

    /// A VC from [`VTA`] whose proof block is a set made by `signers`.
    async fn signed_by(signers: &[&Secret]) -> VerifiableCredential {
        let (subject, _, _) = test_issuer(0x64);
        let mut vc = issue_vta_authorization_credential(
            signers[0],
            VtaAuthorizationParams::new(sample_claim(&subject, VTA)),
        )
        .await
        .unwrap();
        vc.proof = None;
        let signers: Vec<&dyn affinidi_data_integrity::signer::Signer> = signers
            .iter()
            .map(|s| *s as &dyn affinidi_data_integrity::signer::Signer)
            .collect();
        let proofs = DataIntegrityProof::sign_multi(&vc, &signers, SignOptions::new())
            .await
            .unwrap();
        vc.proof = Some(serde_json::to_value(&proofs).unwrap());
        vc
    }

    fn bad_proof(err: ProvisionIntegrationError) -> String {
        match err {
            ProvisionIntegrationError::BadProof(m) => m,
            other => panic!("expected BadProof, got {other:?}"),
        }
    }

    /// A level-1 VTA's one `eddsa-jcs-2022` proof by its `assertionMethod`
    /// key verifies under the document-judged verifier as it always did.
    #[tokio::test]
    async fn vti_key_101_a_level_1_single_proof_vc_still_verifies() {
        let (vta_did, issuer, _) = test_issuer(0x21);
        let (subject, _, _) = test_issuer(0x22);
        let vc = issue_vta_authorization_credential(
            &issuer,
            VtaAuthorizationParams::new(sample_claim(&subject, &vta_did)),
        )
        .await
        .unwrap();
        let mb = issuer.get_public_keymultibase().unwrap();
        let document = serde_json::json!({
            "id": vta_did,
            "verificationMethod": [{
                "id": issuer.id, "type": "Multikey", "controller": vta_did,
                "publicKeyMultibase": mb,
            }],
            "assertionMethod": [issuer.id],
        });
        let verified =
            verify_vta_authorization_credential_against(&vc, &vta_did, &document, SKEW).unwrap();
        assert_eq!(verified.claim().admin_of.vta, vta_did);
    }

    /// VTI-KEY-103 with VTI-KEY-222: a level-2 VTA's Ed25519 + ML-DSA-44 set
    /// verifies, both proofs checked against its document.
    #[tokio::test]
    async fn vti_key_222_a_level_2_proof_set_verifies() {
        let keys = level_two();
        let vc = signed_by(&[&keys.ed, &keys.ml]).await;
        assert!(vc.proof.as_ref().unwrap().is_array());
        verify_vta_authorization_credential_against(&vc, VTA, &level_two_document(&keys), SKEW)
            .expect("both attestation proofs verify");

        // The proofs of a set are independent: either order verifies.
        let mut reversed = vc.clone();
        reversed
            .proof
            .as_mut()
            .unwrap()
            .as_array_mut()
            .unwrap()
            .reverse();
        verify_vta_authorization_credential_against(
            &reversed,
            VTA,
            &level_two_document(&keys),
            SKEW,
        )
        .expect("the reversed set verifies");
    }

    /// VTI-KEY-222: a level-2 VC whose ML-DSA proof was stripped is refused,
    /// though its Ed25519 proof verifies — and the classical proof stripped
    /// instead is refused the same way.
    #[tokio::test]
    async fn vti_key_222_a_set_stripped_of_either_proof_is_refused() {
        let keys = level_two();
        let document = level_two_document(&keys);
        let vc = signed_by(&[&keys.ed, &keys.ml]).await;
        for kept in [0, 1] {
            let mut stripped = vc.clone();
            let proof = vc.proof.as_ref().unwrap()[kept].clone();
            stripped.proof = Some(serde_json::json!([proof]));
            let msg = bad_proof(
                verify_vta_authorization_credential_against(&stripped, VTA, &document, SKEW)
                    .unwrap_err(),
            );
            assert!(msg.contains("VTI-KEY-222"), "kept proof {kept}: {msg}");
        }
        // A bare Ed25519 proof object, the shape a level-1 issuer makes.
        let single = signed_by(&[&keys.ed]).await;
        let mut bare = single.clone();
        bare.proof = Some(single.proof.as_ref().unwrap()[0].clone());
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&bare, VTA, &document, SKEW).unwrap_err(),
        );
        assert!(msg.contains("VTI-KEY-222"), "{msg}");
    }

    /// VTI-KEY-100: a method that the document publishes for another use, and
    /// does not list under `assertionMethod`, makes no proof that is accepted.
    #[tokio::test]
    async fn vti_key_100_a_method_not_listed_under_assertion_method_is_refused() {
        let (_, issuer, _) = test_issuer(0x65);
        let mut issuer = issuer;
        issuer.id = format!("{VTA}#key-0");
        let mut document = serde_json::json!({
            "id": VTA,
            "verificationMethod": [multikey(&issuer.id, &issuer.get_public_keymultibase().unwrap())],
            "assertionMethod": [issuer.id],
            "authentication": [issuer.id],
        });
        let vc = signed_by(&[&issuer]).await;
        verify_vta_authorization_credential_against(&vc, VTA, &document, SKEW)
            .expect("the key is listed");

        document["assertionMethod"] = serde_json::json!([]);
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&vc, VTA, &document, SKEW).unwrap_err(),
        );
        assert!(msg.contains("VTI-KEY-100"), "{msg}");
    }

    /// VTI-KEY-101: at level 2 a credential verifies only under an
    /// `attestation` key. A proof by the `operational` key is refused, even
    /// where a misconfigured document also lists that key under
    /// `assertionMethod`, and even beside two good attestation proofs
    /// (VTI-KEY-102).
    #[tokio::test]
    async fn vti_key_101_a_proof_under_the_operational_key_is_refused() {
        let keys = level_two();
        let mut document = level_two_document(&keys);
        document["assertionMethod"] = serde_json::json!(["#attest-ed", "#attest-mldsa", "#oper"]);

        let vc = signed_by(&[&keys.op]).await;
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&vc, VTA, &document, SKEW).unwrap_err(),
        );
        assert!(msg.contains("VTI-KEY-101"), "{msg}");

        let vc = signed_by(&[&keys.ed, &keys.ml, &keys.op]).await;
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&vc, VTA, &document, SKEW).unwrap_err(),
        );
        assert!(
            msg.contains("1 of 3") && msg.contains("VTI-KEY-101"),
            "{msg}"
        );
    }

    /// VTI-KEY-102: one tampered proof refuses the set, whatever the other
    /// does.
    #[tokio::test]
    async fn vti_key_102_one_failing_proof_refuses_the_set() {
        let keys = level_two();
        let mut vc = signed_by(&[&keys.ed, &keys.ml]).await;
        let other = {
            let mut o = signed_by(&[&keys.ed, &keys.ml]).await;
            o.valid_until = Some("2099-01-01T00:00:00Z".into());
            o.proof = None;
            let signers: Vec<&dyn affinidi_data_integrity::signer::Signer> = vec![&keys.ml];
            DataIntegrityProof::sign_multi(&o, &signers, SignOptions::new())
                .await
                .unwrap()
        };
        vc.proof.as_mut().unwrap()[1]["proofValue"] =
            serde_json::to_value(&other[0]).unwrap()["proofValue"].clone();
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&vc, VTA, &level_two_document(&keys), SKEW)
                .unwrap_err(),
        );
        assert!(msg.contains("1 of 2"), "{msg}");
    }

    /// VTI-KEY-103: every proof is by the issuer. A proof naming another
    /// DID's method refuses the credential.
    #[tokio::test]
    async fn vti_key_103_a_proof_by_another_controller_is_refused() {
        let keys = level_two();
        let stranger =
            Secret::generate_ed25519(Some("did:webvh:QmOther:evil.example#k"), Some(&[0x65; 32]));
        let mut vc = signed_by(&[&keys.ed, &keys.ml]).await;
        let mut unsigned = vc.clone();
        unsigned.proof = None;
        let signers: Vec<&dyn affinidi_data_integrity::signer::Signer> = vec![&stranger];
        let extra = DataIntegrityProof::sign_multi(&unsigned, &signers, SignOptions::new())
            .await
            .unwrap();
        vc.proof
            .as_mut()
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(serde_json::to_value(&extra[0]).unwrap());
        let msg = bad_proof(
            verify_vta_authorization_credential_against(&vc, VTA, &level_two_document(&keys), SKEW)
                .unwrap_err(),
        );
        assert!(msg.contains("VTI-KEY-103"), "{msg}");
    }

    /// The issuer is the pinned VTA, and the document is that VTA's. A
    /// document declaring level 2 without binding an `attestation` key is
    /// refused rather than judged as level 1 (VTI-KEY-101).
    #[tokio::test]
    async fn the_issuer_and_the_documents_level_are_checked() {
        let keys = level_two();
        let vc = signed_by(&[&keys.ed, &keys.ml]).await;
        let document = level_two_document(&keys);

        for (expected, doc) in [
            ("did:webvh:QmOther:vta.example", document.clone()),
            (VTA, {
                let mut d = document.clone();
                d["id"] = "did:webvh:QmOther:vta.example".into();
                d
            }),
            (VTA, {
                let mut d = document.clone();
                d.as_object_mut().unwrap().remove("keyRoles");
                d
            }),
        ] {
            assert!(
                matches!(
                    verify_vta_authorization_credential_against(&vc, expected, &doc, SKEW),
                    Err(ProvisionIntegrationError::InvalidClaim(_))
                ),
                "{expected} {doc}"
            );
        }
    }

    /// A DID document names its subject: one with no `id` is not the pinned
    /// VTA's document, and is refused rather than judged.
    #[tokio::test]
    async fn a_document_that_names_no_subject_is_refused() {
        let keys = level_two();
        let vc = signed_by(&[&keys.ed, &keys.ml]).await;
        let mut document = level_two_document(&keys);
        document.as_object_mut().unwrap().remove("id");
        let err =
            verify_vta_authorization_credential_against(&vc, VTA, &document, SKEW).unwrap_err();
        assert!(
            matches!(&err, ProvisionIntegrationError::InvalidClaim(m) if m.contains("`id`")),
            "{err:?}"
        );
    }

    /// VTI-KEY-101: a `keyRoles` that is present but not an object, or an
    /// `attestation` binding or `assertionMethod` that is not a list of
    /// methods, is refused, never read as absent: read as absent, a document
    /// with no `keyAssurance` would be judged as level 1, and a proof under its
    /// operational key would verify.
    #[tokio::test]
    async fn vti_key_101_a_malformed_role_binding_is_refused_not_ignored() {
        let keys = level_two();
        let vc = signed_by(&[&keys.ed, &keys.ml]).await;
        let mut base = level_two_document(&keys);
        base.as_object_mut().unwrap().remove("keyAssurance");
        let cases: Vec<(&str, Value)> = vec![
            ("keyRoles", serde_json::json!(["#attest-ed"])),
            ("keyRoles", serde_json::json!("attestation")),
            ("keyRoles", serde_json::json!(true)),
            (
                "keyRoles.attestation",
                serde_json::json!({"keyRoles": {"attestation": "#attest-ed"}}),
            ),
            (
                "keyRoles.attestation",
                serde_json::json!({"keyRoles": {"attestation": [7]}}),
            ),
            (
                "keyRoles.attestation",
                serde_json::json!({"keyRoles": {"attestation": [{}]}}),
            ),
            (
                "assertionMethod",
                serde_json::json!({"assertionMethod": "#attest-ed"}),
            ),
        ];
        for (member, value) in cases {
            let mut doc = base.clone();
            match member {
                "keyRoles" => doc["keyRoles"] = value,
                _ => {
                    for (k, v) in value.as_object().unwrap() {
                        doc[k] = v.clone();
                    }
                }
            }
            let err =
                verify_vta_authorization_credential_against(&vc, VTA, &doc, SKEW).unwrap_err();
            assert!(
                matches!(&err, ProvisionIntegrationError::InvalidClaim(m)
                    if m.contains(&format!("`{member}`"))),
                "{member}: {err:?}"
            );
        }
    }
}
