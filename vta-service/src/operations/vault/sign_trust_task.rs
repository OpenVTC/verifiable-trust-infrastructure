//! `vault/sign-trust-task/0.1` business logic — attach an `eddsa-jcs-2022`
//! Data-Integrity proof to a Trust Task envelope, signing as the principal DID
//! of a `did-self-issued` / `didcomm-peer` vault entry (P2.4).
//!
//! Moved out of `routes/trust_tasks/vault.rs` so the route handler is a thin
//! adapter: it keeps the capability/context/step-up gates + the audit log +
//! the wire response, and maps the typed [`SignTrustTaskError`] back to the
//! canonical spec reject codes. The signable-kind check, envelope structural
//! validation, and the signing live here.
//!
//! The proof purpose is the envelope type's, never the requester's: an
//! operational document (including `auth/oob/identify`) is signed for
//! `authentication`, and only the approver/attestation types (including
//! `auth/oob/grant`) in
//! [`vta_sdk::trust_task_proof::ATTESTATION_SLUGS`] for `assertionMethod`
//! (VTI-KEY-022, VTI-KEY-106).

use serde_json::Value;

use vti_common::auth::ProofPurpose;
use vti_common::vault::VaultSecret;

use crate::error::AppError;
use crate::keys::seed_store::SeedStore;
use crate::store::KeyspaceHandle;

/// A signed envelope + the principal DID it was signed as (for the route's
/// audit log).
pub struct SignedEnvelope {
    pub signed: Value,
    pub principal_did: String,
    /// The purpose the proof was made for, decided by the envelope's `type`.
    pub proof_purpose: ProofPurpose,
}

/// Why signing failed. The route maps each onto the canonical
/// `vault/sign-trust-task/0.1` reject reason (conformance-ordered:
/// `not_signable` → `envelope_invalid` → `envelope_already_proofed` →
/// `envelope_issuer_mismatch` → `envelope_expired`).
#[non_exhaustive]
pub enum SignTrustTaskError {
    /// Entry kind carries no DID-based signing identity.
    NotSignable { kind: &'static str },
    /// `unsignedEnvelope` is not a JSON object.
    EnvelopeNotObject,
    /// A required envelope field is missing.
    EnvelopeMissingField { field: &'static str },
    /// `issuer` is present but not a string.
    IssuerNotString,
    /// `type` is not a Trust Task Type URI, so the purpose it must be signed
    /// for cannot be decided.
    TypeNotTypeUri,
    /// The envelope already carries a `proof`.
    AlreadyProofed,
    /// `envelope.issuer` != the entry's principal DID.
    IssuerMismatch {
        envelope_issuer: String,
        expected: String,
    },
    /// `expiresAt` is present but not an RFC-3339 timestamp.
    ExpiresAtNotRfc3339 { value: String },
    /// `expiresAt` is in the past.
    Expired { value: String },
    /// Internal failure (key load, sign, serialise).
    App(AppError),
}

impl From<AppError> for SignTrustTaskError {
    fn from(e: AppError) -> Self {
        SignTrustTaskError::App(e)
    }
}

/// Sign `unsigned_envelope` as `secret`'s principal, for a caller this signature
/// does not name.
///
/// The caller is judged as one with no authority here: a document that acts at
/// this VTA as the principal is refused with [`AppError::Forbidden`], whoever
/// asks. A document for another recipient is signed. Kept because it is
/// published; the `vault/sign-trust-task` Trust Task names its caller.
#[deprecated(
    note = "it names no caller, so it signs nothing that acts at this VTA: use the \
                     vault/sign-trust-task task"
)]
#[allow(clippy::too_many_arguments)]
pub async fn sign_envelope(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    seed_store: &dyn SeedStore,
    persona: crate::operations::persona::PersonaStores<'_>,
    entry_context_id: &str,
    secret: &VaultSecret,
    unsigned_envelope: &Value,
) -> Result<SignedEnvelope, SignTrustTaskError> {
    let acl_ks = keys_ks.sibling(crate::keyspaces::ACL)?;
    let standing = crate::operations::standing_documents::StandingGate::new(
        crate::operations::approvers::configured_vta_did(keys_ks),
        contexts_ks,
        &acl_ks,
        audit,
        persona,
    );
    let nobody = crate::auth::AuthClaims {
        did: "unnamed caller".into(),
        role: vti_common::acl::Role::Monitor,
        ..Default::default()
    };
    sign_envelope_for(
        keys_ks,
        imported_ks,
        contexts_ks,
        audit,
        seed_store,
        persona,
        entry_context_id,
        &nobody,
        &standing,
        secret,
        unsigned_envelope,
    )
    .await
    .map_err(|e| match e {
        SignTrustTaskError::App(AppError::Forbidden(why)) => AppError::Forbidden(format!(
            "{why}. This call names no caller: use the vault/sign-trust-task Trust Task"
        ))
        .into(),
        e => e,
    })
}

/// Validate `unsigned_envelope` against `secret`'s principal identity and
/// attach an `eddsa-jcs-2022` proof signed as that principal.
///
/// The caller has already gated capability + context scope + step-up.
pub(crate) async fn sign_envelope_for(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    seed_store: &dyn SeedStore,
    persona: crate::operations::persona::PersonaStores<'_>,
    entry_context_id: &str,
    caller: &crate::auth::AuthClaims,
    standing: &crate::operations::standing_documents::StandingGate<'_>,
    secret: &VaultSecret,
    unsigned_envelope: &Value,
) -> Result<SignedEnvelope, SignTrustTaskError> {
    // Only DID-anchored kinds carry a principal identity to sign as.
    let (principal_did, signing_key_id) = match secret {
        VaultSecret::DidSelfIssued {
            did,
            signing_key_id,
            ..
        }
        | VaultSecret::DidcommPeer {
            peer_did: did,
            signing_key_id,
            ..
        } => (did.clone(), signing_key_id.clone()),
        other => {
            return Err(SignTrustTaskError::NotSignable {
                kind: super::secret_kind_label(other.kind()),
            });
        }
    };

    // Structural validation. Per spec: id, type, issuer, recipient, issuedAt,
    // payload all required; proof must be absent.
    let envelope_obj = unsigned_envelope
        .as_object()
        .ok_or(SignTrustTaskError::EnvelopeNotObject)?;
    for field in ["id", "type", "issuer", "recipient", "issuedAt", "payload"] {
        if !envelope_obj.contains_key(field) {
            return Err(SignTrustTaskError::EnvelopeMissingField { field });
        }
    }
    // The proof purpose is decided by the document type alone (VTI-KEY-022,
    // VTI-KEY-106): an operational document is signed for `authentication`,
    // and only the approver/attestation types the registry names for
    // `assertionMethod`. The requester has no say, so a relying party that
    // refuses `assertionMethod` on operational tasks accepts what the vault
    // signs, and an operational document can never be passed off as an
    // attestation.
    let proof_purpose = envelope_obj
        .get("type")
        .and_then(|v| v.as_str())
        .and_then(|t| t.parse::<trust_tasks_rs::TypeUri>().ok())
        .map(|t| vti_common::auth::purpose_for_document_type(&t))
        .ok_or(SignTrustTaskError::TypeNotTypeUri)?;

    if envelope_obj.contains_key("proof") {
        return Err(SignTrustTaskError::AlreadyProofed);
    }

    // An approval-bearing document is signed only as the signing
    // classification allows (VTI-KEY-089, item 7a): this version of the vault
    // cannot carry the principal's user verification, so an approval is signed
    // only when it declines, a wallet sign-in document goes to the sign-in
    // gate, and the member's own-device documents are not signed here.
    if let Some(reason) =
        crate::operations::signing_classification::vault_refusal(unsigned_envelope)
    {
        return Err(AppError::Forbidden(format!("not signed: {reason}")).into());
    }

    // Strict issuer match: refuse to silently rewrite the consumer's issuer.
    let envelope_issuer = envelope_obj
        .get("issuer")
        .and_then(|v| v.as_str())
        .ok_or(SignTrustTaskError::IssuerNotString)?;
    if envelope_issuer != principal_did {
        return Err(SignTrustTaskError::IssuerMismatch {
            envelope_issuer: envelope_issuer.to_string(),
            expected: principal_did.clone(),
        });
    }

    // expiresAt (if present) must be a future RFC-3339 timestamp.
    if let Some(exp_v) = envelope_obj.get("expiresAt") {
        let exp_str = exp_v.as_str().unwrap_or_default();
        match chrono::DateTime::parse_from_rfc3339(exp_str) {
            Ok(exp) if exp < chrono::Utc::now() => {
                return Err(SignTrustTaskError::Expired {
                    value: exp_str.to_string(),
                });
            }
            Ok(_) => {}
            Err(_) => {
                return Err(SignTrustTaskError::ExpiresAtNotRfc3339 {
                    value: exp_str.to_string(),
                });
            }
        }
    }

    // A document that acts at this VTA as the entry's principal is signed only
    // for a caller with authority over that principal's access-control entry:
    // the vault entry says whose key signs, not who may act as it here.
    crate::operations::standing_documents::require_authority_over_signer(
        standing,
        caller,
        &principal_did,
        unsigned_envelope,
        "vault/sign-trust-task",
        "vault-sign-trust-task",
    )
    .await?;

    // A key-role identity publishes a different key for each purpose
    // (VTI-KEY-072): its `operational` key under `authentication`, its
    // `attestation` key under `assertionMethod`. An entry stores one key id, so
    // signing every document with it leaves one of the two purposes naming a
    // method the principal's document does not list for it, and a verifier
    // refuses the proof (VTI-KEY-022). Where the principal is such an identity
    // this agent holds, the purpose decides the key; the entry's own key is
    // used for every other principal. Either way the key is held to the
    // entry's context below (custody rule 7).
    let relationship = match proof_purpose {
        ProofPurpose::AssertionMethod => crate::operations::persona::Relationship::AssertionMethod,
        _ => crate::operations::persona::Relationship::Authentication,
    };
    let signing_key_id =
        crate::operations::persona::role_key_id_for(persona, &principal_did, relationship)
            .await?
            .unwrap_or(signing_key_id);
    let method = super::entry_method(keys_ks, &principal_did, &signing_key_id).await?;

    // Load the signing key as an affinidi Secret and sign, naming the method.
    let mut secret_key = super::load_signing_secret_by_id(
        keys_ks,
        imported_ks,
        contexts_ks,
        seed_store,
        audit,
        &signing_key_id,
        entry_context_id,
    )
    .await?;
    secret_key.id = method;
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        unsigned_envelope,
        &secret_key,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose(proof_purpose.as_str()),
    )
    .await
    .map_err(|e| AppError::Internal(format!("DataIntegrityProof sign failed: {e}")))?;
    let proof_value = serde_json::to_value(&proof)
        .map_err(|e| AppError::Internal(format!("serialize proof: {e}")))?;

    // Attach the proof, preserving every other field byte-for-byte.
    let mut signed = unsigned_envelope.clone();
    signed
        .as_object_mut()
        .expect("envelope is an object — checked above")
        .insert("proof".to_string(), proof_value);

    Ok(SignedEnvelope {
        signed,
        principal_did,
        proof_purpose,
    })
}
