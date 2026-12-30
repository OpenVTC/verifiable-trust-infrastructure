//! `vault/sign-trust-task` (0.1, 0.2 and 0.4) business logic — attach an `eddsa-jcs-2022`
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

use crate::auth::AuthClaims;
use crate::error::AppError;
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
    /// The envelope's type is signed for `assertionMethod`, and the principal
    /// is a key-role identity, whose `assertionMethod` lists only its
    /// `attestation` keys. This door may not sign with one: an `attestation`
    /// key signs only material parsed as an attestation artefact under a
    /// capability gating that (VTI-VTA-009), and a Trust Task document is
    /// `operational` material (VTI-KEY-081). Refused before any key is
    /// loaded, as a policy answer rather than a custody alert. Answered as
    /// `policyDeny`, which the pinned 0.1 and 0.2 declare; the draft
    /// sign-trust-task/0.4 (trust-tasks-tf #1652) moves it to `notSignable`,
    /// and this follows when 0.4 is pinned.
    AssertionMethodNeedsAttestationKey {
        /// The envelope's `type`.
        envelope_type: String,
        /// The principal DID.
        principal_did: String,
    },
    /// An approval signed for `authentication` (`auth/oob/grant/0.5`,
    /// `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3`) that
    /// does not decline, on `vault/sign-trust-task/0.4` without item 7a user
    /// verification bound to it (VTI-KEY-089). The handler verifies item 7a
    /// before signing; this is the signer's own refusal should it be reached
    /// without one. Answered `notSignable`, `userVerificationRequired`.
    UserVerificationRequired {
        /// The envelope's `type`.
        envelope_type: String,
    },
    /// Internal failure (key load, sign, serialise).
    App(AppError),
}

/// What vouches for an approval the vault signs for `authentication`
/// (VTI-KEY-089: `auth/oob/grant/0.5`, `auth/step-up/approve-response/0.8`,
/// `task-consent/decision/0.3`).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum ApprovalUserVerification<'a> {
    /// `vault/sign-trust-task` 0.1 and 0.2, which take no user verification:
    /// such an approval is refused for every principal.
    NotTaken,
    /// `vault/sign-trust-task/0.4` item 7a: the principal's user verification
    /// of this envelope, or `None` for an envelope that declines (which needs
    /// none).
    ItemSevenA(Option<&'a super::user_verification::VerifiedUserVerification>),
}

impl From<AppError> for SignTrustTaskError {
    fn from(e: AppError) -> Self {
        SignTrustTaskError::App(e)
    }
}

/// Validate `unsigned_envelope` against `secret`'s principal identity and
/// attach an `eddsa-jcs-2022` proof signed as that principal.
///
/// The caller has already gated capability + context scope + step-up.
#[allow(clippy::too_many_arguments)]
pub async fn sign_envelope(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    engine: &crate::keys::engine::KeyEngine,
    persona: crate::operations::persona::PersonaStores<'_>,
    entry_context_id: &str,
    caller: &AuthClaims,
    standing: &crate::operations::standing_documents::StandingGate<'_>,
    secret: &VaultSecret,
    unsigned_envelope: &Value,
) -> Result<SignedEnvelope, SignTrustTaskError> {
    sign_envelope_with_uv(
        keys_ks,
        imported_ks,
        contexts_ks,
        audit,
        engine,
        persona,
        entry_context_id,
        caller,
        standing,
        secret,
        unsigned_envelope,
        ApprovalUserVerification::NotTaken,
    )
    .await
}

/// [`sign_envelope`], with what vouches for an approval signed for
/// `authentication` (`vault/sign-trust-task/0.4` item 7a, VTI-KEY-089). With
/// [`ApprovalUserVerification::NotTaken`] it is [`sign_envelope`]; with
/// [`ApprovalUserVerification::ItemSevenA`] such an approval is signed —
/// with the principal's `operational` key where it separates its keys by role
/// — only if the user verification binds this exact envelope, or the envelope
/// declines. Every other check, custody gate and key choice is
/// [`sign_envelope`]'s.
#[allow(clippy::too_many_arguments)]
pub async fn sign_envelope_with_uv(
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    engine: &crate::keys::engine::KeyEngine,
    persona: crate::operations::persona::PersonaStores<'_>,
    entry_context_id: &str,
    caller: &AuthClaims,
    standing: &crate::operations::standing_documents::StandingGate<'_>,
    secret: &VaultSecret,
    unsigned_envelope: &Value,
    approval_uv: ApprovalUserVerification<'_>,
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
    // and only the approval versions the registry names for `assertionMethod`
    // are signed for it. The requester has no say, so a relying party that
    // refuses `assertionMethod` on operational tasks accepts what the vault
    // signs, and an operational document can never be passed off as an
    // attestation. A version of an approval task neither list names is
    // refused rather than signed under a guessed relationship.
    let document_type = envelope_obj
        .get("type")
        .and_then(|v| v.as_str())
        .and_then(|t| t.parse::<trust_tasks_rs::TypeUri>().ok())
        .ok_or(SignTrustTaskError::TypeNotTypeUri)?;
    let proof_purpose = vti_common::auth::required_proof_purpose(&document_type)
        .map_err(|e| AppError::Forbidden(format!("not signed: {e}")))?;

    if envelope_obj.contains_key("proof") {
        return Err(SignTrustTaskError::AlreadyProofed);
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
        match affinidi_time::parse_rfc3339(exp_str) {
            Ok(exp) if exp < crate::clock::now() => {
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

    // One classification for every signing door (`signing_classification`):
    // the vault reads the same registry as `keys/sign-document`.
    //
    // - An approval item 7a covers (`auth/step-up/approve-response`,
    //   `task-consent/decision`) that does not decline is signed only on the
    //   principal's user verification of exactly this envelope — in **every**
    //   version and whatever purpose it is signed for (VTI-KEY-089). Signed for
    //   `assertionMethod` (approve-response 0.7, decision 0.2) a receiver
    //   accepts it as the approver's decision just as it does the
    //   `authentication` versions, so the maintainer's policy for those
    //   versions is this same rule. `vault/sign-trust-task` 0.1 / 0.2 cannot
    //   carry user verification, so there such an approval is refused unless
    //   it declines (an `authentication` version is refused even then, as
    //   before).
    // - A wallet sign-in document is held by the sign-in gate, which the
    //   handler runs before this signer.
    // - A type the member signs only on their own device, a gated slug outside
    //   the registry, and an unclassified registry type are refused.
    {
        use super::user_verification::{Requirement, requirement};
        use crate::operations::signing_classification::{VaultGate, vault_gate};
        match vault_gate(&document_type) {
            VaultGate::Free | VaultGate::WalletSignIn => {}
            VaultGate::UserVerified { .. } => match approval_uv {
                ApprovalUserVerification::NotTaken
                    if proof_purpose == ProofPurpose::AssertionMethod
                        && requirement(unsigned_envelope) == Requirement::Declines => {}
                ApprovalUserVerification::NotTaken => {
                    return Err(AppError::Forbidden(format!(
                        "not signed: {document_type} is an approval, which needs a \
                         user-verification decision bound to the document (VTI-KEY-089, \
                         vault/sign-trust-task/0.4 item 7a) that vault/sign-trust-task 0.1 and \
                         0.2 cannot take"
                    ))
                    .into());
                }
                // Item 7a: bound to exactly this envelope.
                ApprovalUserVerification::ItemSevenA(Some(uv)) if uv.binds(unsigned_envelope) => {}
                ApprovalUserVerification::ItemSevenA(None)
                    if requirement(unsigned_envelope) == Requirement::Declines => {}
                ApprovalUserVerification::ItemSevenA(_) => {
                    return Err(SignTrustTaskError::UserVerificationRequired {
                        envelope_type: document_type.to_string(),
                    });
                }
            },
            VaultGate::Refused(reason) => {
                return Err(AppError::Forbidden(format!("not signed: {reason}")).into());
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
    // refuses the proof (VTI-KEY-022). And the identity moves on after the
    // entry is written: a rotation, a planned switch, a raise to level 2 retire
    // the key it names (VTI-KEY-122, VTI-KEY-125, VTI-KEY-147). Where the
    // principal is an identity this agent holds, its current document decides
    // the key for the purpose; the entry's own key is used for every other
    // principal. Either way the key is held to the entry's context, to general
    // signing and to being in force below (custody rule 7, VTI-VTA-009).
    let relationship = match proof_purpose {
        ProofPurpose::AssertionMethod => crate::operations::persona::Relationship::AssertionMethod,
        _ => crate::operations::persona::Relationship::Authentication,
    };
    let chosen =
        super::entry_signing_key(persona, &principal_did, &signing_key_id, relationship).await?;
    crate::operations::standing_documents::require_own_method(
        &principal_did,
        &chosen.verification_method,
    )?;

    // Custody first (rule 7): a key outside the entry's context is refused,
    // audited, whatever the purpose.
    crate::operations::key_custody::require_referenced_key_in_scope(
        keys_ks,
        &chosen.key_id,
        entry_context_id,
        audit,
        "internal:vault-sign-trust-task",
        "vault-sign-trust-task",
    )
    .await?;
    // A key-role identity's `assertionMethod` key is an `attestation` key,
    // which this door never signs with (VTI-VTA-009, VTI-KEY-081). Say so
    // before the role gate refuses it as a custody alert.
    if relationship == crate::operations::persona::Relationship::AssertionMethod
        && crate::operations::dids::role_keys::binding(keys_ks, &chosen.key_id)
            .await?
            .is_some_and(|b| b.role == "attestation")
    {
        return Err(SignTrustTaskError::AssertionMethodNeedsAttestationKey {
            envelope_type: envelope_obj
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            principal_did,
        });
    }

    // Sign with the key in custody. The proof names the method the
    // principal's document lists the key under.
    let signer = super::load_entry_signer(
        keys_ks,
        imported_ks,
        contexts_ks,
        engine,
        audit,
        &chosen.key_id,
        entry_context_id,
        super::EntrySigningPurpose::SignTrustTask,
    )
    .await?
    .with_verification_method(chosen.verification_method.clone());
    let proof = affinidi_data_integrity::DataIntegrityProof::sign(
        unsigned_envelope,
        &signer,
        affinidi_data_integrity::SignOptions::new().with_proof_purpose(proof_purpose.as_str()),
    )
    .await
    .map_err(|e| AppError::Internal(format!("DataIntegrityProof sign failed: {e}")))?;
    let proof_value = serde_json::to_value(&proof)
        .map_err(|e| AppError::Internal(format!("serialize proof: {e}")))?;
    super::audit_entry_key_followed(
        audit,
        None,
        entry_context_id,
        &signing_key_id,
        &chosen,
        super::EntrySigningPurpose::SignTrustTask,
    )
    .await;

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
