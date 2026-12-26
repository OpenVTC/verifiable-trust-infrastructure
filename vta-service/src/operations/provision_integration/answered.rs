//! A key-role provisioning's answer, kept once its bundle is sealed (#3378
//! re-review, L-A, L-B).
//!
//! A response lost after the seal used to strand the identity: the nonce was
//! spent, the creation record dropped, and the holder could only sign a new
//! request, which minted a second DID. Now the sealed bundle — ciphertext to
//! the recipient key the holder signed, so safe to keep — is recorded with the
//! summary as the request's answer, beside its creation record
//! (`did_webvh::key_roles::record_sealed_provision`), **before** the nonce is
//! spent. A resubmission of the same request gets that same bundle back until
//! [`ANSWER_TTL_SECS`] pass; it is never sealed again, to that key or another.
//! A request that is not the one answered — another context, template,
//! variables, scope or recipient key under the same nonce — is refused.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vta_sdk::provision_integration::VerifiedBootstrapRequest;
use vta_sdk::provision_integration::http::AdminScope;

use super::{ProvisionIntegrationOutput, ProvisionSummary};
use crate::error::AppError;
use crate::operations::did_webvh::key_roles::{DIFFERENT_PROVISIONING, SealedProvision};

/// How long a sealed bundle is kept for a resubmission of its request: long
/// enough to outlive any retry of a lost response, short enough that the
/// store does not hold bundles nobody will ask for. The request's own
/// `validUntil` usually refuses a resubmission sooner.
pub(super) const ANSWER_TTL_SECS: i64 = 3_600;

/// What identifies "the same request": everything the holder signed that
/// decides what is minted, granted and sealed to whom — holder, nonce,
/// recipient keys, label and ask — and the context and admin scope the caller
/// asked for beside it. Not the presentation's `id`, `validUntil` or proof,
/// which a holder re-signing the same request changes. Lowercase hex SHA-256.
pub(super) fn fingerprint(
    request: &VerifiedBootstrapRequest,
    context: &str,
    admin_scope: AdminScope,
) -> Result<String, AppError> {
    let wire = request.as_wire();
    let material = serde_json::json!({
        "domain": "vta/provision-integration/answer/v1",
        "holder": wire.holder,
        "nonce": wire.nonce,
        "kemKey": wire.kem_key,
        "mlKem1024Key": wire.ml_kem_1024_key,
        "label": wire.label,
        "ask": wire.ask,
        "context": context,
        "adminScope": admin_scope,
    });
    let bytes = serde_json_canonicalizer::to_vec(&material)
        .map_err(|e| AppError::Internal(format!("the provisioning request's fingerprint: {e}")))?;
    Ok(vta_sdk::hex::lower(&Sha256::digest(&bytes)))
}

/// The recorded answer.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedAnswer {
    /// [`fingerprint`] of the request it answers.
    request: String,
    armored: String,
    digest: String,
    digest_multibase: String,
    summary: RecordedSummary,
}

/// [`ProvisionSummary`], as recorded.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecordedSummary {
    client_did: String,
    admin_did: String,
    admin_rolled_over: bool,
    integration_did: Option<String>,
    template_name: Option<String>,
    template_kind: Option<String>,
    admin_template_name: Option<String>,
    bundle_id_hex: String,
    secret_count: usize,
    output_count: usize,
    webvh_server_id: Option<String>,
    context: String,
    admin_scope: AdminScope,
}

/// `output` as the answer to the request `fingerprint` names, kept until
/// `now` + [`ANSWER_TTL_SECS`].
pub(super) fn record(
    output: &ProvisionIntegrationOutput,
    fingerprint: &str,
    now: i64,
) -> Result<SealedProvision, AppError> {
    let s = &output.summary;
    let answer = RecordedAnswer {
        request: fingerprint.to_string(),
        armored: output.armored.clone(),
        digest: output.digest.clone(),
        digest_multibase: output.digest_multibase.clone(),
        summary: RecordedSummary {
            client_did: s.client_did.clone(),
            admin_did: s.admin_did.clone(),
            admin_rolled_over: s.admin_rolled_over,
            integration_did: s.integration_did.clone(),
            template_name: s.template_name.clone(),
            template_kind: s.template_kind.clone(),
            admin_template_name: s.admin_template_name.clone(),
            bundle_id_hex: s.bundle_id_hex.clone(),
            secret_count: s.secret_count,
            output_count: s.output_count,
            webvh_server_id: s.webvh_server_id.clone(),
            context: s.context.clone(),
            admin_scope: s.admin_scope,
        },
    };
    Ok(SealedProvision {
        expires_at: now.saturating_add(ANSWER_TTL_SECS),
        answer: serde_json::to_value(answer)
            .map_err(|e| AppError::Internal(format!("the provisioning's answer: {e}")))?,
    })
}

/// The recorded answer to the request `fingerprint` names, as it was given:
/// refused once it has expired, and refused for any other request under the
/// same nonce (`vta/dids:previewStale`, as a creation's digest mismatch is).
pub(super) fn answer(
    sealed: SealedProvision,
    fingerprint: &str,
    now: i64,
) -> Result<ProvisionIntegrationOutput, AppError> {
    let recorded: RecordedAnswer = serde_json::from_value(sealed.answer)
        .map_err(|e| AppError::Internal(format!("the provisioning's recorded answer: {e}")))?;
    if recorded.request != fingerprint {
        return Err(AppError::Validation(format!(
            "vta/dids:previewStale: {DIFFERENT_PROVISIONING}"
        )));
    }
    if sealed.expires_at <= now {
        return Err(AppError::Conflict(format!(
            "this provisioning request (bundle id {}) was answered with a sealed bundle, which \
             is no longer kept to be sent again. Sign a new request to provision again",
            recorded.summary.bundle_id_hex
        )));
    }
    let s = recorded.summary;
    Ok(ProvisionIntegrationOutput {
        armored: recorded.armored,
        digest: recorded.digest,
        digest_multibase: recorded.digest_multibase,
        summary: ProvisionSummary {
            client_did: s.client_did,
            admin_did: s.admin_did,
            admin_rolled_over: s.admin_rolled_over,
            integration_did: s.integration_did,
            template_name: s.template_name,
            template_kind: s.template_kind,
            admin_template_name: s.admin_template_name,
            bundle_id_hex: s.bundle_id_hex,
            secret_count: s.secret_count,
            output_count: s.output_count,
            webvh_server_id: s.webvh_server_id,
            context: s.context,
            admin_scope: s.admin_scope,
        },
    })
}
