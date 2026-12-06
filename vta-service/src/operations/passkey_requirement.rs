//! `[webauthn.require]`: whether a passkey verification method may sign in
//! for its subject's ACL role (`vta_config::webauthn_require`).
//!
//! Read at each passkey sign-in — `/auth/passkey-login/finish` and the
//! `webauthn` gate of `auth/step-up/approve-response` — after the assertion
//! has verified. The method's attestation record (kept beside it in
//! `passkey_vms` when it was enrolled here) is checked against the role's
//! requirement and re-checked against the FIDO metadata held now
//! (`vti_webauthn::rp::check_requirement`): a model revoked since enrolment
//! stops qualifying, and metadata that cannot answer leaves the stored
//! record to decide.
//!
//! Fails closed: no record, or a subject whose role cannot be read while a
//! requirement is configured, does not qualify.

use std::time::{SystemTime, UNIX_EPOCH};

use tracing::warn;

use crate::server::AppState;

/// Whether `vm_url` (a passkey verification method of `did`, absolute or
/// `#fragment`) meets the requirement configured for `did`'s role. `Err`
/// carries the one message a caller is told — the requirement, not which
/// check failed; the reason is logged here. `at` names the door.
pub async fn passkey_vm_meets_requirement(
    state: &AppState,
    did: &str,
    vm_url: &str,
    at: &'static str,
) -> Result<(), String> {
    let require = state.config.read().await.webauthn.require.clone();
    if !require.any_required() {
        return Ok(());
    }
    let role = match vti_common::acl::check_acl(&state.acl_ks, did).await {
        Ok(role) => role,
        Err(e) => {
            warn!(%did, at, error = %e, "passkey refused: the subject's role cannot be read while a passkey attestation requirement is configured");
            return Err("this passkey cannot be used to sign in here".into());
        }
    };
    let requirement = require.for_role(&role);
    if !requirement.is_required() {
        return Ok(());
    }
    let vm_id = match vm_url.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => vm_url.to_string(),
    };
    let info = recorded(state, &vm_id).await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    match vti_webauthn::rp::check_requirement(
        requirement,
        require.certification_level.level(),
        info.as_ref(),
        Some(&state.attestation_trust),
        now,
    ) {
        Ok(()) => Ok(()),
        Err(why) => {
            let compromised = why == vti_webauthn::rp::Unmet::Compromised;
            warn!(
                security_alert = compromised,
                %did, role = %role, %requirement, reason = %why, at, vm = %vm_id,
                "passkey refused: it does not meet the role's attestation requirement"
            );
            Err(vti_passkey::attestation::requirement_refusal(
                &role.to_string(),
                requirement,
            ))
        }
    }
}

/// The attestation record kept for `vm_id`, if any. A read error is logged
/// and treated as no record (which meets no requirement).
#[cfg(feature = "webvh")]
async fn recorded(state: &AppState, vm_id: &str) -> Option<vti_passkey::AttestationInfo> {
    match state
        .passkey_vms_ks
        .get::<vti_passkey::AttestationInfo>(crate::operations::passkey_vms::attestation_key(vm_id))
        .await
    {
        Ok(info) => info,
        Err(e) => {
            warn!(vm = %vm_id, error = %e, "reading a passkey VM's attestation record failed");
            None
        }
    }
}

/// Without `webvh` no passkey verification method is enrolled here, so none
/// has a record.
#[cfg(not(feature = "webvh"))]
async fn recorded(_state: &AppState, _vm_id: &str) -> Option<vti_passkey::AttestationInfo> {
    None
}
