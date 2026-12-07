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
//! A delegated step-up is answered by an approver for a subject: the
//! approver's passkey must meet **both** roles' requirements (the stricter
//! of the two), so a lower-role approver cannot satisfy an administrator's
//! step-up with a passkey the administrator could not use.
//!
//! Step-up gate choice ([`has_qualifying_passkey_vm`]): a subject whose
//! passkey methods all fail its requirement is offered the gates of a
//! subject with none (`didSigned` beside `webauthn`), so passkey-only
//! step-up never strands it — after a restore, for one, since attestation
//! records are not backed up.
//!
//! Fails closed: no record, or a subject whose role cannot be read while a
//! requirement is configured, does not qualify.

use std::time::{SystemTime, UNIX_EPOCH};

use tracing::warn;
use vti_common::acl::Role;
use vti_passkey::AttestationRequirement;

use crate::server::AppState;

/// What the passkey requirement check may reach (§5.8.3 of the post-quantum design): the ACL
/// a subject's role is read from, the enrolled passkey methods and their attestation records,
/// the attestation trust store and the `[webauthn.require]` settings. Not the rest of the
/// configuration (which holds the session key) and no other subsystem's records.
pub struct PasskeyRequirementDeps<'a> {
    acl_ks: &'a vti_common::store::KeyspaceHandle,
    #[cfg(feature = "webvh")]
    webvh_ks: &'a vti_common::store::KeyspaceHandle,
    #[cfg(feature = "webvh")]
    passkey_vms_ks: &'a vti_common::store::KeyspaceHandle,
    attestation_trust: &'a vti_passkey::AttestationTrustStore,
    require: vta_config::webauthn_require::PasskeyRequirements,
}

impl<'a> PasskeyRequirementDeps<'a> {
    /// The check's share of the service's state, with `[webauthn.require]` read now.
    pub async fn of(state: &'a AppState) -> Self {
        Self {
            acl_ks: &state.acl_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &state.webvh_ks,
            #[cfg(feature = "webvh")]
            passkey_vms_ks: &state.passkey_vms_ks,
            attestation_trust: &state.attestation_trust,
            require: state.config.read().await.webauthn.require.clone(),
        }
    }
}

/// The one message a refused caller is told when the role cannot be read.
const ROLE_UNREADABLE: &str = "this passkey cannot be used to sign in here";

/// `did`'s role and its requirement, when one above `any` applies. `Err`
/// when a requirement is configured but `did`'s role cannot be read (fail
/// closed); `Ok(None)` when nothing is required of it.
async fn requirement_of(
    state: &PasskeyRequirementDeps<'_>,
    require: &vta_config::webauthn_require::PasskeyRequirements,
    did: &str,
    at: &'static str,
) -> Result<Option<(Role, AttestationRequirement)>, String> {
    if !require.any_required() {
        return Ok(None);
    }
    let role = match vti_common::acl::check_acl(state.acl_ks, did).await {
        Ok(role) => role,
        Err(e) => {
            warn!(%did, at, error = %e, "passkey refused: the subject's role cannot be read while a passkey attestation requirement is configured");
            return Err(ROLE_UNREADABLE.into());
        }
    };
    let requirement = require.for_role(&role);
    Ok(requirement.is_required().then_some((role, requirement)))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether the method `vm_id`'s record meets every requirement in
/// `requirements` now. `Err` names the first one it does not meet.
async fn check_vm(
    state: &PasskeyRequirementDeps<'_>,
    floor: vti_passkey::CertificationFloor,
    requirements: &[(Role, AttestationRequirement)],
    vm_id: &str,
) -> Result<(), (Role, AttestationRequirement, vti_webauthn::rp::Unmet)> {
    if requirements.is_empty() {
        return Ok(());
    }
    let info = recorded(state, vm_id).await;
    let now = now();
    for (role, requirement) in requirements {
        vti_webauthn::rp::check_requirement(
            *requirement,
            floor.level(),
            info.as_ref(),
            Some(state.attestation_trust),
            now,
        )
        .map_err(|why| (role.clone(), *requirement, why))?;
    }
    Ok(())
}

/// `vm_url` absolute: a `#fragment` is `did`'s.
fn absolute(did: &str, vm_url: &str) -> String {
    match vm_url.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => vm_url.to_string(),
    }
}

/// Whether `vm_url` (a passkey verification method of `did`, absolute or
/// `#fragment`) meets the requirement configured for `did`'s role. `Err`
/// carries the one message a caller is told — the requirement, not which
/// check failed; the reason is logged here. `at` names the door.
pub async fn passkey_vm_meets_requirement(
    state: &PasskeyRequirementDeps<'_>,
    did: &str,
    vm_url: &str,
    at: &'static str,
) -> Result<(), String> {
    approver_passkey_meets_requirement(state, did, did, vm_url, at).await
}

/// Whether `vm_url` (a passkey verification method of `approver`) meets
/// the requirements of **both** `approver`'s role and `subject`'s role — the
/// stricter of the two. In self step-up `approver == subject`. `Err` carries
/// the one message a caller is told; the reason is logged here.
pub async fn approver_passkey_meets_requirement(
    state: &PasskeyRequirementDeps<'_>,
    approver: &str,
    subject: &str,
    vm_url: &str,
    at: &'static str,
) -> Result<(), String> {
    let require = &state.require;
    let mut requirements = Vec::new();
    requirements.extend(requirement_of(state, require, approver, at).await?);
    if subject != approver {
        requirements.extend(requirement_of(state, require, subject, at).await?);
    }
    let vm_id = absolute(approver, vm_url);
    match check_vm(state, require.certification_level, &requirements, &vm_id).await {
        Ok(()) => Ok(()),
        Err((role, requirement, why)) => {
            let compromised = why == vti_webauthn::rp::Unmet::Compromised;
            warn!(
                security_alert = compromised,
                %approver, %subject, role = %role, %requirement, reason = %why, at, vm = %vm_id,
                "passkey refused: it does not meet the role's attestation requirement"
            );
            Err(vti_passkey::attestation::requirement_refusal(
                &role.to_string(),
                requirement,
            ))
        }
    }
}

/// Whether `did` holds at least one passkey verification method that meets
/// its role's requirement now — what step-up gate choice treats as "has a
/// passkey". With nothing required, any passkey method counts. A subject
/// whose methods all fail is treated as having none (and a warning says
/// so), so it is offered `didSigned` rather than a gate it cannot pass.
#[cfg(feature = "webvh")]
pub async fn has_qualifying_passkey_vm(state: &PasskeyRequirementDeps<'_>, did: &str) -> bool {
    let vms = match crate::operations::passkey_vms::passkey_vms_of(state.webvh_ks, did).await {
        Ok(vms) => vms,
        Err(e) => {
            warn!(%did, error = %e, "could not determine passkey enrolment for step-up gating; treating as none");
            return false;
        }
    };
    if vms.is_empty() {
        return false;
    }
    let require = &state.require;
    let requirements: Vec<_> = match requirement_of(state, require, did, "stepUpGates").await {
        Ok(r) => r.into_iter().collect(),
        // The role cannot be read: no passkey would be accepted, so offer
        // the gates of a subject without one.
        Err(_) => return false,
    };
    for vm in &vms {
        let Some(id) = vm.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        if check_vm(
            state,
            require.certification_level,
            &requirements,
            &absolute(did, id),
        )
        .await
        .is_ok()
        {
            return true;
        }
    }
    warn!(
        %did,
        passkey_methods = vms.len(),
        "none of the subject's passkey methods meets its role's attestation requirement \
         ([webauthn.require]); step-up offers didSigned as for a subject without a passkey"
    );
    false
}

/// Without `webvh` no passkey verification method is enrolled here.
#[cfg(not(feature = "webvh"))]
pub async fn has_qualifying_passkey_vm(_state: &PasskeyRequirementDeps<'_>, _did: &str) -> bool {
    false
}

/// The attestation record kept for `vm_id`, if any. A read error is logged
/// and treated as no record (which meets no requirement).
#[cfg(feature = "webvh")]
async fn recorded(
    state: &PasskeyRequirementDeps<'_>,
    vm_id: &str,
) -> Option<vti_passkey::AttestationInfo> {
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
async fn recorded(
    _state: &PasskeyRequirementDeps<'_>,
    _vm_id: &str,
) -> Option<vti_passkey::AttestationInfo> {
    None
}
