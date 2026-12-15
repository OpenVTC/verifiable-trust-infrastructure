//! Custodian bindings for a `did:webs` key-role identity's role keys
//! (CONVENTIONS §5.5, VTI-VTA-009, VTI-KEY-110).
//!
//! A `did:webvh` key-role identity's keys are bound to their roles when the
//! plan that minted them is applied (`dids::role_keys`). A `did:webs` one is
//! minted by `did_webs::mint`, which wrote no binding until now, so its
//! `attestation` key was bound to nothing: every general door (the signing
//! oracle, `keys/sign-document`, the internal loaders) treated it as an
//! ordinary key and would sign with it outside `vta/dids/attest`.
//!
//! [`bind_role_keys`] writes the bindings its document states: the
//! `attestation` keys and the `operational` key, each only when the key
//! record's public key is the one the document publishes under that id. Mint
//! calls it as soon as the identity is recorded; [`bind_held_role_keys`]
//! binds every held identity at boot, before anything is served, for those
//! minted before (and for one whose mint died between the two writes, R2.1).
//!
//! The `messaging` key (X25519) is not bound here: it signs nothing, so no
//! signing door can misuse it. Binding it is a follow-up with the rest of the
//! did:webs role-key lifecycle.

use serde_json::Value;
use tracing::{error, info};
use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleBinding};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_4::IdentityKeyRole;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::keys::KeyRecord;
use crate::webs_store::WebsDidRecord;

/// The plan id a did:webs binding names: the identity's inception, which
/// minted the key.
fn preview_id(did: &str) -> String {
    format!("did:webs-inception:{did}")
}

/// The document a held did:webs record derives, from its own key event
/// stream (never resolved).
fn document_of(record: &WebsDidRecord) -> Result<Value, AppError> {
    let parsed = affinidi_did_webs::DidWebs::parse(&record.did)
        .map_err(|e| AppError::Internal(format!("{}: {e}", record.did)))?;
    let document = affinidi_did_webs::resolve_from_artifacts(&parsed, &record.keri_cesr, None)
        .map_err(|e| {
            AppError::Internal(format!(
                "the document of {} cannot be derived: {e}",
                record.did
            ))
        })?;
    serde_json::to_value(&document).map_err(|e| AppError::Internal(e.to_string()))
}

/// A role's registered name, as a binding records it.
fn role_name(role: IdentityKeyRole) -> &'static str {
    match role {
        IdentityKeyRole::Attestation => "attestation",
        _ => "operational",
    }
}

/// Why a role key was left unbound.
#[derive(Debug, PartialEq, Eq)]
pub enum Unbound {
    /// The document does not list the key under the role.
    NotListed,
    /// The key record's public key is not the one the document publishes.
    PublicKeyMismatch,
    /// No record for the key.
    NoRecord,
}

/// Whether `record` holds the Ed25519 key `document` publishes as `key_id`.
fn matches_document(did: &str, document: &Value, key_id: &str, record: &KeyRecord) -> bool {
    let Some(published) = vta_sdk::node_keys::ed25519_public_key(did, document, key_id) else {
        return false;
    };
    super::ed25519_raw(&record.public_key).is_ok_and(|held| held == published)
}

/// Bind `record`'s role keys to their roles, as its document states them.
/// A key already bound is left as it is. Returns the keys left unbound and
/// why; each is also logged with `security_alert = true`, since a key-role
/// record whose keys do not match its own document is not what this VTA
/// minted.
///
/// # Errors
/// A store failure, or a key-role record whose document cannot be derived:
/// its keys cannot be bound, and the caller must not go on as though they
/// were.
pub async fn bind_role_keys(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
) -> Result<Vec<(String, Unbound)>, AppError> {
    let mut candidates: Vec<(IdentityKeyRole, &str)> = Vec::new();
    if let Some(id) = record.attestation_key_id.as_deref() {
        candidates.push((IdentityKeyRole::Attestation, id));
    }
    if let Some(id) = record.operational_key_id.as_deref() {
        candidates.push((IdentityKeyRole::Operational, id));
    }
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let document = document_of(record)?;
    let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&record.did, &document)
        .map_err(|e| AppError::Internal(format!("{}: {e}", record.did)))?;
    let mut unbound = Vec::new();
    for (role, key_id) in candidates {
        if crate::operations::dids::role_keys::binding(keys_ks, key_id)
            .await?
            .is_some()
        {
            continue;
        }
        let listed = match role {
            IdentityKeyRole::Attestation => ids.attestation.iter().any(|a| a == key_id),
            _ => ids.authentication == key_id,
        };
        let refusal = if !listed {
            Some(Unbound::NotListed)
        } else {
            match keys_ks
                .get::<KeyRecord>(crate::keys::store_key(key_id))
                .await?
            {
                None => Some(Unbound::NoRecord),
                Some(held) if !matches_document(&record.did, &document, key_id, &held) => {
                    Some(Unbound::PublicKeyMismatch)
                }
                Some(_) => None,
            }
        };
        if let Some(why) = refusal {
            error!(
                security_alert = true,
                did = %record.did,
                key_id,
                reason = ?why,
                "a did:webs role key was not bound: the record and its own document disagree"
            );
            unbound.push((key_id.to_string(), why));
            continue;
        }
        let level = KeyAssuranceLevel::RoleSeparated;
        let binding = RoleBinding {
            key_id: key_id.to_string(),
            did: record.did.clone(),
            role: role_name(role).to_string(),
            slot: KeySlot::Current,
            assurance_level: level.number(),
            export: ExportPolicy::of(role, level),
            preview_id: preview_id(&record.did),
            bound_at: chrono::Utc::now().timestamp(),
        };
        keys_ks
            .insert_raw(
                format!(
                    "{}{key_id}",
                    crate::operations::dids::role_keys::BINDING_PREFIX
                ),
                serde_json::to_vec(&binding).map_err(|e| AppError::Internal(e.to_string()))?,
            )
            .await?;
        info!(did = %record.did, key_id, role = role_name(role), "bound a did:webs role key");
    }
    Ok(unbound)
}

/// [`bind_role_keys`] for every did:webs identity this VTA holds. Run at
/// boot before anything is served.
///
/// # Errors
/// As [`bind_role_keys`]: the first identity whose keys cannot be bound.
pub async fn bind_held_role_keys(
    keys_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
) -> Result<(), AppError> {
    for record in crate::webs_store::list(webs_ks).await? {
        if record.deactivated {
            continue;
        }
        bind_role_keys(keys_ks, &record).await?;
    }
    Ok(())
}
