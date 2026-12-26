//! Custodian bindings for a `did:webs` key-role identity's role keys
//! (CONVENTIONS §5.5, VTI-VTA-009, VTI-KEY-110).
//!
//! A `did:webvh` key-role identity's keys are bound to their roles when the
//! plan that minted them is applied (`dids::role_keys`). A `did:webs` one is
//! bound here, so its `attestation` key is refused by every general door (the
//! signing oracle, `keys/sign-document`, the internal loaders) and signs only
//! through `vta/dids/attest`.
//!
//! **Unbound never means usable.** Three paths, one rule:
//!
//! - **Mint and role-key rotation** ([`bind_minted_role_keys`]): each role
//!   key is bound *before its key record is written*, after checking it
//!   against the document the identity's new key event stream derives. A
//!   failure leaves no record of the key, so no door can use it.
//! - **Boot** ([`bind_held_role_keys`]), for identities minted before this
//!   binding existed (or whose mint died between the writes): each role key
//!   is bound when its record matches the document. A key that cannot be
//!   bound — not listed, a public key the document does not publish, or an
//!   identity whose document cannot be derived — gets a **refusing binding**
//!   instead: one naming no identity and no role, which every gate reads as
//!   "used for nothing" (`check_use` refuses it as `Unrecognised`, and so does
//!   `require_internally_loadable`). A later boot that can bind the key
//!   replaces it.
//! - The VTA's own identity whose document cannot be derived stops boot; any
//!   other identity is alerted on and refused, and boot goes on.
//!
//! The `messaging` key (X25519) is not bound: it signs nothing, so no signing
//! door can misuse it. The key event log's controller keys (update authority)
//! are not either; the key-roles extension renders them nowhere in the
//! document. Both are follow-ups with the rest of the did:webs role-key
//! lifecycle.

use serde_json::Value;
use tracing::{error, info};
use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleBinding};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::keys::KeyRecord;
use crate::webs_store::WebsDidRecord;

/// The `previewId` of a binding written here: the identity's key event
/// stream, which minted the key.
fn preview_id(did: &str) -> String {
    format!("did:webs-inception:{did}")
}

/// The `previewId` of a refusing binding, which names its identity only here
/// (its `did` is empty, so it confers nothing).
fn refusing_preview_id(did: &str) -> String {
    format!("did:webs-unbound:{did}")
}

/// A role's registered name, as a binding records it.
fn role_name(role: IdentityKeyRole) -> &'static str {
    match role {
        IdentityKeyRole::Attestation => "attestation",
        _ => "operational",
    }
}

/// Why a role key was not bound to its role.
#[derive(Debug, PartialEq, Eq)]
pub enum Unbound {
    /// The document does not list the key under the role.
    NotListed,
    /// The key's public key is not the one the document publishes.
    PublicKeyMismatch,
    /// No record for the key.
    NoRecord,
    /// The identity's document cannot be derived from its key event stream.
    NoDocument,
    /// The key's record is retired or revoked: it is never bound back into a
    /// role, whatever the document says (VTI-KEY-125).
    OutOfForce,
}

/// The document a did:webs record derives, from its own key event stream
/// (never resolved).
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

/// The record's role keys: each `(role, key id)` it names.
fn role_keys(record: &WebsDidRecord) -> Vec<(IdentityKeyRole, String)> {
    let mut out = Vec::new();
    if let Some(id) = &record.attestation_key_id {
        out.push((IdentityKeyRole::Attestation, id.clone()));
    }
    if let Some(id) = &record.operational_key_id {
        out.push((IdentityKeyRole::Operational, id.clone()));
    }
    out
}

/// The level `document` states, where it states one; a key-role document
/// without it is level 2.
fn level_of(document: &Value) -> KeyAssuranceLevel {
    document
        .get("keyAssurance")
        .and_then(|a| a.get("level"))
        .and_then(Value::as_u64)
        .and_then(KeyAssuranceLevel::from_number)
        .unwrap_or(KeyAssuranceLevel::RoleSeparated)
}

/// The key assurance level of a `did:webs` identity this VTA holds, as its
/// `DidSummary` reports it (VTI-KEY-194): level 1 for an identity without
/// role keys, otherwise what the document its own key event stream derives
/// states — never a copy kept beside the record, which could go stale.
///
/// A deactivated key-role identity whose document can no longer be derived
/// keeps level 2, the only level this VTA creates a `did:webs` key-role
/// identity at; a live one whose document cannot be derived is a fault.
pub(crate) fn assurance_level(record: &WebsDidRecord) -> Result<KeyAssuranceLevel, AppError> {
    if role_keys(record).is_empty() {
        return Ok(KeyAssuranceLevel::SingleKey);
    }
    match document_of(record) {
        Ok(document) => Ok(level_of(&document)),
        Err(_) if record.deactivated => Ok(KeyAssuranceLevel::RoleSeparated),
        Err(e) => Err(e),
    }
}

/// What a record's document says, read once.
struct Derived {
    did: String,
    document: Value,
    ids: vta_sdk::node_keys::NodeKeyIds,
    level: KeyAssuranceLevel,
}

impl Derived {
    fn of(record: &WebsDidRecord) -> Result<Self, AppError> {
        let document = document_of(record)?;
        // Binding reads the `attestation` and `operational` keys only, so an
        // identity without a `messaging` key is not refused for it here.
        let ids = vta_sdk::node_keys::NodeKeyIds::for_sending(&record.did, &document)
            .map_err(|e| AppError::Internal(format!("{}: {e}", record.did)))?;
        let level = level_of(&document);
        Ok(Self {
            did: record.did.clone(),
            document,
            ids,
            level,
        })
    }

    /// Why `key_id`, holding `public` (multibase), cannot be bound to `role`;
    /// `None` when it can.
    fn refusal(&self, role: IdentityKeyRole, key_id: &str, public: &str) -> Option<Unbound> {
        let listed = match role {
            IdentityKeyRole::Attestation => self.ids.attestation.iter().any(|a| a == key_id),
            _ => self.ids.authentication == key_id,
        };
        if !listed {
            return Some(Unbound::NotListed);
        }
        let published = vta_sdk::node_keys::ed25519_public_key(&self.did, &self.document, key_id);
        let held = super::ed25519_raw(public).ok();
        match (published, held) {
            (Some(p), Some(h)) if p == h => None,
            _ => Some(Unbound::PublicKeyMismatch),
        }
    }

    fn binding(&self, role: IdentityKeyRole, key_id: &str) -> RoleBinding {
        RoleBinding {
            key_id: key_id.to_string(),
            did: self.did.clone(),
            role: role_name(role).to_string(),
            slot: KeySlot::Current,
            assurance_level: self.level.number(),
            export: ExportPolicy::of(role, self.level),
            preview_id: preview_id(&self.did),
            bound_at: crate::clock::now_secs(),
        }
    }
}

/// A binding naming no identity and no role: every gate refuses the key it
/// names (VTI-KEY-074), and it never leaves the VTA.
fn refusing(did: &str, key_id: &str) -> RoleBinding {
    RoleBinding {
        key_id: key_id.to_string(),
        did: String::new(),
        role: String::new(),
        slot: KeySlot::Current,
        assurance_level: KeyAssuranceLevel::Recoverable.number(),
        export: ExportPolicy {
            never_exportable: true,
            in_backups: false,
        },
        preview_id: refusing_preview_id(did),
        bound_at: crate::clock::now_secs(),
    }
}

async fn write(keys_ks: &KeyspaceHandle, binding: &RoleBinding) -> Result<(), AppError> {
    keys_ks
        .insert_raw(
            format!(
                "{}{}",
                crate::operations::dids::role_keys::BINDING_PREFIX,
                binding.key_id
            ),
            serde_json::to_vec(binding).map_err(|e| AppError::Internal(e.to_string()))?,
        )
        .await
}

/// Whether `key_id` holds a binding to a role (not a refusing one).
async fn bound_to_a_role(keys_ks: &KeyspaceHandle, key_id: &str) -> Result<bool, AppError> {
    Ok(crate::operations::dids::role_keys::binding(keys_ks, key_id)
        .await?
        .is_some_and(|b| !b.did.is_empty()))
}

/// Bind the role keys a mint or a role-key rotation is about to record, each
/// `(key id, public key multibase)` in `minted`, to the roles `record` (as it
/// will be stored) gives them. Called **before** any of their key records is
/// written: on any refusal nothing is written and the caller stops, so no
/// door ever holds a record of one of them unbound (VTI-VTA-009). Keys in
/// `minted` that are no role key of `record` are ignored.
///
/// # Errors
/// A document that cannot be derived, a key the document does not list or
/// publish as minted (a VTA defect), or a store failure.
pub async fn bind_minted_role_keys(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
    minted: &[(String, String)],
) -> Result<(), AppError> {
    let roles = role_keys(record);
    let wanted: Vec<_> = minted
        .iter()
        .filter_map(|(id, public)| {
            roles
                .iter()
                .find(|(_, r)| r == id)
                .map(|(role, _)| (*role, id.as_str(), public.as_str()))
        })
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let derived = Derived::of(record)?;
    // Every key checked before any binding is written.
    for (role, key_id, public) in &wanted {
        if let Some(why) = derived.refusal(*role, key_id, public) {
            error!(
                security_alert = true,
                did = %record.did,
                key_id,
                reason = ?why,
                "a did:webs role key just minted does not match the document derived from it; \
                 nothing is recorded"
            );
            return Err(AppError::Internal(format!(
                "the {} key {key_id} of {} does not match the document derived from it \
                 ({why:?}); nothing was recorded",
                role_name(*role),
                record.did
            )));
        }
    }
    for (role, key_id, _) in &wanted {
        write(keys_ks, &derived.binding(*role, key_id)).await?;
    }
    Ok(())
}

/// Bind `record`'s role keys to their roles as its document states them, for
/// an identity whose keys are already recorded (the boot backfill). A key
/// already bound to a role is left as it is. A key that cannot be bound is
/// given a refusing binding, logged with `security_alert = true`, and
/// returned with why.
///
/// # Errors
/// A store failure, or a record whose document cannot be derived (its keys
/// are then untouched: [`refuse_role_keys`] is the caller's to apply).
pub async fn bind_role_keys(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
) -> Result<Vec<(String, Unbound)>, AppError> {
    let mut pending = Vec::new();
    for (role, key_id) in role_keys(record) {
        if !bound_to_a_role(keys_ks, &key_id).await? {
            pending.push((role, key_id));
        }
    }
    if pending.is_empty() {
        return Ok(Vec::new());
    }
    let derived = Derived::of(record)?;
    let mut unbound = Vec::new();
    for (role, key_id) in pending {
        let why = match keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&key_id))
            .await?
        {
            None => Some(Unbound::NoRecord),
            // A revoked or retired key (`keys/revoke` revokes one this
            // backfill refused) stays refused: bound, it would still be out
            // of force by its record, but it is never given a role again.
            Some(held) if held.status != vta_sdk::keys::KeyStatus::Active => {
                Some(Unbound::OutOfForce)
            }
            Some(held) => derived.refusal(role, &key_id, &held.public_key),
        };
        match why {
            None => {
                write(keys_ks, &derived.binding(role, &key_id)).await?;
                info!(did = %record.did, key_id, role = role_name(role), "bound a did:webs role key");
            }
            Some(Unbound::OutOfForce) => {
                info!(
                    did = %record.did,
                    key_id,
                    "a revoked or retired did:webs role key is left unbound and refused"
                );
                write(keys_ks, &refusing(&record.did, &key_id)).await?;
                unbound.push((key_id, Unbound::OutOfForce));
            }
            Some(why) => {
                error!(
                    security_alert = true,
                    did = %record.did,
                    key_id,
                    reason = ?why,
                    "a did:webs role key was not bound: the record and its own document \
                     disagree; it is refused for every use until it can be bound"
                );
                write(keys_ks, &refusing(&record.did, &key_id)).await?;
                unbound.push((key_id, why));
            }
        }
    }
    Ok(unbound)
}

/// Give every role key of `record` not bound to a role a refusing binding:
/// for an identity whose document cannot be derived, whose keys are then
/// used for nothing.
///
/// # Errors
/// A store failure.
pub async fn refuse_role_keys(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
) -> Result<Vec<(String, Unbound)>, AppError> {
    let mut out = Vec::new();
    for (_, key_id) in role_keys(record) {
        if !bound_to_a_role(keys_ks, &key_id).await? {
            write(keys_ks, &refusing(&record.did, &key_id)).await?;
            out.push((key_id, Unbound::NoDocument));
        }
    }
    Ok(out)
}

/// [`bind_role_keys`] for every did:webs identity this VTA holds. Run at
/// boot before anything is served.
///
/// An identity whose keys cannot be bound because its document cannot be
/// derived stops boot only when it is `own_did`, the VTA's own identity;
/// any other is alerted on, its role keys are refused
/// ([`refuse_role_keys`]), and boot goes on.
///
/// # Errors
/// A store failure, or the VTA's own identity's document not derivable.
pub async fn bind_held_role_keys(
    keys_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
    own_did: Option<&str>,
) -> Result<(), AppError> {
    for record in crate::webs_store::list(webs_ks).await? {
        if record.deactivated {
            continue;
        }
        if let Err(e) = bind_role_keys(keys_ks, &record).await {
            if own_did == Some(record.did.as_str()) {
                return Err(e);
            }
            error!(
                security_alert = true,
                did = %record.did,
                error = %e,
                "a held did:webs identity's role keys could not be bound; they are refused for \
                 every use, and boot goes on"
            );
            refuse_role_keys(keys_ks, &record).await?;
        }
    }
    Ok(())
}
