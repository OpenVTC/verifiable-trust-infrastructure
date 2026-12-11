//! `vta/dids/keys/list/1.1` under the did:webvh profile (key-roles plan,
//! step 8; CONVENTIONS §7, §8, §11).
//!
//! The read every client shows before and after a key-role change: an
//! identity's keys, role by role, read from its **verified** log, in the
//! projection the caller's ACL entry decides.
//!
//! - **Who may ask** (CONVENTIONS §7): any ACL role reaching the identity's
//!   context gets the `public` projection; a context `admin` or `super-admin`
//!   the `custody` projection. A caller that cannot reach the context is
//!   answered `vta/dids:notFound`, exactly as for an identity this VTA does not
//!   hold, so the refusal confirms nothing. This VTA narrows the public cell to
//!   exclude the `monitor` role, which reads no business data
//!   (`permissionDenied`).
//! - **What is read**: the stored log, validated as a resolver validates it
//!   ([`super::update::state_from_jsonl_pub`]), its key roles through
//!   [`vta_key_roles::listing`] — which never guesses a role (CONVENTIONS
//!   §3.1, `vta/dids:notKeyRoleIdentity`) — and the level as a verifier would
//!   establish it ([`vta_sdk::key_assurance::establish_levels`], VTI-KEY-199),
//!   below the declaration where the history does not support it.
//! - **Custody** (custody projection only): each key's custodian record
//!   (`role_binding:<key id>`) and key record — `keyId`, `origin`, export
//!   policy, `inBackups`, and the protection class stated no stronger than this
//!   VTA can show. Nothing private, and no boundary label (none is assigned
//!   below level 3).
//!
//! Not yet listed, because nothing served creates them: `pending` keys of a
//! change previewed against an existing identity (`keys/add`, `keys/rotate`),
//! and rotation records (`includeHistory` answers an empty `rotations`).
//!
//! Every refusal is audited as `did.keys.list`, outcome `denied`, with its
//! code. A successful read is not: it changes nothing (CONVENTIONS §12 lists
//! no read).

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::listing::{self, ListingError, UpdateKey, Version};
use vta_key_roles::role_keys::RoleBinding;
use vta_sdk::key_assurance::establish_levels;
use vta_sdk::keys::{KeyOrigin, KeyRecord};
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::{self, DidStores};
use crate::webvh_store;

/// The audit action of a refused listing.
pub const KEYS_LIST_ACTION: &str = "did.keys.list";

const CHANNEL: &str = "trust-task";

/// `vta/dids:notFound`.
const NOT_FOUND: &str = "vta/dids:notFound";

/// What a listing needs from the running service.
pub struct KeysListDeps<'a> {
    pub stores: DidStores<'a>,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub config: &'a crate::config::AppConfig,
}

/// What a listing was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeysListError {
    /// A code `vta/dids/keys/list/1.1` declares.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the caller reaches the context but not the cell.
    Denied(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl From<AppError> for KeysListError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeysListError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

fn not_found(did: &str) -> KeysListError {
    KeysListError::Refused {
        code: NOT_FOUND,
        message: format!("no identity {did} is held here that you may see"),
        details: None,
    }
}

/// `vta/dids/keys/list/1.1` for `auth`. `payload` has already been read
/// against the task's schema.
pub async fn list_identity_keys(
    deps: &KeysListDeps<'_>,
    auth: &AuthClaims,
    payload: &Value,
) -> Result<Value, KeysListError> {
    let did = payload
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let outcome = list(deps, auth, did, payload).await;
    let code = match &outcome {
        Ok(_) | Err(KeysListError::App(_)) => None,
        Err(KeysListError::Refused { code, .. }) => Some(*code),
        Err(KeysListError::Denied(_)) => Some("permissionDenied"),
    };
    if let Some(code) = code {
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            KEYS_LIST_ACTION,
            &auth.did,
            Some(did),
            "denied",
            Some(CHANNEL),
            None,
            Some(&format!("code={code}")),
        )
        .await;
    }
    outcome
}

async fn list(
    deps: &KeysListDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    payload: &Value,
) -> Result<Value, KeysListError> {
    let roles: Option<Vec<IdentityKeyRole>> = payload
        .get("roles")
        .map(|r| serde_json::from_value(r.clone()))
        .transpose()
        .map_err(|e| AppError::Validation(format!("roles: {e}")))?;
    let flag = |k: &str| payload.get(k).and_then(Value::as_bool).unwrap_or(false);
    let (include_ended, include_history) = (flag("includeEnded"), flag("includeHistory"));

    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(deps.stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    if auth.require_read().is_err() {
        return Err(KeysListError::Denied(
            "the monitor role reads no identity's keys".into(),
        ));
    }
    // CONVENTIONS §3.2: an identity under an ineligible method, or one this
    // VTA holds no profile for, carries no key roles to list.
    vta_key_roles::require_eligible(summary.method)?;
    if !matches!(summary.method, "webvh" | "scid:vh") {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: summary.method.to_string(),
            missing: None,
        }
        .into());
    }

    let webvh_ks = deps.stores.webvh_ks;
    let Some(log_did) = webvh_store::log_did_for(webvh_ks, did).await? else {
        return Err(not_found(did));
    };
    let log = webvh_store::get_did_log(webvh_ks, &log_did)
        .await?
        .ok_or_else(|| AppError::Internal(format!("the log of {log_did} is missing")))?;
    let state = super::update::state_from_jsonl_pub(&log)
        .map_err(|e| AppError::Internal(format!("read the log of {log_did}: {e}")))?;

    let mut versions = Vec::with_capacity(state.log_entries().len());
    let ids: Vec<String> = state
        .log_entries()
        .iter()
        .map(|e| e.get_version_id().to_string())
        .collect();
    for (entry, version_id) in state.log_entries().iter().zip(&ids) {
        let params = &entry.validated_parameters;
        let update_keys = params
            .active_update_keys
            .iter()
            .map(|k| {
                let mb = k.as_str().to_string();
                Secret::base58_hash_string(&mb)
                    .map(|commitment| UpdateKey {
                        public_key_multibase: mb,
                        commitment,
                    })
                    .map_err(|e| AppError::Internal(format!("hash an update key: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        versions.push(Version {
            version_id,
            document: entry.get_state(),
            update_keys,
            next_key_hashes: params
                .next_key_hashes
                .as_ref()
                .map(|h| h.iter().map(|m| m.as_str().to_string()).collect())
                .unwrap_or_default(),
        });
    }

    let asked = listing::roles_asked(roles.as_deref());
    // did:webvh's update keys are Ed25519 (method profile §2), which a
    // commitment does not reveal.
    let roles =
        listing::list(&versions, &asked, include_ended, KeyType::Ed25519).map_err(|e| match e {
            ListingError::NotKeyRoleIdentity(reason) => {
                KeysListError::from(KeyRoleRefusal::NotKeyRoleIdentity(reason))
            }
            other => AppError::Internal(format!("list the keys of {log_did}: {other}")).into(),
        })?;

    // VTI-KEY-199: the level as a verifier establishes it, not as declared.
    let history = vta_sdk::key_assurance::webvh::history(&state)
        .map_err(|e| AppError::Internal(format!("read the history of {log_did}: {e}")))?;
    let level = establish_levels(&history)
        .last()
        .map(|l| l.level().number())
        .unwrap_or(1);

    // CONVENTIONS §7, §11: custody for a context administrator only. Read
    // through the act scope (`has_context_access`), never the context list.
    let custody = auth.role == Role::Admin && auth.has_context_access(&context_id);
    let mut roles = serde_json::to_value(&roles).map_err(AppError::from)?;
    if custody {
        let held =
            crate::operations::dids::role_keys::bindings_for(deps.stores.keys_ks, &log_did).await?;
        let protection = super::key_roles::derived_protection(deps.config);
        for summary in roles.as_array_mut().into_iter().flatten() {
            for key in summary["keys"].as_array_mut().into_iter().flatten() {
                add_custody(key, &held, protection)?;
            }
        }
    }

    let mut response = json!({
        "did": did,
        "method": summary.method,
        "versionId": ids.last().cloned().unwrap_or_default(),
        "projection": if custody { "custody" } else { "public" },
        "assuranceLevel": level,
        "roles": roles,
    });
    if include_history {
        // No served task records a rotation yet (keys/rotate, keys/retire,
        // keys/revoke): the history is truthfully empty.
        response["rotations"] = json!([]);
    }
    Ok(response)
}

/// The custody of one listed key (`IdentityKeyCustody`), from the custodian
/// record and key record that hold it, or `externalCustodian` for a key this
/// VTA holds no record of.
fn add_custody(
    key: &mut Value,
    held: &[(RoleBinding, Option<KeyRecord>)],
    protection: &'static str,
) -> Result<(), AppError> {
    let public = key.get("publicKeyMultibase").and_then(Value::as_str);
    let commitment = key.get("commitment").and_then(Value::as_str);
    let found = held.iter().find_map(|(b, r)| {
        let r = r.as_ref()?;
        let matches = match (public, commitment) {
            (Some(p), _) => r.public_key == p,
            (None, Some(c)) => Secret::base58_hash_string(&r.public_key).is_ok_and(|h| h == c),
            _ => false,
        };
        matches.then_some((b, r))
    });
    let Some((binding, record)) = found else {
        key["custody"] = json!({
            "exportable": false,
            "neverExportable": true,
            "inBackups": false,
            "protection": "externalCustodian",
        });
        return Ok(());
    };
    let never = binding.export.never_exportable;
    key["custody"] = json!({
        "keyId": record.key_id,
        "origin": match record.origin {
            KeyOrigin::Derived => "derived",
            KeyOrigin::Imported => "imported",
            KeyOrigin::Internal => "internal",
        },
        "exportable": !never && record.exportable == Some(true),
        "neverExportable": never,
        "inBackups": binding.export.in_backups,
        "protection": protection,
    });
    if let Some(label) = &record.label {
        key["label"] = json!(label);
    }
    Ok(())
}
