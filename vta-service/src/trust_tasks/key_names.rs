//! How a `keys/*` request names a key, and how a key record leaves the VTA
//! (`keys/_shared/0.2` CONVENTIONS §6, VTI-B084).
//!
//! The operations work on **storage ids**. A free-standing key created under
//! owner namespaces is stored at `<owner handle>/<name>`, so the wire name and
//! the storage id differ, and the translation happens here, at the Trust Task
//! boundary, in both directions:
//!
//! - inbound, [`resolve`] turns `keyId` (and `keyOwner`, on a 0.2 request) into
//!   a storage id: a DID URL as itself; any other name in the namespace of
//!   `keyOwner`, or of the authenticated caller when it is absent, and nowhere
//!   else (§6.3);
//! - outbound, [`wire_record`] gives a record its wire name and, on a 0.2
//!   response, its owner's current DID, and drops the storage-only handle;
//!   [`refusal`] takes the storage id out of an error message, and on a 0.2
//!   door answers a key the caller may not reach exactly as an absent one
//!   (§6.4).
//!
//! A 0.1 request cannot name another owner, so a bare name there means the
//! caller's own key first. Where the caller's namespace holds no such key, a
//! 0.1 request still reaches a key stored before owner namespaces under that
//! bare name, whoever owns it ([`legacy_fallback`]): such ids were unique
//! across the VTA when they were minted, and deployments name them so. The
//! usual scope and ACL checks still decide whether the caller may act on it;
//! each use is logged as deprecated, and the fallback goes when 0.1 does.
//! Keys created under owner namespaces are never reached this way.

use serde_json::Value;
use trust_tasks_rs::{TrustTask, TrustTaskCode};
use vta_sdk::keys::KeyRecord;

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations;
use crate::server::AppState;

use super::helpers::{TrustTaskOutcome, app_error_to_reject, reject_with_code};

/// The `keys/*` versions that pin `keys/_shared/0.2`.
const OWNER_AWARE: &[&str] = &[
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_SSHSIG_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_CSR_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2,
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6,
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1,
];

/// The `keys/*` versions over `keys/_shared/0.3`, whose `KeyType` lists
/// `mldsa87` and whose `SignAlgorithm` lists `ML-DSA-87`, but not `mlkem1024`.
/// A `keys/*` version leaves out a key its schema cannot carry.
const KEYS_SHARED_0_3: &[&str] = &[
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6,
    vta_sdk::trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1,
];

/// The `keys/*` versions over `keys/_shared/0.4`, whose `KeyType` lists
/// `mlkem1024`. The signing tasks have none: an ML-KEM key never signs.
const KEYS_SHARED_0_4: &[&str] = &[
    vta_sdk::trust_tasks::TASK_KEYS_LIST_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_IMPORT_0_5,
    vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_SET_EXPORTABILITY_0_4,
    vta_sdk::trust_tasks::TASK_KEYS_EXPORT_SECRET_0_4,
];

/// The `keys/_shared` vocabulary `doc`'s version speaks: what key types and
/// signing algorithms its schemas list.
pub(super) fn vocabulary(doc: &TrustTask<Value>) -> operations::keys::KeysVocabulary {
    let uri = doc.type_uri.to_string();
    if KEYS_SHARED_0_4.contains(&uri.as_str()) {
        operations::keys::KeysVocabulary::Shared0_4
    } else if KEYS_SHARED_0_3.contains(&uri.as_str()) {
        operations::keys::KeysVocabulary::Shared0_3
    } else {
        operations::keys::KeysVocabulary::Before0_3
    }
}

/// Whether `doc` is a `keys/*` version under owner namespaces: its records
/// carry `owner`, it may name another owner with `keyOwner`, and a key out of
/// reach is answered as `keys:notFound`.
pub(super) fn owner_aware(doc: &TrustTask<Value>) -> bool {
    let uri = doc.type_uri.to_string();
    OWNER_AWARE.contains(&uri.as_str())
}

/// The VTA's own DID, which names the [`vta_keys::owner::VTA_HANDLE`]
/// namespace.
pub(super) async fn vta_did(state: &AppState) -> Option<String> {
    state.config.read().await.vta_did.clone()
}

/// A key a request named: as the caller wrote it, and where it is stored.
#[derive(Debug, Clone)]
pub(super) struct Named {
    pub(super) wire: String,
    pub(super) storage: String,
}

/// Resolve `doc`'s `keyId` / `keyOwner` (§6.3). Every outcome but a DID URL
/// carrying `keyOwner` is a storage id, whether or not a key is stored there:
/// a caller with no namespace, an owner with none and a name not taken all
/// reach the operation as an absent key, and are answered as one.
pub(super) async fn resolve(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<Named, TrustTaskOutcome> {
    let text = |k: &str| doc.payload.get(k).and_then(Value::as_str);
    let wire = text("keyId").unwrap_or_default().to_string();
    let owner = text("keyOwner");
    if vta_keys::owner::is_did_url(&wire) {
        if owner.is_some() {
            return Err(reject_with_code(
                doc,
                family_code("invalidArgument"),
                "keyOwner must be absent when keyId is a DID URL, which names its key on its own",
                None,
            ));
        }
        return Ok(Named {
            storage: wire.clone(),
            wire,
        });
    }
    let owner_did = owner.unwrap_or(auth.did.as_str());
    let vta_did = vta_did(state).await;
    let storage = async {
        let handle =
            vta_keys::owner::handle_of(&state.keys_ks, owner_did, vta_did.as_deref()).await?;
        vta_keys::owner::resolve(&state.keys_ks, handle.as_deref(), &wire).await
    }
    .await
    .map_err(|e| app_error_to_reject(doc, e))?;
    if owner.is_none()
        && !owner_aware(doc)
        && let Some(legacy) = legacy_fallback(state, auth, doc, &wire, &storage).await?
    {
        return Ok(Named {
            wire,
            storage: legacy,
        });
    }
    Ok(Named { wire, storage })
}

/// The 0.1 fallback to a key stored before owner namespaces (VTI-B084,
/// deprecated with `keys/*` 0.1). When the caller's own namespace holds no
/// key named `wire`, a free-standing key stored under the bare id `wire` and
/// given an owner by the boot-time migration (which only a key written before
/// owner namespaces is) is the key a 0.1 request meant, whoever owns it. It only says where the key is; the
/// operation's scope and ACL checks decide, as for any key, whether the
/// caller may act on it.
async fn legacy_fallback(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    wire: &str,
    own: &str,
) -> Result<Option<String>, TrustTaskOutcome> {
    if own == wire {
        return Ok(None);
    }
    let reject = |e: AppError| app_error_to_reject(doc, e);
    if state
        .keys_ks
        .get_raw(crate::keys::store_key(own))
        .await
        .map_err(reject)?
        .is_some()
    {
        return Ok(None);
    }
    // Only a record the boot-time migration attributed: a bare-id record
    // with an owner. A key the VTA mints for itself after owner namespaces
    // may still sit at a bare id, but carries no owner handle, and a 0.1
    // request does not reach it this way.
    let legacy = state
        .keys_ks
        .get::<KeyRecord>(crate::keys::store_key(wire))
        .await
        .map_err(reject)?
        .is_some_and(|r| r.owner_handle.is_some() && !vta_keys::owner::is_did_url(&r.key_id));
    if !legacy {
        return Ok(None);
    }
    tracing::warn!(
        caller = %auth.did,
        key_id = %wire,
        task = %doc.type_uri,
        "deprecated: a keys/* 0.1 request named a key stored before owner namespaces by its bare \
         id; move the caller to the 0.2 version with keyOwner (VTI-B084)"
    );
    Ok(Some(wire.to_string()))
}

/// The owner handle the authenticated caller creates keys under (§6.2 item
/// 1), minted on its first key.
pub(super) async fn creator_handle(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<String, TrustTaskOutcome> {
    let vta_did = vta_did(state).await;
    vta_keys::owner::ensure_handle(&state.keys_ks, &auth.did, vta_did.as_deref())
        .await
        .map_err(|e| app_error_to_reject(doc, e))
}

/// The handle of `owner`'s namespace, for `keys/list/0.3`'s filter. An owner
/// with no namespace gets a handle no key carries, so its page is empty —
/// exactly as one whose namespace holds nothing the caller may see.
pub(super) async fn filter_handle(
    state: &AppState,
    owner: &str,
    doc: &TrustTask<Value>,
) -> Result<String, TrustTaskOutcome> {
    let vta_did = vta_did(state).await;
    vta_keys::owner::handle_of(&state.keys_ks, owner, vta_did.as_deref())
        .await
        .map(|h| h.unwrap_or_else(|| "-".to_string()))
        .map_err(|e| app_error_to_reject(doc, e))
}

/// `record` as a response carries it: its wire name, never the storage-only
/// handle or purpose, and — on an owner-aware response — the owner's current
/// DID.
pub(super) async fn wire_record(
    state: &AppState,
    mut record: KeyRecord,
    owner_aware: bool,
) -> KeyRecord {
    let handle = vta_keys::owner::record_handle(&record).map(str::to_string);
    record.key_id = vta_keys::owner::wire_name(&record).to_string();
    record.owner_handle = None;
    // Storage-only too: the shared `KeyRecord` component has no purpose member
    // (`additionalProperties: false`), so it never reaches the wire.
    record.purpose = None;
    record.owner = None;
    if owner_aware && let Some(handle) = handle {
        let vta_did = vta_did(state).await;
        record.owner = vta_keys::owner::owner_did(&state.keys_ks, &handle, vta_did.as_deref())
            .await
            .ok()
            .flatten();
    }
    record
}

/// The wire name a stored id is known by, for a response echoing an id the
/// operation returned.
pub(super) fn wire_id(named: &Named, storage_id: &str) -> String {
    if storage_id == named.storage {
        named.wire.clone()
    } else {
        storage_id.to_string()
    }
}

/// A `keys` family code (`keys:<local>`, CONVENTIONS §1).
pub(super) fn family_code(local: &str) -> TrustTaskCode {
    TrustTaskCode::Extended {
        slug: "keys".into(),
        local: local.into(),
    }
}

/// The answer for a key the caller may not act on, on an owner-aware door —
/// the same for a key that does not exist, one out of reach, and one in a
/// namespace that does not exist (§6.4).
pub(super) fn not_found(doc: &TrustTask<Value>, named: &Named) -> TrustTaskOutcome {
    reject_with_code(doc, family_code("notFound"), not_found_message(named), None)
}

pub(super) fn not_found_message(named: &Named) -> String {
    format!(
        "no key this caller may act on is named `{}` in the namespace the request names",
        named.wire
    )
}

/// `err` with the storage id in its message replaced by the wire name, so a
/// refusal never shows an owner handle.
pub(super) fn scrub(err: AppError, named: &Named) -> AppError {
    if named.storage == named.wire {
        return err;
    }
    let fix = |m: String| m.replace(&named.storage, &named.wire);
    match err {
        AppError::NotFound(m) => AppError::NotFound(fix(m)),
        AppError::Conflict(m) => AppError::Conflict(fix(m)),
        AppError::Forbidden(m) => AppError::Forbidden(fix(m)),
        AppError::Validation(m) => AppError::Validation(fix(m)),
        AppError::Gone(m) => AppError::Gone(fix(m)),
        AppError::Unauthorized(m) => AppError::Unauthorized(fix(m)),
        AppError::Internal(m) => AppError::Internal(fix(m)),
        other => other,
    }
}

/// Render an operation's refusal about a named key: on an owner-aware door a
/// key out of reach is `keys:notFound`, worded as an absent one; otherwise the
/// usual mapping, with the storage id taken out of the message.
pub(super) fn refusal(doc: &TrustTask<Value>, named: &Named, err: AppError) -> TrustTaskOutcome {
    if owner_aware(doc) && operations::keys::is_key_unreachable(&err, &named.storage) {
        return not_found(doc, named);
    }
    app_error_to_reject(doc, scrub(err, named))
}

/// A refusal of a request that names a key into existence (`keys/create`,
/// `keys/import`, `keys/rename`): on an owner-aware door a taken name is the
/// declared `keys:alreadyExists` — said only of the caller's own namespace,
/// where the name was looked up (§6.4).
pub(super) fn naming_refusal(doc: &TrustTask<Value>, err: AppError) -> TrustTaskOutcome {
    match err {
        AppError::Conflict(m) if owner_aware(doc) => {
            reject_with_code(doc, family_code("alreadyExists"), m, None)
        }
        other => app_error_to_reject(doc, other),
    }
}

/// [`refusal`]'s first half for a caller that renders its own codes: on an
/// owner-aware door, a key out of reach becomes a `NotFound` worded as an
/// absent key; otherwise the storage id is taken out of the message.
pub(super) fn reword(doc: &TrustTask<Value>, named: &Named, err: AppError) -> AppError {
    if owner_aware(doc) && operations::keys::is_key_unreachable(&err, &named.storage) {
        return AppError::NotFound(not_found_message(named));
    }
    scrub(err, named)
}

#[cfg(test)]
#[path = "key_names_tests.rs"]
mod tests;
