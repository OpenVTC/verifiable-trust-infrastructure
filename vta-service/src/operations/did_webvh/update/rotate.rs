//! `rotate_did_webvh_keys` — replace the key material behind every
//! verification method of a `did:webvh`, then append the document through
//! [`super::update_did_webvh`].
//!
//! # What a rotation must preserve, and what it must replace
//!
//! A rotation replaces **key material**. Everything a relying party or one of
//! this VTA's own subsystems addresses a key *by* stays exactly as it was:
//!
//! - **the algorithm** (VTI-KEY-012), read from the method's key record, which
//!   must hold the key the document publishes. An X25519 key-agreement method
//!   is replaced by an X25519 key, an ML-DSA-44 method by an ML-DSA-44 key. A
//!   method whose key the VTA holds no record for is left untouched; a method
//!   id outside the DID, or a record of another context, is refused. The first version
//!   of this function minted Ed25519 for every method, so rotating a DID with a
//!   key-agreement key published an Ed25519 key under an X25519 method — a DID
//!   nobody could encrypt to afterwards;
//! - **the method ids, and so every relationship** (VTI-KEY-020). The first
//!   version renumbered each method to a fresh `#key-N` and remapped only
//!   `authentication`, `assertionMethod` and `keyAgreement`, so
//!   `capabilityInvocation` and `capabilityDelegation` were left naming methods
//!   the document no longer carried. Renumbering also broke every consumer that
//!   addresses its own keys by id — the VTA's `{vta_did}#key-0` issuer key and
//!   `#key-1` DIDComm key, the VTC's `vtc_did#key-0` / `#key-1` — so rotating
//!   either node's DID left it unable to sign or decrypt as itself. Keeping the
//!   id and replacing the key keeps every reference valid by construction;
//!   `did:webvh`'s versioned history is what distinguishes the key an id named at
//!   one version from the key it names now, which is why a signature made before
//!   the rotation still verifies against the entry current when it was made;
//! - **the custody properties of the key**: a method whose key was marked
//!   non-exportable gets a replacement marked non-exportable; one whose key is an
//!   internal (non-extractable) key is refused rather than downgraded to a derived
//!   key the seed can reproduce.
//!
//! # Records: the new key is findable, the old one is retired, nothing is lost
//!
//! Each new key gets a [`KeyRecord`] under the method id, so `keys/sign`,
//! `keys/export-secret` and the VTA's own key loads find it. The first version
//! wrote none — the keys it published existed only as consumed derivation-path
//! indices. The record it replaces is kept, under `{method id}@{versionId it was
//! current at}`, with status `revoked`, so the audit trail can still say which key
//! an id named at a given version, and the VTA refuses to sign with it
//! (VTI-KEY-042).
//!
//! The new keys' derivation paths are written as inert (`revoked`) staging
//! records before the log entry is appended, and promoted only once it is: a
//! crash between the two leaves the paths recorded rather than a published key
//! nobody can re-derive, and a failed append leaves the active records exactly
//! as they were.
//!
//! The promotion is not the request's to abandon. It runs in the same spawned
//! task as the log write (the orchestrator's `OnCommit`), so a request future
//! dropped after the write was issued (a client that hangs up, a transport
//! timeout) still ends with the new keys promoted, rather than published with
//! only a revoked staging record behind them. A crash in that window is
//! finished at boot by [`recover_staged_rotations`], which promotes a staging
//! record whose key the DID's log publishes and removes every other one.
//!
//! The authorization keys and the pre-rotation commitment rotate as a
//! consequence of the document update (see [`super::update_did_webvh`]),
//! except on an entry that *activates* pre-rotation, where the authorization
//! keys stay in force because the commitment this entry publishes is what
//! authorizes the next one.

use std::collections::HashMap;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use chrono::Utc;
use didwebvh_rs::log_entry::LogEntryMethods;
use serde_json::Value;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

use super::errors::UpdateDidWebvhError;
use super::options::{RotateDidWebvhKeysOptions, UpdateDidWebvhOptions, UpdateDidWebvhResult};
use super::orchestrator::{Commit, OnCommit, update_did_webvh_tracked};
use super::state::{find_record_by_scid, state_from_jsonl};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::store_key;
use crate::operations::did_webvh::concurrency::DID_UPDATE_LOCKS;
use crate::store::KeyspaceHandle;
use crate::webvh_store;

/// The relationships a verification method can be referenced from, or
/// embedded in. All five of DID Core's — a rotation that skips one leaves it
/// naming a key the document no longer publishes.
pub(super) const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// One method the rotation replaces the key of.
#[derive(Clone)]
struct Rotated {
    /// Absolute method id (`did:webvh:…#frag`), the key record's id.
    vm_id: String,
    key_type: KeyType,
    path: String,
    public_key: String,
    /// The record being replaced, when the VTA holds one.
    previous: Option<KeyRecord>,
}

/// Rotate the key behind every verification method (preserving each method's
/// id, type and algorithm), then drive the doc-bearing [`super::update_did_webvh`]
/// path. See the module docs for what is preserved and why.
pub async fn rotate_did_webvh_keys(
    deps: &super::super::WebvhDeps<'_>,
    auth: &AuthClaims,
    scid: &str,
    opts: RotateDidWebvhKeysOptions,
    vta_did: Option<&str>,
    identity_secrets: Option<std::sync::Arc<dyn crate::operations::own_identity::OwnSecretHolders>>,
    channel: &str,
) -> Result<UpdateDidWebvhResult, UpdateDidWebvhError> {
    // 1. Load record + log.
    let record = find_record_by_scid(deps.webvh_ks, scid)
        .await?
        .ok_or_else(|| UpdateDidWebvhError::NotFound(format!("SCID {scid} not found")))?;
    auth.require_admin()
        .map_err(|e| UpdateDidWebvhError::Forbidden(format!("admin required: {e}")))?;
    auth.require_context(&record.context_id).map_err(|_| {
        UpdateDidWebvhError::Forbidden(format!(
            "caller has no admin role in context `{}`",
            record.context_id
        ))
    })?;
    // A key-role identity is refused here, before any key is minted, as well
    // as in the update it would end in: its keys change only through the
    // key-role tasks (VTI-KEY-113, VTI-KEY-180).
    super::orchestrator::refuse_key_role_identity(
        deps.webvh_ks,
        deps.plans_ks,
        deps.audit,
        auth,
        &record,
        channel,
    )
    .await?;

    // The VTA's own DID, hosted: the rotation ends the mediator session its
    // replaced keys authenticated, at the commit (VTI-KEY-125), so the entry
    // publishing the new keys has to reach the host on a path that needs no
    // such session — the Trust-Task HTTPS binding. A host reachable only over
    // TSP or DIDComm could never be sent the entry, and the mediator would
    // refuse the new keys until it was: the VTA cut off with no way back.
    // Refused here, before anything is minted (#3284 review, S1).
    let own_identity = vta_did == Some(record.did.as_str());
    if own_identity && record.server_id != "serverless" {
        let server = webvh_store::get_server(deps.webvh_ks, &record.server_id)
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("get_server: {e}")))?
            .ok_or_else(|| {
                UpdateDidWebvhError::Publish(format!(
                    "webvh server `{}` referenced by DID is missing",
                    record.server_id
                ))
            })?;
        let host = crate::operations::did_webvh::host::host_client(deps, &record.did, &server)
            .await
            .map_err(|e| UpdateDidWebvhError::publish_failed("resolve the hosting server", e))?;
        if !host.reachable_over_https() {
            return Err(UpdateDidWebvhError::Conflict(format!(
                "{} is this VTA's own DID, hosted by {}, which advertises no HTTPS endpoint \
                 (TrustTaskHTTPS, or WebVHHosting at an https:// origin). Rotating this VTA's own \
                 keys ends its mediator session, which the replaced keys authenticated, so the \
                 entry publishing the new keys could reach that host over neither TSP nor \
                 DIDComm, and the mediator would refuse the new keys until it did. Add an HTTPS \
                 endpoint to the host, or move the DID to a host that has one, then rotate",
                record.did, server.did
            )));
        }
    }

    let did_log = webvh_store::get_did_log(deps.webvh_ks, &record.did)
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("get_did_log: {e}")))?
        .ok_or_else(|| {
            UpdateDidWebvhError::Library(format!("DID log missing for {}", record.did))
        })?;
    let state = state_from_jsonl(&did_log)?;
    let last = state.log_entries().last().ok_or_else(|| {
        UpdateDidWebvhError::Library(format!("DID {} has no log entries", record.did))
    })?;
    // Pinned for the append below: a concurrent update between this read and
    // the append is refused, so two rotations cannot both promote keys for the
    // same method ids.
    let prior_version_id = last.get_version_id().to_string();
    let current_doc = last.log_entry.get_did_document().map_err(|e| {
        UpdateDidWebvhError::Library(format!("extract document from last entry: {e}"))
    })?;

    // 2. Resolve context base path — every new key is derived under it
    //    (VTI-KEY-030), which is also what key custody checks on every later use.
    let context = crate::contexts::get_context(deps.contexts_ks, &record.context_id)
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("get_context: {e}")))?
        .ok_or_else(|| {
            UpdateDidWebvhError::Library(format!(
                "context `{}` referenced by DID is missing",
                record.context_id
            ))
        })?;

    // 3. Replace the key of every method, wherever it is declared.
    let mut new_doc = current_doc.clone();
    let engine = deps.key_engine;
    let seed_id = engine.active_seed_id(deps.keys_ks).await.map_err(|e| {
        UpdateDidWebvhError::Persistence(format!("could not load active seed id: {e}"))
    })?;

    let mut rotated: Vec<Rotated> = Vec::new();
    {
        let obj = new_doc.as_object_mut().ok_or_else(|| {
            UpdateDidWebvhError::Library("current document is not a JSON object".into())
        })?;
        // Declared methods, and methods embedded in a relationship array. A
        // string entry in a relationship is a reference, and keeps pointing at
        // the same id, so it needs nothing.
        let mut methods: Vec<&mut Value> = Vec::new();
        for (field, value) in obj.iter_mut() {
            let Value::Array(entries) = value else {
                continue;
            };
            if field == "verificationMethod" {
                methods.extend(entries.iter_mut());
            } else if RELATIONSHIPS.contains(&field.as_str()) {
                methods.extend(entries.iter_mut().filter(|e| e.is_object()));
            }
        }
        if methods.is_empty() {
            return Err(UpdateDidWebvhError::Library(
                "current document declares no verification methods to rotate".into(),
            ));
        }

        for (i, vm) in methods.into_iter().enumerate() {
            let Some(entry) = rotate_one(
                deps.keys_ks,
                engine,
                seed_id,
                &context.base_path,
                &record.did,
                &record.context_id,
                i,
                vm,
            )
            .await?
            else {
                continue;
            };
            if rotated.iter().any(|r| r.vm_id == entry.vm_id) {
                return Err(UpdateDidWebvhError::InvalidDocument(format!(
                    "verification method `{}` is declared more than once",
                    entry.vm_id
                )));
            }
            rotated.push(entry);
        }
    }

    if rotated.is_empty() {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "{} declares no verification method whose key this VTA holds; there is nothing \
             it can rotate",
            record.did
        )));
    }

    // 3a. An X-Wing key-agreement method has no key of its own: it is derived
    //     from the X25519 key-agreement secret just replaced, so it is
    //     re-derived from the new one here, or the document would go on
    //     publishing a key nobody can open (keys/_shared/0.2 CONVENTIONS §7).
    if super::xwing::publishes_xwing(&new_doc) {
        let mut rotated_ka = Vec::new();
        for r in rotated.iter().filter(|r| r.key_type == KeyType::X25519) {
            let secret = crate::keys::custody::derive_secret_in_base(
                deps.keys_ks,
                engine,
                Some(seed_id),
                &context.base_path,
                &r.path,
                &r.key_type,
            )
            .await
            .map_err(|e| match e {
                AppError::Forbidden(m) => UpdateDidWebvhError::Forbidden(m),
                e => UpdateDidWebvhError::Persistence(format!(
                    "derive the rotated key-agreement key `{}`: {e}",
                    r.vm_id
                )),
            })?;
            rotated_ka.push((r.vm_id.clone(), secret));
        }
        super::xwing::rederive_after_rotation(&mut new_doc, &record.did, &rotated_ka)?;
    }

    // 4. Stage the new keys' paths durably, inert, before anything is published.
    //    Staging ids are unique to this rotation, so a concurrent rotation that
    //    loses the version race cleans up only its own staging records.
    let rotation_id = uuid::Uuid::new_v4();
    for r in &rotated {
        let id = staging_id(&r.vm_id, &rotation_id);
        deps.keys_ks
            .insert(
                store_key(&id),
                &new_record(r, &id, &record.context_id, seed_id, false),
            )
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("stage rotated key: {e}")))?;
    }

    // 5. What must follow the commit, owned so it can outlive this request:
    //    promote the records and, for the VTA's own DID, swap the new keys into
    //    every holder of its live secrets — the shared resolver and the live
    //    messaging session's own copy — so DIDComm and TSP decrypt what peers
    //    encrypt to the new key-agreement key and sign with the new signing key
    //    from this moment (VTI-KEY-122: from the first use of the new key, never
    //    sign with the retiring one; VTI-KEY-125: the replaced key is used for
    //    nothing). Waiting for a restart left the VTA unable to read anything
    //    sent to it after the rotation published, and swapping the shared
    //    resolver alone left the session on the retired keys until it
    //    reconnected (#3253 review).
    let own_identity = if own_identity {
        match identity_secrets {
            Some(holders) => Some((
                holders,
                own_identity_secrets(deps.keys_ks, engine, seed_id, &context.base_path, &rotated)
                    .await,
            )),
            None => {
                tracing::warn!(
                    did = %record.did,
                    "rotating this VTA's own DID on a path with no live secrets resolver; \
                     restart the VTA to load the new keys"
                );
                None
            }
        }
    } else {
        None
    };
    let on_commit: OnCommit = {
        let keys_ks = deps.keys_ks.clone();
        let rotated = rotated.clone();
        let prior_version_id = prior_version_id.clone();
        let context_id = record.context_id.clone();
        Box::new(move || {
            Box::pin(async move {
                let promoted = promote(
                    &keys_ks,
                    &rotated,
                    &prior_version_id,
                    &rotation_id,
                    &context_id,
                    seed_id,
                )
                .await;
                #[cfg(test)]
                let promoted = match rotated.first() {
                    Some(r)
                        if crate::operations::key_custody::test_hooks::should_fail(
                            "promote",
                            r.vm_id.split('#').next().unwrap_or_default(),
                        ) =>
                    {
                        Err(UpdateDidWebvhError::Persistence("injected".into()))
                    }
                    _ => promoted,
                };
                // Whatever the promotion returned: the entry publishing the
                // new keys is committed, so the replaced ones leave every
                // holder now. A failed promotion is finished by the boot
                // recovery; returning before the swap left the live session
                // on the retired keys until a restart (#3268 review).
                if let Some((holders, secrets)) = own_identity {
                    install_own_identity(&*holders, &rotated, secrets).await;
                }
                if promoted.is_err() {
                    revoke_unpromoted_predecessors(&keys_ks, &rotated).await;
                }
                promoted
            })
        })
    };

    // 6. Drive the generic update path. The doc-bearing branch rotates the
    //    authorization keys + pre-rotation as a side effect (see the note above
    //    for the one entry where it does not).
    let label = opts
        .label
        .or_else(|| Some(format!("rotate-keys for {}", record.did)));
    let result = update_did_webvh_tracked(
        deps,
        auth,
        scid,
        UpdateDidWebvhOptions {
            document: Some(new_doc),
            pre_rotation_count: opts.pre_rotation_count,
            witnesses: None,
            watchers: None,
            ttl: None,
            label,
            expected_version_id: Some(prior_version_id.clone()),
            scid_also_known_as: None,
        },
        vta_did,
        channel,
        Some(on_commit),
    )
    .await;
    let result = match result {
        Ok(result) => result,
        Err((e, Commit::NotCommitted)) => {
            // Nothing was written: unstage, leaving the active records as
            // they were.
            for r in &rotated {
                let _ = deps
                    .keys_ks
                    .remove(store_key(&staging_id(&r.vm_id, &rotation_id)))
                    .await;
            }
            return Err(e);
        }
        Err((e, Commit::Committed)) => {
            // The entry publishing the new keys is the DID's local head. The
            // promotion ran with the write unless it is what failed, in which
            // case the staging records stay for the boot recovery to promote;
            // unstaging here would leave published keys nobody can re-derive.
            // The next update's reconcile republishes the head.
            if vta_did == Some(record.did.as_str()) {
                // This VTA's own: its mediator session was ended at the
                // commit, and the mediator refuses the new keys until the
                // entry is published, so the VTA stays off its mediator until
                // then (#3284 review, S1). The publish needs no session: any
                // update of the DID sent to this VTA over HTTPS republishes
                // the unconfirmed head first (the reconcile) and then appends.
                tracing::error!(
                    security_alert = true,
                    did = %record.did, error = %e,
                    "a rotation of this VTA's own DID committed locally but did not finish: if \
                     its entry was not published, the mediator refuses the new keys and this VTA \
                     stays off its mediator until it is. Publish it over HTTPS with any update of \
                     the DID, for example `pnm --transport rest did-mgmt dids edit --did {} --ttl \
                     <seconds> --yes`",
                    record.did
                );
            } else {
                tracing::warn!(
                    did = %record.did, error = %e,
                    "rotation committed locally but a later step failed"
                );
            }
            return Err(e);
        }
    };

    crate::audit::record_best_effort(
        deps.audit,
        "did.webvh.rotate_keys",
        &auth.did,
        Some(&record.did),
        "success",
        Some(channel),
        Some(&record.context_id),
    )
    .await;
    tracing::info!(
        channel,
        did = %record.did,
        scid = %scid,
        methods = rotated.len(),
        version = %result.new_version_id,
        "did:webvh keys rotated"
    );

    Ok(result)
}

/// The rotated keys of the VTA's own DID as live-resolver secrets, under their
/// (unchanged) method ids. Derived before the commit so the promotion task
/// needs no seed.
///
/// A key agreement key replaced in place cannot stay decryptable alongside its
/// successor: both carry the same method id, and the resolver answers one
/// secret per id. A message encrypted to the retired key and still in transit
/// when the rotation lands fails to decrypt and must be resent. Keeping the
/// retiring key usable for decryption (VTI-KEY-122's overlap) needs the new
/// key-agreement key under a new method id, which the VTA's and VTC's fixed
/// `#key-1` addressing does not yet allow.
async fn own_identity_secrets(
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    seed_id: u32,
    base_path: &str,
    rotated: &[Rotated],
) -> Vec<Secret> {
    let mut secrets = Vec::new();
    for r in rotated {
        let secret = match r.key_type {
            ref t if resolver_holds(t) => {
                crate::keys::custody::derive_secret_in_base(
                    keys_ks,
                    engine,
                    Some(seed_id),
                    base_path,
                    &r.path,
                    &r.key_type,
                )
                .await
            }
            _ => {
                tracing::warn!(
                    vm_id = %r.vm_id,
                    "rotated a {:?} key on this VTA's own DID; it is not held by the \
                     messaging resolver and is loaded on its next use",
                    r.key_type
                );
                continue;
            }
        };
        match secret {
            Ok(mut secret) => {
                secret.id = r.vm_id.clone();
                secrets.push(secret);
            }
            Err(e) => tracing::error!(
                vm_id = %r.vm_id, error = %e,
                "could not derive the rotated key for the live resolver; restart the VTA"
            ),
        }
    }
    secrets
}

/// Whether the live secrets resolver holds keys of this type: the ones a
/// messaging session signs, authcrypts or decrypts with.
fn resolver_holds(key_type: &KeyType) -> bool {
    matches!(
        key_type,
        KeyType::Ed25519 | KeyType::X25519 | KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87
    )
}

/// Replace the VTA's live secrets with the rotated ones, in every holder.
///
/// Every rotated method's id leaves every holder first — so a key whose
/// successor could not be derived (logged by [`own_identity_secrets`]) is
/// gone rather than left signing under its id — and the successors are then
/// installed under the same ids, all under
/// [`crate::operations::own_identity::OWN_SECRETS_LOCK`]: a messaging connect
/// racing the rotation either copies the new keys or is installed first and
/// reached here (VTI-KEY-122, VTI-KEY-125).
async fn install_own_identity(
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    rotated: &[Rotated],
    secrets: Vec<Secret>,
) {
    let retired: Vec<String> = rotated.iter().map(|r| r.vm_id.clone()).collect();
    // Every method's key is replaced, the messaging keys among them: the
    // session they authenticated is ended.
    crate::operations::own_identity::replace_own_secrets(holders, &retired, &secrets, true).await;
    let installed: Vec<&str> = secrets.iter().map(|s| s.id.as_str()).collect();
    for r in rotated {
        let id = &r.vm_id;
        if installed.contains(&id.as_str()) {
            tracing::info!(vm_id = %id, "live secret replaced after rotation");
        } else if resolver_holds(&r.key_type) {
            tracing::error!(
                security_alert = true,
                vm_id = %id,
                "a rotated key of this VTA's own DID was taken out of its live secrets with no \
                 successor loaded; restart the VTA to load it"
            );
        }
    }
}

/// The id a rotated key's path is staged under until the entry publishing it
/// is appended — unique to one rotation.
fn staging_id(vm_id: &str, rotation_id: &uuid::Uuid) -> String {
    format!("{vm_id}{STAGING_MARK}{rotation_id}")
}

/// What separates a method id from the rotation id in a staging record's id.
const STAGING_MARK: &str = "@rotating-";

/// What [`recover_staged_rotations`] did, by record id.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct StagedRotationRecovery {
    /// Method ids whose staged key the DID's current document publishes, now
    /// the method's active record.
    pub promoted: Vec<String>,
    /// History records (`{method id}@{versionId}`, revoked) written for a
    /// staged key the log published and a later entry already replaced.
    pub retired: Vec<String>,
    /// Staging records removed because the log never published their key.
    pub removed: Vec<String>,
}

/// Finish, at boot, every rotation a crash interrupted between its log write
/// and its promotion.
///
/// A rotation's staging record (`{method id}@rotating-{uuid}`, revoked) whose
/// key the DID's current document publishes under that method is promoted
/// exactly as the rotation would have: the record it replaces is retired under
/// the version it was last current at, and the staged key becomes the method's
/// active record. A staged key the log published but a later entry has since
/// replaced is kept as that history record, revoked. Every other staging record
/// (the rotation never committed, or its DID is gone) is removed. The records
/// are only ever read against the VTA's own stored log, never a host's copy.
///
/// A staging record is left untouched — and logged — when the method's active
/// record belongs to another context, or the DID's log cannot be parsed: those
/// need an operator, not a guess.
pub async fn recover_staged_rotations(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
) -> Result<StagedRotationRecovery, AppError> {
    let mut report = StagedRotationRecovery::default();
    // Per DID: the (versionId, document) of every log entry, or `None` for a
    // DID with no log.
    let mut logs: HashMap<String, Option<Vec<(String, Value)>>> = HashMap::new();

    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(staged) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        let Some((vm_id, _)) = staged.key_id.split_once(STAGING_MARK) else {
            continue;
        };
        let vm_id = vm_id.to_string();
        let Some((did, _)) = vm_id.split_once('#') else {
            keys_ks.remove(store_key(&staged.key_id)).await?;
            report.removed.push(staged.key_id.clone());
            continue;
        };
        let _guard = DID_UPDATE_LOCKS.acquire(did).await;

        if !logs.contains_key(did) {
            let entries = match webvh_store::get_did_log(webvh_ks, did).await? {
                None => None,
                Some(jsonl) => match state_from_jsonl(&jsonl) {
                    Ok(state) => Some(
                        state
                            .log_entries()
                            .iter()
                            .filter_map(|e| {
                                Some((
                                    e.get_version_id().to_string(),
                                    e.log_entry.get_did_document().ok()?,
                                ))
                            })
                            .collect(),
                    ),
                    Err(e) => {
                        tracing::error!(
                            did, error = %e,
                            "cannot read the DID log to recover an interrupted key rotation; \
                             leaving its staging records"
                        );
                        continue;
                    }
                },
            };
            logs.insert(did.to_string(), entries);
        }
        let history: Vec<(&str, Option<String>)> = logs[did]
            .iter()
            .flatten()
            .map(|(version, doc)| (version.as_str(), published_key(doc, did, &vm_id)))
            .collect();
        let publishes = |k: &Option<String>| k.as_deref() == Some(staged.public_key.as_str());

        if history.last().is_some_and(|(_, k)| publishes(k)) {
            let active: Option<KeyRecord> = keys_ks.get(store_key(&vm_id)).await?;
            let already = active
                .as_ref()
                .is_some_and(|a| a.public_key == staged.public_key);
            if !already {
                if let Some(active) = &active {
                    if active.context_id != staged.context_id {
                        tracing::error!(
                            vm_id = %vm_id,
                            "the active record of a method an interrupted rotation staged a \
                             key for belongs to another context; leaving it for an operator"
                        );
                        continue;
                    }
                    // The version the replaced key was last current at: the
                    // entry before the run that publishes the staged key.
                    let first = history
                        .iter()
                        .rposition(|(_, k)| !publishes(k))
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    if let Some(prior) = first.checked_sub(1).map(|i| history[i].0) {
                        let retired_id = format!("{vm_id}@{prior}");
                        let mut retired = active.clone();
                        retired.key_id = retired_id.clone();
                        retired.status = KeyStatus::Revoked;
                        retired.updated_at = Utc::now();
                        keys_ks.insert(store_key(&retired_id), &retired).await?;
                    }
                }
                let mut promoted = staged.clone();
                promoted.key_id = vm_id.clone();
                promoted.status = KeyStatus::Active;
                promoted.updated_at = Utc::now();
                keys_ks.insert(store_key(&vm_id), &promoted).await?;
            }
            keys_ks.remove(store_key(&staged.key_id)).await?;
            tracing::warn!(vm_id = %vm_id, "promoted the key of an interrupted rotation");
            report.promoted.push(vm_id);
        } else if let Some(last) = history.iter().rposition(|(_, k)| publishes(k)) {
            let retired_id = format!("{vm_id}@{}", history[last].0);
            if keys_ks
                .get::<KeyRecord>(store_key(&retired_id))
                .await?
                .is_none()
            {
                let mut retired = staged.clone();
                retired.key_id = retired_id.clone();
                retired.status = KeyStatus::Revoked;
                retired.updated_at = Utc::now();
                keys_ks.insert(store_key(&retired_id), &retired).await?;
            }
            keys_ks.remove(store_key(&staged.key_id)).await?;
            report.retired.push(retired_id);
        } else {
            keys_ks.remove(store_key(&staged.key_id)).await?;
            report.removed.push(staged.key_id.clone());
        }
    }
    Ok(report)
}

/// The `publicKeyMultibase` `doc` publishes under `vm_id`, declared or
/// embedded in a relationship, with a relative id resolved against `did`.
fn published_key(doc: &Value, did: &str, vm_id: &str) -> Option<String> {
    let obj = doc.as_object()?;
    std::iter::once("verificationMethod")
        .chain(RELATIONSHIPS)
        .filter_map(|field| obj.get(field)?.as_array())
        .flatten()
        .filter_map(Value::as_object)
        .find(|m| {
            m.get("id").and_then(Value::as_str).is_some_and(|id| {
                id == vm_id || (id.starts_with('#') && format!("{did}{id}") == vm_id)
            })
        })
        .and_then(|m| m.get("publicKeyMultibase")?.as_str().map(str::to_string))
}

/// Retire each replaced record under the version it was current at, install
/// the new one under the method id, drop the staging copy.
async fn promote(
    keys_ks: &KeyspaceHandle,
    rotated: &[Rotated],
    prior_version_id: &str,
    rotation_id: &uuid::Uuid,
    context_id: &str,
    seed_id: u32,
) -> Result<(), UpdateDidWebvhError> {
    let now = Utc::now();
    for r in rotated {
        if let Some(previous) = &r.previous {
            let retired_id = format!("{}@{prior_version_id}", r.vm_id);
            let mut retired = previous.clone();
            retired.key_id = retired_id.clone();
            retired.status = KeyStatus::Revoked;
            retired.updated_at = now;
            keys_ks
                .insert(store_key(&retired_id), &retired)
                .await
                .map_err(|e| UpdateDidWebvhError::Persistence(format!("retire key: {e}")))?;
        }
        keys_ks
            .insert(
                store_key(&r.vm_id),
                &new_record(r, &r.vm_id, context_id, seed_id, true),
            )
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("install rotated key: {e}")))?;
        let _ = keys_ks
            .remove(store_key(&staging_id(&r.vm_id, rotation_id)))
            .await;
    }
    Ok(())
}

/// After a failed promotion (#3268 review): each method record still holding
/// the key the committed entry replaced is revoked, conditional on it as read,
/// so the replaced key is not left `active` until the boot recovery runs
/// (VTI-KEY-125). Best effort — a record already promoted, or changed
/// meanwhile, is left; the recovery, which copies the record it replaces into
/// history whatever its status, finishes the rest.
async fn revoke_unpromoted_predecessors(keys_ks: &KeyspaceHandle, rotated: &[Rotated]) {
    for r in rotated {
        let Some(previous) = &r.previous else {
            continue;
        };
        let Ok(Some(current)) = keys_ks.get::<KeyRecord>(store_key(&r.vm_id)).await else {
            continue;
        };
        if current.public_key != previous.public_key || current.status != KeyStatus::Active {
            continue;
        }
        let revoked = match crate::operations::key_custody::record_as_read(keys_ks, &current).await
        {
            Ok(as_read) => {
                let mut next = current.clone();
                next.status = KeyStatus::Revoked;
                next.updated_at = Utc::now();
                crate::operations::key_custody::rewrite_record_as_read(keys_ks, as_read, &next)
                    .await
                    .is_ok()
            }
            Err(_) => false,
        };
        tracing::error!(
            security_alert = true,
            vm_id = %r.vm_id,
            revoked,
            "a rotation committed but its records were not promoted; the replaced key's record \
             was {}revoked until the boot recovery promotes its successor",
            if revoked { "" } else { "NOT " }
        );
    }
}

/// The record for a rotated key: `active` once promoted, `revoked` (inert)
/// while staged. Inherits the replaced key's label and exportability.
fn new_record(
    r: &Rotated,
    key_id: &str,
    context_id: &str,
    seed_id: u32,
    active: bool,
) -> KeyRecord {
    let now = Utc::now();
    KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: key_id.to_string(),
        derivation_path: r.path.clone(),
        key_type: r.key_type.clone(),
        status: if active {
            KeyStatus::Active
        } else {
            KeyStatus::Revoked
        },
        public_key: r.public_key.clone(),
        label: Some(
            r.previous
                .as_ref()
                .and_then(|p| p.label.clone())
                .unwrap_or_else(|| r.vm_id.clone()),
        ),
        context_id: Some(context_id.to_string()),
        seed_id: Some(seed_id),
        // A restriction survives the rotation: the replacement of a key an
        // operator marked non-exportable is non-exportable too.
        exportable: r.previous.as_ref().and_then(|p| p.exportable),
        origin: KeyOrigin::Derived,
        purpose: Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod),
        created_at: now,
        updated_at: now,
    }
}

/// Replace the key of one verification method in place, returning what the
/// records need — or `None` for a method whose key this VTA does not hold,
/// which is left exactly as it is.
///
/// Refuses, rather than rotates:
/// - a method whose id is not under this DID. `validate_document_for_update`
///   refuses such a document now, but a log written before that check could
///   still carry one, and a foreign id here would let this rotation rewrite
///   another DID's key record — another context's key — as this DID's;
/// - a method whose record belongs to another context, for the same reason;
/// - a method whose record does not hold the key the document publishes. A
///   stale record would otherwise decide the replacement's algorithm.
async fn rotate_one(
    keys_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    seed_id: u32,
    base_path: &str,
    did: &str,
    context_id: &str,
    index: usize,
    vm: &mut Value,
) -> Result<Option<Rotated>, UpdateDidWebvhError> {
    let obj = vm.as_object_mut().ok_or_else(|| {
        UpdateDidWebvhError::InvalidDocument(format!(
            "verification method {index} is not an object"
        ))
    })?;
    let raw_id = obj
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            UpdateDidWebvhError::InvalidDocument(format!("verification method {index} has no id"))
        })?
        .to_string();
    let vm_id = if raw_id.starts_with('#') {
        format!("{did}{raw_id}")
    } else {
        raw_id
    };
    if !vm_id.starts_with(&format!("{did}#")) {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "verification method `{vm_id}` is not a method of {did}; rotation replaces only \
             this DID's own keys"
        )));
    }
    let Some(current_public) = obj
        .get("publicKeyMultibase")
        .and_then(Value::as_str)
        .map(str::to_string)
    else {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "verification method `{vm_id}` carries no publicKeyMultibase; rotation replaces \
             multibase keys only"
        )));
    };

    let previous: Option<KeyRecord> = keys_ks
        .get(store_key(&vm_id))
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("load key record: {e}")))?;
    let Some(previous) = previous else {
        // Not a key this VTA holds (an externally hosted key the document
        // lists). It cannot be re-derived, and guessing its algorithm from the
        // multicodec would mint a VTA key under a method someone else
        // controls. Left untouched.
        tracing::info!(vm_id = %vm_id, "rotation skipped a method whose key this VTA does not hold");
        return Ok(None);
    };
    if previous.key_id != vm_id {
        return Err(UpdateDidWebvhError::Forbidden(format!(
            "the key record stored for `{vm_id}` names another key (`{}`); refusing to \
             rotate it",
            previous.key_id
        )));
    }
    if previous.context_id.as_deref() != Some(context_id) {
        return Err(UpdateDidWebvhError::Forbidden(format!(
            "the key record for `{vm_id}` does not belong to this DID's context; refusing to \
             rotate it"
        )));
    }
    if previous.public_key != current_public {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "the key record for `{vm_id}` holds a different key than the document publishes; \
             realign the records (webvh/dids/realign-keys) before rotating"
        )));
    }
    if previous.origin == KeyOrigin::Internal {
        return Err(UpdateDidWebvhError::InvalidDocument(format!(
            "verification method `{vm_id}` is backed by an internal (non-extractable) key; \
             rotating it here would replace it with a key the seed can reproduce, which is \
             weaker. Mint a new internal key and publish it with vta/webvh/dids/update instead"
        )));
    }
    // The algorithm comes from the record, which is checked above to hold the
    // published key (VTI-KEY-012).
    let key_type = previous.key_type.clone();

    let path = crate::keys::paths::allocate_path(keys_ks, base_path)
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("allocate_path: {e}")))?;
    let public_key = engine
        .public_key_at(keys_ks, seed_id, &path, &key_type)
        .await
        .map_err(|e| match e {
            crate::error::AppError::Validation(m) => UpdateDidWebvhError::InvalidDocument(m),
            e => UpdateDidWebvhError::Persistence(format!("derive {key_type:?} at `{path}`: {e}")),
        })?;
    obj.insert(
        "publicKeyMultibase".into(),
        Value::String(public_key.clone()),
    );

    Ok(Some(Rotated {
        vm_id,
        key_type,
        path,
        public_key,
        previous: Some(previous),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A rotated signing key of the VTA's own DID reaches the live resolver
    /// under its method id, ML-DSA-87 included: its `mldsa87-jcs-2024` proofs
    /// verify, so a key of it must not wait for its next use to load.
    #[tokio::test]
    async fn own_identity_secrets_derives_every_rotated_signing_key() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let engine = &state.key_engine;
        let seed_id = engine.active_seed_id(&state.keys_ks).await.expect("seed");
        let base = "m/26'/2'/7'";
        let rotated: Vec<Rotated> = [
            KeyType::Ed25519,
            KeyType::MlDsa44,
            KeyType::MlDsa65,
            KeyType::MlDsa87,
        ]
        .into_iter()
        .enumerate()
        .map(|(i, key_type)| Rotated {
            vm_id: format!("did:webvh:scid:vta.example#key-{i}"),
            key_type,
            path: format!("{base}/{i}'"),
            public_key: String::new(),
            previous: None,
        })
        .collect();

        let secrets = own_identity_secrets(&state.keys_ks, engine, seed_id, base, &rotated).await;
        let ids: Vec<&str> = secrets.iter().map(|s| s.id.as_str()).collect();
        let want: Vec<&str> = rotated.iter().map(|r| r.vm_id.as_str()).collect();
        assert_eq!(ids, want);
    }
}
