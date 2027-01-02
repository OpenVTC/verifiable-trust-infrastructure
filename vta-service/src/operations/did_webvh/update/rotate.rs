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
//! # The ML-KEM-1024 key-agreement key: rotated with the rest
//!
//! A method whose record is an ML-KEM-1024 key — the one
//! `vta/webvh/dids/update/1.4` mints (`#mlkem1024-N`), or a template's slot —
//! is rotated like any other held key, deliberately: it is a key of the DID's
//! context, recoverable from its path, and a rotation is the operator's "replace
//! every key". It keeps its id and its place in `keyAgreement` (and so the
//! hybrid profile stays true), its successor is staged and promoted as every
//! other one, and the replaced record is retired to `{method id}@{versionId}`.
//! On this VTA's own DID the successor reaches the live secrets when the
//! completion promotes it, through `server::load_own_ml_kem_secrets` — never
//! through the classical-key path ([`resolver_holds`] excludes it), and without
//! ending the session for it alone ([`install_own_ml_kem`], after the
//! promotion — deferred or, serverless, by the write itself — and
//! `try_complete_own_rotation` when the completion is what promotes it). The
//! predecessor leaves every holder with the classical keys, so from then on
//! nothing sealed to it opens.
//!
//! The authorization keys and the pre-rotation commitment rotate as a
//! consequence of the document update (see [`super::update_did_webvh`]),
//! except on an entry that *activates* pre-rotation, where the authorization
//! keys stay in force because the commitment this entry publishes is what
//! authorizes the next one.

use std::collections::HashMap;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use serde_json::Value;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

use super::errors::UpdateDidWebvhError;
use super::options::{RotateDidWebvhKeysOptions, UpdateDidWebvhOptions, UpdateDidWebvhResult};
use super::orchestrator::{Commit, KeysFrom, OnCommit, update_did_webvh_tracked};
use super::state::{find_record_by_scid, state_from_jsonl};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::record_write::{Expected, insert_new_key_record, replace_rotated_key};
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
    rotate_did_webvh_keys_breaking(
        deps,
        auth,
        scid,
        opts,
        vta_did,
        identity_secrets,
        None,
        channel,
    )
    .await
}

/// [`rotate_did_webvh_keys`] of a DID held outside this VTA: `holder_break` is
/// what the rotation breaks, acknowledged by its caller, and is recorded
/// around its commit ([`UpdateDidWebvhOptions::holder_break`]).
#[allow(clippy::too_many_arguments)]
pub async fn rotate_did_webvh_keys_breaking(
    deps: &super::super::WebvhDeps<'_>,
    auth: &AuthClaims,
    scid: &str,
    opts: RotateDidWebvhKeysOptions,
    vta_did: Option<&str>,
    identity_secrets: Option<std::sync::Arc<dyn crate::operations::own_identity::OwnSecretHolders>>,
    holder_break: Option<crate::operations::did_webvh::holder_guard::AcknowledgedBreak>,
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
    crate::operations::key_authority::require(
        auth,
        Some(&record.context_id),
        Some(&record.did),
        crate::operations::key_authority::Change::Other,
        "a change to a DID's keys",
    )
    .await
    .map_err(UpdateDidWebvhError::from_key_authority)?;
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

    // The VTA's own DID, hosted: remote-first (R2.1; #3284 re-review, M1).
    // The hosting service verifies the publish's request proof against the
    // document it serves (`did-hosting-common`'s `TransportBoundVerifier`),
    // which lists the replaced keys until this entry is published — so the
    // entry is published signed by the key that document still lists, and
    // only once the host has it do the successors replace the live secrets
    // and the session they authenticated end. Until then the successors are
    // inert staging records nothing uses, and the replaced keys work as
    // before: they are retired by the publish that names their successors,
    // and that publish is their last use (VTI-KEY-122, VTI-KEY-125).
    // This VTA's own log ([`is_own_log`]): a did:scid VTA is configured as
    // its did:scid, and its log is the did:webvh log its `ScidIdentity`
    // names — deferred and swapped exactly as a did:webvh VTA's. Compared as
    // strings, the rotation was taken for another DID's: swapped at the
    // commit, before any publish, into ids nothing signs under, so the
    // replaced keys stayed live.
    let own_identity = match vta_did {
        Some(own) => is_own_log(deps.webvh_ks, own, &record.did)
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("own log: {e}")))?,
        None => false,
    };
    let deferred = own_identity && record.server_id != "serverless";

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
    // Refused here, before any key is minted or staged, as well as in the
    // update it would end in.
    super::validate::refuse_witnessed_log(&record.did, &state)?;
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

    // 3a. An X-Wing key-agreement method is the key update 1.2 and 1.3
    //     derived from the X25519 secret this rotation replaces; it gives no
    //     post-quantum protection, and this VTA lists none (update 1.4). It
    //     goes with the rotation rather than go on naming the replaced secret.
    super::xwing::remove_all(&mut new_doc, &record.did);

    // 4. Stage the new keys' paths durably, inert, before anything is published.
    //    Staging ids are unique to this rotation, so a concurrent rotation that
    //    loses the version race cleans up only its own staging records.
    let rotation_id = uuid::Uuid::new_v4();
    for r in &rotated {
        let id = staging_id(&r.vm_id, &rotation_id);
        insert_new_key_record(
            deps.keys_ks,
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
    // Kept for completing a deferred rotation whose publish goes unconfirmed
    // (M2, below): the finish owns the other handle.
    let completion_holders = if deferred {
        identity_secrets.clone()
    } else {
        None
    };
    // Kept for loading the ML-KEM-1024 successors once promoted: the
    // promotion task holds no key engine, and their loader reads the records
    // it promotes ([`install_own_ml_kem`]).
    let ml_kem_holders = match (own_identity, vta_did) {
        (true, Some(own_did)) => identity_secrets
            .clone()
            .map(|holders| (holders, own_did.to_string())),
        _ => None,
    };
    let own_secrets = if let (true, Some(own_did)) = (own_identity, vta_did) {
        match identity_secrets {
            Some(holders) => Some((
                holders,
                own_did.to_string(),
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
    // The promotion and the swap: at the commit for every DID but this VTA's
    // own hosted one, whose are deferred until its entry is published (see
    // `deferred` above).
    let finish: OnCommit = {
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
                // new keys is committed (published, for this VTA's own), so
                // the replaced ones leave every holder now. A failed
                // promotion is finished by the boot recovery; returning
                // before the swap left the live session on the retired keys
                // until a restart (#3268 review).
                if let Some((holders, own_did, secrets)) = own_secrets {
                    install_own_identity(&*holders, &own_did, &rotated, secrets).await;
                }
                if promoted.is_err() {
                    revoke_unpromoted_predecessors(&keys_ks, &rotated).await;
                }
                promoted
            })
        })
    };

    let mut finish_slot = Some(finish);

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
            xwing_key_agreement: None,
            ml_kem_1024_key_agreement: None,
            pq_hybrid_didcomm: None,
            own_pq_hybrid: None,
            refuse_unasked_xwing: false,
            holder_break,
        },
        vta_did,
        channel,
        if deferred { None } else { finish_slot.take() },
        KeysFrom::ThisVta,
    )
    .await;
    let result = match result {
        // This VTA's own, hosted: the host has the entry, signed by the key
        // its served document listed. Now the promotion and the swap, in a
        // task of their own so a request dropped from here still finishes
        // them; a crash before they run is finished at boot
        // ([`complete_own_rotation`]).
        Ok(result) if deferred => {
            let finish = finish_slot
                .take()
                .expect("the deferred finish is not handed to the update");
            // Under the DID's lock, and only while this rotation's staging
            // records remain (#3284 third review, L10): the update released
            // the lock when it returned, and a completion that took it
            // meanwhile (the background retry, the supervisor's, another
            // update's reconcile) has already promoted them and swapped.
            // Swapping again would end the session the successors opened.
            let _guard = DID_UPDATE_LOCKS.acquire(&record.did).await;
            if !rotation_staged(deps.keys_ks, &rotated, &rotation_id)
                .await
                .map_err(|e| {
                    UpdateDidWebvhError::Persistence(format!("read staged rotation: {e}"))
                })?
            {
                tracing::info!(
                    did = %record.did,
                    "this VTA's own rotation was already completed once its publish was \
                     confirmed; nothing left to swap"
                );
                return Ok(result);
            }
            match tokio::spawn(finish()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::warn!(
                        did = %record.did, error = %e,
                        "this VTA's own rotation was published but its records were not \
                         promoted; the boot recovery promotes them"
                    );
                    return Err(e);
                }
                Err(e) => {
                    return Err(UpdateDidWebvhError::Persistence(format!(
                        "the promotion task failed: {e}"
                    )));
                }
            }
            if let Some((holders, own_did)) = &ml_kem_holders {
                install_own_ml_kem(deps, &**holders, own_did, &rotated).await;
            }
            result
        }
        // This VTA's own, serverless: promoted and swapped by the write.
        Ok(result) => {
            if let Some((holders, own_did)) = &ml_kem_holders {
                install_own_ml_kem(deps, &**holders, own_did, &rotated).await;
            }
            result
        }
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
            if deferred {
                // This VTA's own, hosted, and its entry not confirmed
                // published: it keeps the keys the served document lists —
                // the successors stay inert staging records — so its session
                // and its signatures go on verifying. Completing it asks the
                // host what it serves, republishes the entry signed by those
                // keys if the host lacks it, and only then swaps
                // ([`complete_own_rotation`]).
                //
                // The publish may well have landed — a lost reply, or the
                // `published` marker failing to write — in which case the
                // host already serves the rotation and the keys held are
                // retired: so the completion runs now, the DID's lock free
                // since the update returned, and not only at the next
                // reconnect, update or restart (#3284 third review, M2).
                // While it stays pending, the daemon's background retry
                // (`retry_pending_own_rotation`) keeps at it.
                set_own_rotation_pending(&record.did, true);
                // Completed as the DID the VTA is configured as and signs as
                // (a did:scid VTA's did:scid), which finds its log.
                let completed = match (&completion_holders, vta_did) {
                    (Some(holders), Some(own_did)) => {
                        complete_own_rotation(deps, own_did, &**holders, false).await
                    }
                    _ => Err(UpdateDidWebvhError::Persistence(
                        "no live secrets resolver to complete it with".into(),
                    )),
                };
                match completed {
                    Ok(promoted) if !promoted.is_empty() => tracing::warn!(
                        did = %record.did, error = %e, ?promoted,
                        "a rotation of this VTA's own DID went unconfirmed when published, and \
                         was completed at once: its entry is published and the successors are \
                         the live keys. The error is the step that failed"
                    ),
                    Ok(_) => {}
                    Err(again) => tracing::warn!(
                        did = %record.did, error = %e, completion = %again,
                        "a rotation of this VTA's own DID committed locally but its entry is not \
                         confirmed published; this VTA keeps its current keys until it is, \
                         retrying the completion in the background (and before any reconnect). \
                         Any update of the DID also completes it, for example `pnm --transport \
                         rest did-mgmt dids edit --did {} --ttl <seconds> --yes`, as does a \
                         restart",
                        record.did
                    ),
                }
            } else if own_identity {
                tracing::error!(
                    security_alert = true,
                    did = %record.did, error = %e,
                    "a rotation of this VTA's own DID committed locally but a later step failed"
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
///
/// `rotated` and `secrets` are named by the log's method ids; the holders
/// hold them under the ids of `own_did`, the VTA's configured DID
/// (`own_identity::as_live_secrets`: a did:scid VTA's are the did:scid's).
async fn install_own_identity(
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    own_did: &str,
    rotated: &[Rotated],
    secrets: Vec<Secret>,
) {
    let retired: Vec<String> = rotated.iter().map(|r| r.vm_id.clone()).collect();
    let installed: Vec<String> = secrets.iter().map(|s| s.id.clone()).collect();
    let (retired, secrets) =
        crate::operations::own_identity::as_live_secrets(own_did, &retired, secrets);
    // Every method's key is replaced, the messaging keys among them: the
    // session they authenticated is ended.
    crate::operations::own_identity::replace_own_secrets(holders, &retired, &secrets, true).await;
    for r in rotated {
        let id = &r.vm_id;
        if installed.contains(id) {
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

/// Load the successors of the ML-KEM-1024 keys a rotation of this VTA's own
/// DID promoted into every holder of its live secrets, through the one loader
/// (`server::load_own_ml_kem_secrets`: active records only, derived through
/// key custody), once [`install_own_identity`] has taken the predecessors out
/// under the same ids. Run after the promotion: until then the successors are
/// inert staging records the loader refuses, so the keys are missing for that
/// moment, never the predecessor kept. No session is ended for them: an
/// ML-KEM key only opens what senders encapsulate to it.
async fn install_own_ml_kem(
    deps: &super::super::WebvhDeps<'_>,
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    own_did: &str,
    rotated: &[Rotated],
) {
    let keys: Vec<crate::self_keys::SelfKey> = rotated
        .iter()
        .filter(|r| r.key_type == KeyType::MlKem1024)
        .filter_map(|r| {
            vta_sdk::node_keys::fragment(&r.vm_id).map(|fragment| crate::self_keys::SelfKey {
                vm_id: format!("{own_did}#{fragment}"),
                record_id: r.vm_id.clone(),
            })
        })
        .collect();
    if keys.is_empty() {
        return;
    }
    let secrets = crate::server::load_own_ml_kem_secrets(
        own_did,
        &keys,
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        "own-rotation",
    )
    .await;
    if secrets.len() < keys.len() {
        tracing::error!(
            security_alert = true,
            did = %own_did,
            "a rotated ML-KEM-1024 key of this VTA's own DID was taken out of its live secrets \
             with no successor loaded; restart the VTA to load it"
        );
    }
    crate::operations::own_identity::replace_own_secrets(holders, &[], &secrets, false).await;
}

/// The id a rotated key's path is staged under until the entry publishing it
/// is appended — unique to one rotation.
pub(super) fn staging_id(vm_id: &str, rotation_id: &uuid::Uuid) -> String {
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
    /// Method ids of this VTA's own hosted DID whose staged key its local log
    /// publishes but whose entry is not confirmed published: left staged, the
    /// replaced keys still active, until [`complete_own_rotation`] confirms
    /// it (#3284 re-review, M1).
    pub held: Vec<String>,
}

/// The DIDs of this VTA whose own hosted rotation waits for its entry to be
/// confirmed published ([`complete_own_rotation`]): set by the boot recovery
/// that held one, by a boot whose recovery failed, and by a rotation whose
/// publish went unconfirmed; cleared by the completion. Read by the messaging
/// supervisor before it connects and by the background retry. Keyed by
/// identity (`own_identity::own_identity_key`: a `did:scid` and its
/// `did:webvh` log are one), so VTAs sharing a process (tests) do not see
/// each other's (#3284 fourth review, L16) and a `did:scid` VTA's
/// configured DID and its log DID see the same rotation (#3292 re-review,
/// N-S1).
static OWN_ROTATIONS_PENDING: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
> = std::sync::LazyLock::new(Default::default);

/// Whether a rotation of `did`, this VTA's own, is pending
/// ([`OWN_ROTATIONS_PENDING`]).
pub fn own_rotation_pending(did: &str) -> bool {
    OWN_ROTATIONS_PENDING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(&crate::operations::own_identity::own_identity_key(did))
}

/// Whether any rotation of this VTA's own DID is pending.
pub fn any_own_rotation_pending() -> bool {
    !OWN_ROTATIONS_PENDING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .is_empty()
}

/// Mark a rotation of `did` pending, or not.
pub fn set_own_rotation_pending(did: &str, pending: bool) {
    let mut set = OWN_ROTATIONS_PENDING
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if pending {
        set.insert(crate::operations::own_identity::own_identity_key(did));
    } else {
        set.remove(&crate::operations::own_identity::own_identity_key(did));
        // The completion replaced the keys the host refused, if it did
        // (#3284 fifth review, L18). Under the pending set's lock, so a
        // refusal learned concurrently cannot be recorded after this.
        crate::operations::own_identity::clear_own_keys_refused(did);
    }
}

/// A boot could not read its staged rotations (`recover_staged_rotations`
/// failed): a rotation of `did`, this VTA's own, may be among them, so it is
/// treated as pending (#3284 third review, L9) and its keys as refused
/// (sixth review, L20). Which material is held is not known, so every key
/// record that could be the VTA's own is refused at the store's door, as
/// `did`'s keys are at the resolver's, until the first completion attempt
/// reads the staged rotations: none, and both clear with the pending
/// rotation; some, and the refusal narrows to the keys they replace. Which
/// records are named is decided from the DID alone, with no store read
/// ([`RecordsRefused::of_own_did`](crate::operations::own_identity::RecordsRefused::of_own_did):
/// for a `did:scid`, every record under a DID carrying its SCID, its
/// `did:webvh` log's included). The REST listener serves from this boot on,
/// before that attempt runs, so the store's door must not wait for it.
pub fn own_recovery_failed(did: &str) {
    set_own_rotation_pending(did, true);
    crate::operations::own_identity::presume_all_own_keys_refused(
        did,
        crate::operations::own_identity::RecordsRefused::of_own_did(did),
    );
}

/// The material of the keys a pending own rotation holds, as a refusal
/// records it: read, or not read in full — in which case the keys are
/// refused by name ([`own_recovery_failed`]'s refusal), never by the part
/// read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RefusedMaterial {
    /// Every record the staged rotations replace was read.
    Read(Vec<String>),
    /// One of them could not be read.
    Unread,
}

impl RefusedMaterial {
    async fn of(keys_ks: &KeyspaceHandle, staged: &[String]) -> Self {
        match held_material(keys_ks, staged).await {
            Ok(material) => Self::Read(material),
            Err(e) => {
                tracing::error!(
                    security_alert = true,
                    error = %e,
                    "the keys a pending rotation of this VTA's own DID holds could not all be \
                     read: every key record that could be its own is refused"
                );
                Self::Unread
            }
        }
    }
}

/// Record that the host refused the keys held for `did`, only while a
/// rotation of it is still pending: checked and set under the pending set's
/// lock, the lock its clearing holds, so a refusal answered before a
/// concurrent completion finished is never recorded after it, against the
/// successor (#3284 fifth review, L17). `false` when no rotation is pending:
/// the keys the host refused are already replaced.
fn refuse_own_keys_if_pending(did: &str, material: &RefusedMaterial) -> bool {
    let set = OWN_ROTATIONS_PENDING
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if !set.contains(&crate::operations::own_identity::own_identity_key(did)) {
        return false;
    }
    match material {
        RefusedMaterial::Read(material) => {
            crate::operations::own_identity::confirm_own_keys_refused(did, material);
        }
        RefusedMaterial::Unread => {
            crate::operations::own_identity::confirm_own_keys_refused(did, &[]);
            crate::operations::own_identity::presume_all_own_keys_refused(
                did,
                crate::operations::own_identity::RecordsRefused::of_own_did(did),
            );
        }
    }
    true
}

/// Whether `did`, a log DID this VTA holds, is this VTA's own (`own_did`,
/// as configured): the same DID, or — a did:scid VTA — the did:webvh log its
/// stored `ScidIdentity` names (`webvh_store::log_did_for`). Exactly that
/// log, never any DID carrying the same SCID (#3298 review, L1): another log
/// of that SCID, under another domain, is not this VTA's identity, and its
/// rotation is never deferred or swapped into this VTA's live keys. The maps
/// keyed by identity (`own_identity::own_identity_key`) stay so keyed.
pub async fn is_own_log(
    webvh_ks: &KeyspaceHandle,
    own_did: &str,
    did: &str,
) -> Result<bool, AppError> {
    if did == own_did {
        return Ok(true);
    }
    Ok(webvh_store::log_did_for(webvh_ks, own_did)
        .await?
        .as_deref()
        == Some(did))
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
///
/// `own_did` is this VTA's own DID, as configured: a `did:scid`'s rotations
/// are its `did:webvh` log's, matched exactly ([`is_own_log`]); an
/// undecodable staging record is still taken as its own by identity
/// (`own_identity::own_identity_key`), which fails the recovery closed. A
/// rotation of it that its local log
/// commits but whose entry is not confirmed published (its hosting server's
/// `published` marker short of the local head) is held, not promoted: the
/// served document still lists the replaced keys, which the VTA keeps until
/// [`complete_own_rotation`] confirms the entry — promoting at boot would
/// load successors the host and the mediator refuse, and sign the republish
/// with a key the served document does not list (#3284 re-review, M1).
pub async fn recover_staged_rotations(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    own_did: Option<&str>,
) -> Result<StagedRotationRecovery, AppError> {
    let report = recover(keys_ks, webvh_ks, own_did, None, true).await?;
    if !report.held.is_empty()
        && let Some(did) = own_did
    {
        set_own_rotation_pending(did, true);
        // Refused until the host answers (#3284 sixth review, L20): a refusal
        // learned before the restart is not kept, and the keys held may well
        // be retired. The completion's first attempt resolves the published
        // document, then puts them to the host once.
        let mut material = Vec::new();
        for vm_id in &report.held {
            if let Some(active) = keys_ks.get::<KeyRecord>(store_key(vm_id)).await? {
                material.push(active.public_key);
            }
        }
        crate::operations::own_identity::presume_own_keys_refused(did, &material);
    }
    Ok(report)
}

/// Promote the staging records the local head of `did` publishes — a key an
/// update minted for it (`vta/webvh/dids/update/1.4`'s ML-KEM-1024 key) once
/// its entry is published — under the DID's lock, which the caller holds.
/// Never for this VTA's own DID, whose promotion waits for its host and swaps
/// its live secrets ([`complete_own_rotation`]).
pub(super) async fn promote_staged(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<String>, AppError> {
    Ok(recover(keys_ks, webvh_ks, None, Some(did), false)
        .await?
        .promoted)
}

/// [`recover_staged_rotations`], taking each DID's update lock unless the
/// caller holds it (`lock`). With `only`, for that DID alone and promotion
/// only: a staging record its local head does not publish is a rotation still
/// in progress — the completion runs inside an update, the rotation's own
/// included — and is left as it is.
async fn recover(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    own_did: Option<&str>,
    only: Option<&str>,
    lock: bool,
) -> Result<StagedRotationRecovery, AppError> {
    let mut report = StagedRotationRecovery::default();
    // Per DID: the (versionId, document) of every log entry, or `None` for a
    // DID with no log.
    let mut logs: HashMap<String, Option<Vec<(String, Value)>>> = HashMap::new();

    for (key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(staged) = serde_json::from_slice::<KeyRecord>(&value) else {
            // A staging record that cannot be decoded: never read as
            // nothing staged (#3292 re-review, N-L2). One of this VTA's own
            // DID fails the recovery, so the boot holds the rotation and
            // refuses its keys (`own_recovery_failed`); another DID's is
            // left, alerted, and its other rotations still recovered.
            if let Some(key_id) = undecodable_staging_id(&key) {
                let own = own_did.is_some_and(|own| {
                    crate::operations::own_identity::own_identity_key(own)
                        == crate::operations::own_identity::own_identity_key(&key_id)
                });
                tracing::error!(
                    security_alert = true,
                    key_id,
                    own,
                    "a staging record cannot be decoded; leaving it for an operator"
                );
                if own {
                    return Err(AppError::Internal(format!(
                        "the staging record {key_id} of this VTA's own DID cannot be decoded"
                    )));
                }
            }
            continue;
        };
        let Some((vm_id, _)) = staged.key_id.split_once(STAGING_MARK) else {
            continue;
        };
        let vm_id = vm_id.to_string();
        let Some((did, _)) = vm_id.split_once('#') else {
            if only.is_none() {
                keys_ks.remove(store_key(&staged.key_id)).await?;
                report.removed.push(staged.key_id.clone());
            }
            continue;
        };
        if only.is_some_and(|o| o != did) {
            continue;
        }
        let _guard = if lock {
            Some(DID_UPDATE_LOCKS.acquire(did).await)
        } else {
            None
        };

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
            // Its own log ([`is_own_log`]): a did:scid VTA's own staging
            // records are named under its did:webvh log, which a raw
            // comparison with the configured did:scid never matched, so its
            // unconfirmed rotation was promoted at boot unheld.
            let own = match own_did {
                Some(own) => is_own_log(webvh_ks, own, did).await?,
                None => false,
            };
            if own
                && let Some((head, _)) = history.last()
                && !own_head_confirmed(webvh_ks, did, head).await?
            {
                tracing::warn!(
                    vm_id = %vm_id,
                    "a rotation of this VTA's own DID is not confirmed published; its replaced \
                     key stays in use until it is"
                );
                report.held.push(vm_id);
                continue;
            }
            #[cfg(test)]
            if crate::operations::key_custody::test_hooks::should_fail("promote-staged", &vm_id) {
                return Err(AppError::Internal(format!(
                    "test: the record of {vm_id} cannot be promoted"
                )));
            }
            let active: Option<KeyRecord> = keys_ks.get(store_key(&vm_id)).await?;
            let already = active
                .as_ref()
                .is_some_and(|a| a.public_key == staged.public_key);
            if !already {
                let mut retired_id = None;
                if let Some(active) = &active {
                    // The version the replaced key was last current at: the
                    // entry before the run that publishes the staged key.
                    let prior = history.iter().rposition(|(_, k)| !publishes(k));
                    if active.context_id != staged.context_id
                        || prior.is_some_and(|i| {
                            history[i].1.as_deref().is_some_and(|k| {
                                !crate::operations::did_webvh::method_ids::same_multikey(
                                    k,
                                    &active.public_key,
                                )
                            })
                        })
                    {
                        tracing::error!(
                            security_alert = true,
                            vm_id = %vm_id,
                            "the active record of a method an interrupted rotation staged a \
                             key for holds another key than the method had, or belongs to \
                             another context; leaving it for an operator"
                        );
                        continue;
                    }
                    retired_id = prior.map(|i| format!("{vm_id}@{}", history[i].0));
                }
                let mut promoted = staged.clone();
                promoted.key_id = vm_id.clone();
                promoted.status = KeyStatus::Active;
                promoted.updated_at = crate::clock::now();
                match replace_rotated_key(
                    keys_ks,
                    active.as_ref().map(Expected::of),
                    retired_id.as_deref(),
                    &promoted,
                    None,
                )
                .await
                {
                    Ok(()) => {}
                    Err(AppError::Conflict(e)) => {
                        tracing::error!(
                            security_alert = true,
                            vm_id = %vm_id, error = %e,
                            "an interrupted rotation's key was not installed; leaving its \
                             staging record for an operator"
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                if active.is_some() {
                    // Bounded too (#3286 review, L1): marks are by id, so a
                    // claim written on the method id since the staging — a
                    // revocation for compromise naming the successor's key,
                    // approved while the replaced record still held the id —
                    // is the successor's, and must stay. Everything the
                    // recovery releases is bounded; only `promote`'s release
                    // at the install is not.
                    release_replaced_mark(keys_ks, &vm_id, Some(unix_secs(staged.created_at)))
                        .await?;
                }
            } else {
                // Installed before the process stopped, but the staging
                // record survived — so the release after the install may not
                // have run. The staging record is the proof the replaced
                // material went to its history copy: release the mark, or it
                // holds the successor out of force (#3283 re-review, L2).
                // Only the claims written no later than the staging record:
                // the staging record can survive into a serving VTA (a
                // promotion failing in-process after the install, or a boot
                // whose recovery failed), and a claim written since then is
                // on the successor — a revocation for compromise of it,
                // which must stay (#3283 final review, V1).
                release_replaced_mark(keys_ks, &vm_id, Some(unix_secs(staged.created_at))).await?;
            }
            keys_ks.remove(store_key(&staged.key_id)).await?;
            tracing::warn!(vm_id = %vm_id, "promoted the key of an interrupted rotation");
            report.promoted.push(vm_id);
        } else if only.is_some() {
            continue;
        } else if let Some(last) = history.iter().rposition(|(_, k)| publishes(k)) {
            let retired_id = format!("{vm_id}@{}", history[last].0);
            let mut retired = staged.clone();
            retired.key_id = retired_id.clone();
            retired.status = KeyStatus::Revoked;
            retired.updated_at = crate::clock::now();
            // One there already is this method's history, and stays.
            match insert_new_key_record(keys_ks, &retired).await {
                Ok(()) | Err(AppError::Conflict(_)) => {}
                Err(e) => return Err(e),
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

/// Whether the entry `head` of this VTA's own DID `did` is confirmed on its
/// hosting server (the `published` marker names it); always for a DID no
/// server hosts.
async fn own_head_confirmed(
    webvh_ks: &KeyspaceHandle,
    did: &str,
    head: &str,
) -> Result<bool, AppError> {
    let Some(record) = webvh_store::get_did(webvh_ks, did).await? else {
        return Ok(true);
    };
    if record.server_id == "serverless" {
        return Ok(true);
    }
    Ok(webvh_store::get_published_version(webvh_ks, did)
        .await?
        .as_deref()
        == Some(head))
}

/// Whether the head of this VTA's own log (`store_did`, the did:webvh log of a
/// did:scid) is not confirmed on its host: where the head is a rotation, the
/// keys in force are then still the ones it replaces. Not read from the
/// pending mark, which is set only once a publish has failed: while one is in
/// flight the log already lists the successors too. A store that cannot be
/// read answers `false`, which keeps nothing extra.
pub(crate) async fn own_head_unconfirmed(webvh_ks: &KeyspaceHandle, store_did: &str) -> bool {
    let Ok(Some(log)) = webvh_store::get_did_log(webvh_ks, store_did).await else {
        return false;
    };
    let head = state_from_jsonl(&log).ok().and_then(|state| {
        state
            .log_entries()
            .last()
            .map(|e| e.get_version_id().to_string())
    });
    match head {
        Some(head) => matches!(
            own_head_confirmed(webvh_ks, store_did, &head).await,
            Ok(false)
        ),
        None => false,
    }
}

/// Finish a rotation of this VTA's own hosted DID that is staged but not
/// confirmed published (#3284 re-review, M1), remote first (R2.1):
///
/// 1. Unless the `published` marker already names the local head, ask the
///    host which version it serves. When it serves the head (a publish that
///    landed before a crash, or whose reply was lost), the marker is healed.
///    Otherwise the head is published again, signed by the keys the served
///    document still lists — the ones the VTA still holds — and the marker
///    set once the host has it. A failure returns here with nothing changed.
/// 2. Only then are the staged records promoted (the replaced ones retired
///    to history), and the successors swapped into every holder of the
///    VTA's live secrets, the session the replaced keys authenticated ended
///    ([`replace_own_secrets`](crate::operations::own_identity::replace_own_secrets)).
///
/// Run before anything else by every update of the DID (the reconcile, with
/// `locked`, as the update holds the DID's lock), by a restart before it
/// connects, and so by the recovery command a stalled rotation's alert names.
/// Also by the rotation itself when its publish goes unconfirmed, and by the
/// daemon's background retry while one stays pending (#3284 third review,
/// M2). Returns the method ids promoted; none when nothing was staged.
pub(crate) async fn complete_own_rotation(
    deps: &super::super::WebvhDeps<'_>,
    vta_did: &str,
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    locked: bool,
) -> Result<Vec<String>, UpdateDidWebvhError> {
    complete_own_rotation_checked(deps, vta_did, holders, locked)
        .await
        .map_err(|f| f.error)
}

/// A [`complete_own_rotation`] that failed, and what is known of the keys
/// this VTA still holds (#3284 third review, S3; fourth review, S5).
#[derive(Debug)]
pub(crate) struct OwnCompletionFailed {
    pub(crate) error: UpdateDidWebvhError,
    pub(crate) held: HeldKeys,
    /// The material of the keys held, when the host refused them in this
    /// attempt: what [`complete_own_rotation_checked`] records refused. `None`
    /// for a refusal already recorded, which this attempt did not put to the
    /// host (#3284 sixth review, L19).
    pub(crate) refused_now: Option<RefusedMaterial>,
}

/// What a failed completion knows of the keys this VTA holds, from what its
/// host answered a request signed with them. The host verifies every
/// request's proof against the document it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldKeys {
    /// The host answered `did/info` with a version short of the local head,
    /// and nothing was published after: its served document lists the keys
    /// held, so a session with them is a session with current keys.
    Served,
    /// The host refused the held key's proof: the document it serves no
    /// longer lists it, so the keys held are retired. Every live session
    /// they authenticated is ended, and none is opened (S5); until the
    /// rotation completes they sign nothing, at any door
    /// (`own_identity::own_keys_refused`, fifth review, L18).
    Refused,
    /// Not known: the host did not answer (a transport failure, a timeout),
    /// or nothing was asked. A live session is kept — the keys may well be
    /// current — but none is opened (S3).
    Unknown,
}

/// [`complete_own_rotation`], saying on failure what is known of the keys
/// held (S3); a failure on which the host refused them ends every live
/// session they authenticated (S5: the retired-key rule covers cached
/// sessions, not only new ones).
pub(crate) async fn complete_own_rotation_checked(
    deps: &super::super::WebvhDeps<'_>,
    vta_did: &str,
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    locked: bool,
) -> Result<Vec<String>, OwnCompletionFailed> {
    let result = try_complete_own_rotation(deps, vta_did, holders, locked).await;
    if let Err(f) = &result
        && let Some(material) = &f.refused_now
    {
        // Under the lock a connect holds from copying the secrets to
        // installing its session, so no session being opened outlives this.
        let _own = crate::operations::own_identity::OWN_SECRETS_LOCK
            .lock()
            .await;
        // A completion that ran while this waited for the lock has installed
        // the successors and cleared the pending rotation: the session up now
        // is theirs, and must not be ended on a refusal of the keys it
        // replaced (#3284 fifth review, L17). Otherwise the held keys are
        // retired, and sign nothing from here on (L18).
        if !refuse_own_keys_if_pending(vta_did, material) {
            tracing::debug!(
                did = %vta_did,
                "the host refused keys a concurrent completion has since replaced"
            );
            return result;
        }
        // One alert per session ended (L14): a retry finding none to end
        // only warns; the background retry raises the pending alert.
        if holders.end_sessions().await {
            tracing::error!(
                security_alert = true,
                did = %vta_did,
                error = %f.error,
                "the host refused this VTA's own keys: a rotation of its DID is published and \
                 they are retired, but the rotation could not be completed. The session they \
                 authenticated is ended, and none is opened until it completes"
            );
        } else {
            tracing::warn!(
                did = %vta_did,
                error = %f.error,
                "the host refused this VTA's own keys; no session holds them, and none is \
                 opened until the rotation completes"
            );
        }
    }
    result
}

/// The completion has read `staged`, the staging records of a pending
/// rotation of `vta_did`: a refusal by name ([`own_recovery_failed`]) narrows
/// to the material of the keys they replace, read in full — or, on any read
/// error, stays as it is and the error is returned.
pub(crate) async fn narrow_after_staging_read(
    keys_ks: &KeyspaceHandle,
    vta_did: &str,
    staged: &[String],
) -> Result<(), AppError> {
    let material = held_material(keys_ks, staged).await?;
    crate::operations::own_identity::narrow_presumed_own_refusal(vta_did, &material);
    Ok(())
}

/// The public keys of the records active at the methods `staged` replaces:
/// the keys this VTA holds, refused with them. A record that cannot be read
/// is an error, never left out: a refusal of the part read would admit the
/// rest (#3292 review, S1). A method with no active record holds nothing to
/// refuse — the loader fails on the missing record.
async fn held_material(
    keys_ks: &KeyspaceHandle,
    staged: &[String],
) -> Result<Vec<String>, AppError> {
    let mut out = Vec::new();
    for id in staged {
        let Some((vm_id, _)) = id.split_once(STAGING_MARK) else {
            continue;
        };
        #[cfg(test)]
        if crate::operations::key_custody::test_hooks::should_fail("held-material", vm_id) {
            return Err(AppError::Internal(format!(
                "test: the record of {vm_id} cannot be read"
            )));
        }
        if let Some(active) = keys_ks.get::<KeyRecord>(store_key(vm_id)).await? {
            out.push(active.public_key);
        }
    }
    Ok(out)
}

/// Ask the host which version of `vta_did` it serves (`did/info`, signed
/// with the keys held), and read the answer: the version, or — when it
/// refused or did not answer — the head if the published document, resolved,
/// lists every staged key. `refused`: the keys are refused, and this is the
/// one ask a refusal allows ([`own_identity::asking_the_host`]); an answer
/// clears the refusal (#3284 sixth review, L19, L20). `log_did` is the DID
/// whose log is published — `vta_did` itself, or a did:scid VTA's
/// did:webvh log, whose method ids the staging records are named by.
#[allow(clippy::too_many_arguments)]
async fn ask_the_host(
    deps: &super::super::WebvhDeps<'_>,
    vta_did: &str,
    log_did: &str,
    server: &vta_sdk::webvh::WebvhServerRecord,
    mnemonic: &str,
    head: &str,
    staged: &[String],
    refused: bool,
) -> Result<Option<String>, OwnCompletionFailed> {
    let persistence = |what: &str, e: AppError| OwnCompletionFailed {
        error: UpdateDidWebvhError::Persistence(format!("{what}: {e}")),
        held: HeldKeys::Unknown,
        refused_now: None,
    };
    let ask = crate::operations::did_webvh::host::latest_version_on_server(
        deps, vta_did, server, mnemonic, None,
    );
    let asked = if refused {
        crate::operations::own_identity::asking_the_host(vta_did, ask).await
    } else {
        ask.await
    };
    if refused {
        match &asked {
            Ok(_) => {
                crate::operations::own_identity::clear_own_keys_refused(vta_did);
                tracing::warn!(
                    did = %vta_did,
                    "the host answered the keys this VTA holds: they are not refused, and sign \
                     again"
                );
            }
            Err(e) if crate::webvh_host::refused_the_proof(e) => {}
            Err(_) => crate::operations::own_identity::own_reask_unanswered(vta_did),
        }
    }
    match asked {
        Ok(served) => Ok(served),
        // The host verifies every request against the document it serves, so
        // once that document is the rotation it refuses the replaced key —
        // its `did/info` included — and nothing the VTA could sign with the
        // keys it holds would reach it. What it publishes is read instead the
        // way the mediator and every peer read it: resolved, anonymously,
        // never from the copy this VTA seeded from its local log. If it lists
        // every staged key, the rotation is published.
        Err(e) => {
            // Refused (the key is retired) or unanswered (S5); still refused
            // if it was and the host did not answer.
            let refused_by_host = crate::webvh_host::refused_the_proof(&e);
            let held = if refused_by_host || refused {
                HeldKeys::Refused
            } else {
                HeldKeys::Unknown
            };
            let refused_now = if refused_by_host {
                Some(RefusedMaterial::of(deps.keys_ks, staged).await)
            } else {
                None
            };
            let doc = match published_own_document(deps.did_resolver, log_did).await {
                Ok(doc) => doc,
                Err(r) => {
                    return Err(OwnCompletionFailed {
                        error: UpdateDidWebvhError::publish_failed(
                            "did/info",
                            AppError::Internal(format!("{e}; resolving it: {r}")),
                        ),
                        held,
                        refused_now,
                    });
                }
            };
            if !publishes_staged(deps.keys_ks, &doc, log_did, staged)
                .await
                .map_err(|e| persistence("read staged rotations", e))?
            {
                return Err(OwnCompletionFailed {
                    error: UpdateDidWebvhError::publish_failed("did/info", e),
                    held,
                    refused_now,
                });
            }
            Ok(Some(head.to_string()))
        }
    }
}

/// A completion for a did:scid VTA that cannot go on (`why`): the pending
/// rotation and the refusal stand, and the attempt fails for the retry,
/// alerted (#3292 re-review, N-S1).
fn own_scid_refused(vta_did: &str, why: &str) -> OwnCompletionFailed {
    tracing::error!(
        security_alert = true,
        did = %vta_did,
        "a rotation of this VTA's own did:scid may be pending and cannot be completed: {why}. \
         Its keys stay refused"
    );
    OwnCompletionFailed {
        error: UpdateDidWebvhError::Conflict(format!(
            "a rotation of this VTA's own DID {vta_did} cannot be completed: {why}"
        )),
        held: HeldKeys::Unknown,
        refused_now: None,
    }
}

/// Nothing is left to complete, but a switch to the ids the completion
/// published failed and is owed (`own_key_switch::switch_owed`): the rotation
/// stays pending and its refusal stands until the switch's own retry
/// succeeds (#3340 review, S1). Never cleared here.
fn refuse_while_switch_owed(vta_did: &str) -> Result<(), OwnCompletionFailed> {
    if crate::operations::own_key_switch::switch_owed(vta_did) {
        return Err(OwnCompletionFailed {
            error: UpdateDidWebvhError::Conflict(format!(
                "this VTA's switch to the keys its own DID {vta_did} lists is still owed"
            )),
            held: HeldKeys::Unknown,
            refused_now: None,
        });
    }
    Ok(())
}

async fn try_complete_own_rotation(
    deps: &super::super::WebvhDeps<'_>,
    vta_did: &str,
    holders: &dyn crate::operations::own_identity::OwnSecretHolders,
    locked: bool,
) -> Result<Vec<String>, OwnCompletionFailed> {
    let failed = |error: UpdateDidWebvhError, held: HeldKeys| OwnCompletionFailed {
        error,
        held,
        refused_now: None,
    };
    let persistence = |what: &str, e: AppError| OwnCompletionFailed {
        error: UpdateDidWebvhError::Persistence(format!("{what}: {e}")),
        held: HeldKeys::Unknown,
        refused_now: None,
    };
    // A did:scid VTA's DID record, log and key records are its did:webvh
    // log DID's, never the did:scid's: looked up under the did:scid, the
    // record is never found, and "no record" would clear the pending
    // rotation and the refusal unread (#3292 re-review, N-S1). So the log DID
    // is found first, and a lookup that fails, or finds none, is never read
    // as "nothing to complete".
    let scid_vta = vta_sdk::did_scid::is_scid(vta_did);
    let store_did = if scid_vta {
        let looked_up = webvh_store::log_did_for(deps.webvh_ks, vta_did).await;
        #[cfg(test)]
        let looked_up =
            if crate::operations::key_custody::test_hooks::should_fail("log-did-for", vta_did) {
                Err(AppError::Internal("test: the lookup failed".into()))
            } else {
                looked_up
            };
        match looked_up {
            Ok(Some(log_did)) => log_did,
            Ok(None) => {
                return Err(own_scid_refused(
                    vta_did,
                    "no did:webvh log is recorded for it",
                ));
            }
            Err(e) => {
                tracing::error!(
                    security_alert = true,
                    did = %vta_did,
                    error = %e,
                    "the did:webvh log of this VTA's did:scid could not be looked up: its keys \
                     stay refused"
                );
                return Err(persistence("look up the did:webvh log of the did:scid", e));
            }
        }
    } else {
        vta_did.to_string()
    };
    let store_did = store_did.as_str();
    // The log's lock, the one its updates and rotations take (a did:scid
    // VTA's did:webvh log's, never the did:scid's), taken once the log DID
    // is known.
    let _guard = if locked {
        None
    } else {
        Some(DID_UPDATE_LOCKS.acquire(store_did).await)
    };
    let Some(record) = webvh_store::get_did(deps.webvh_ks, store_did)
        .await
        .map_err(|e| persistence("get_did", e))?
    else {
        if scid_vta {
            return Err(own_scid_refused(
                vta_did,
                "its did:webvh log's DID record is missing",
            ));
        }
        refuse_while_switch_owed(vta_did)?;
        set_own_rotation_pending(vta_did, false);
        return Ok(Vec::new());
    };
    let log = webvh_store::get_did_log(deps.webvh_ks, store_did)
        .await
        .map_err(|e| persistence("get_did_log", e))?
        .ok_or_else(|| {
            failed(
                UpdateDidWebvhError::Library(format!("DID log missing for {store_did}")),
                HeldKeys::Unknown,
            )
        })?;
    let state = state_from_jsonl(&log).map_err(|e| failed(e, HeldKeys::Unknown))?;
    let (head, head_doc) = state
        .log_entries()
        .last()
        .and_then(|e| {
            Some((
                e.get_version_id().to_string(),
                e.log_entry.get_did_document().ok()?,
            ))
        })
        .ok_or_else(|| {
            failed(
                UpdateDidWebvhError::Library(format!("{store_did} has no readable head entry")),
                HeldKeys::Unknown,
            )
        })?;
    // Only the staging records the local head publishes: the rotation that
    // wrote it. Another's — left behind by a rotation that never committed,
    // or staged by one still in progress — is not this completion's, and
    // must not hold it up (#3284 third review, L12); the boot recovery
    // removes a leftover.
    #[cfg(test)]
    if crate::operations::key_custody::test_hooks::should_fail("own-staged", vta_did) {
        return Err(persistence(
            "read staged rotations",
            AppError::Internal("test: the staging records cannot be read".into()),
        ));
    }
    let staged = own_staged(deps.keys_ks, store_did, &head_doc)
        .await
        .map_err(|e| persistence("read staged rotations", e))?;
    if staged.is_empty() {
        refuse_while_switch_owed(vta_did)?;
        set_own_rotation_pending(vta_did, false);
        return Ok(Vec::new());
    }
    // A boot that could not read the staged rotations refused every record
    // that could be its own: now that they are read, and every record they
    // replace, the refusal is the keys they replace, as a boot that read them
    // presumes — so the successors load for the completion to install them.
    // A record that cannot be read keeps the refusal by name, and the
    // attempt fails for the retry (#3292 review, S1).
    narrow_after_staging_read(deps.keys_ks, vta_did, &staged)
        .await
        .map_err(|e| persistence("read the keys the staged rotations replace", e))?;

    // The log's records — its `published` marker, its published document,
    // its staging records — are read and written under `store_did`; what is
    // signed is signed as `vta_did`, the DID the VTA is configured as and
    // holds its keys under (a did:scid VTA's did:scid).
    if !own_head_confirmed(deps.webvh_ks, store_did, &head)
        .await
        .map_err(|e| persistence("get_published_version", e))?
    {
        let server = webvh_store::get_server(deps.webvh_ks, &record.server_id)
            .await
            .map_err(|e| persistence("get_server", e))?
            .ok_or_else(|| {
                failed(
                    UpdateDidWebvhError::Publish(format!(
                        "webvh server `{}` referenced by DID is missing",
                        record.server_id
                    )),
                    HeldKeys::Unknown,
                )
            })?;
        // Keys already refused sign nothing (#3284 fifth review, L18), so
        // what the host publishes is read first by resolving it. Only when
        // that does not show the rotation published, and a re-ask is due —
        // never yet for a refusal presumed at boot (sixth review, L20), else
        // hourly (L19) — are the keys held put to the host once more, by one
        // `did/info` signed with them inside `asking_the_host`. An answer
        // clears the refusal: the host verified them against what it serves.
        let refused = crate::operations::own_identity::own_keys_refused(vta_did);
        let published = refused
            && match published_own_document(deps.did_resolver, store_did).await {
                Ok(doc) => publishes_staged(deps.keys_ks, &doc, store_did, &staged)
                    .await
                    .map_err(|e| persistence("read staged rotations", e))?,
                Err(_) => false,
            };
        if refused && !published && !crate::operations::own_identity::own_reask_due(vta_did) {
            return Err(failed(
                UpdateDidWebvhError::Publish(
                    crate::operations::own_identity::own_key_refused_message(vta_did),
                ),
                HeldKeys::Refused,
            ));
        }
        let served = if published {
            Some(head.clone())
        } else {
            ask_the_host(
                deps,
                vta_did,
                store_did,
                &server,
                &record.mnemonic,
                &head,
                &staged,
                refused,
            )
            .await?
        };
        if served.as_deref() != Some(head.as_str()) {
            // Signed by the keys the served document lists: the ones held.
            if let Err(e) = crate::operations::did_webvh::host::publish_log_to_server(
                deps,
                vta_did,
                &server,
                &record.mnemonic,
                &log,
                None,
            )
            .await
            {
                // The host may have taken it even so (a lost reply), so the
                // held keys are current only if it still answers them with a
                // version short of the head.
                let still = crate::operations::did_webvh::host::latest_version_on_server(
                    deps,
                    vta_did,
                    &server,
                    &record.mnemonic,
                    None,
                )
                .await;
                let (held, refused_now) = match &still {
                    Ok(Some(v)) if v.as_str() != head.as_str() => (HeldKeys::Served, None),
                    Err(e) if crate::webvh_host::refused_the_proof(e) => (
                        HeldKeys::Refused,
                        Some(RefusedMaterial::of(deps.keys_ks, &staged).await),
                    ),
                    _ => (HeldKeys::Unknown, None),
                };
                return Err(OwnCompletionFailed {
                    error: UpdateDidWebvhError::publish_failed("republish own rotation", e),
                    held,
                    refused_now,
                });
            }
        }
        webvh_store::set_published_version(deps.webvh_ks, store_did, &head)
            .await
            .map_err(|e| persistence("set_published_version", e))?;
    }

    let report = recover(
        deps.keys_ks,
        deps.webvh_ks,
        Some(vta_did),
        Some(store_did),
        false,
    )
    .await
    .map_err(|e| persistence("promote own rotation", e))?;
    if report.promoted.is_empty() {
        // Staged by a rotation still in progress: nothing committed to finish.
        return Ok(Vec::new());
    }
    let mut retired = Vec::new();
    let mut secrets = Vec::new();
    // ML-KEM-1024 keys promoted — a rotation's successor, or the key
    // `vta/webvh/dids/update/1.4` minted — load through the one loader every
    // own ML-KEM secret goes through (`server::load_own_ml_kem_secrets`).
    let mut ml_kem = Vec::new();
    // Whether a key a session signs, authcrypts or authenticates with changed:
    // only then is the live session ended. An ML-KEM key alone opens what
    // senders encapsulate to it, and joins the live session as it is.
    let mut end_session = false;
    for vm_id in &report.promoted {
        let Some(promoted) = deps
            .keys_ks
            .get::<KeyRecord>(store_key(vm_id))
            .await
            .map_err(|e| persistence("read promoted key", e))?
        else {
            continue;
        };
        retired.push(vm_id.clone());
        if promoted.key_type == KeyType::MlKem1024
            && let Some(fragment) = vta_sdk::node_keys::fragment(vm_id)
        {
            ml_kem.push(crate::self_keys::SelfKey {
                vm_id: format!("{vta_did}#{fragment}"),
                record_id: vm_id.clone(),
            });
            continue;
        }
        if !resolver_holds(&promoted.key_type) {
            continue;
        }
        end_session = true;
        match own_record_secret(deps, &promoted).await {
            Ok(mut secret) => {
                secret.id = vm_id.clone();
                secrets.push(secret);
            }
            Err(e) => tracing::error!(
                security_alert = true,
                vm_id = %vm_id, error = %e,
                "a rotated key of this VTA's own DID could not be derived for its live \
                 secrets; it was taken out of them with no successor: restart the VTA"
            ),
        }
    }
    // Named by the log's method ids; held under the configured DID's
    // (a did:scid VTA's did:scid ids): the swap, the session end and the
    // push re-issue reach the keys every signer reads.
    let (retired, mut secrets) =
        crate::operations::own_identity::as_live_secrets(vta_did, &retired, secrets);
    // Already under the configured DID's ids (`own_identity::self_secret_ids`).
    secrets.extend(
        crate::server::load_own_ml_kem_secrets(
            vta_did,
            &ml_kem,
            deps.contexts_ks,
            deps.keys_ks,
            deps.key_engine,
            deps.audit,
            "own-rotation",
        )
        .await,
    );
    // A running VTA's holders are switched below, which ends the session
    // once whichever way it goes: the swap asks no end of its own then, so a
    // raise ends the session once, not twice (#3340 review, L2).
    let switch_follows = holders.live_keys().is_some();
    crate::operations::own_identity::replace_own_secrets(
        holders,
        &retired,
        &secrets,
        end_session && !switch_follows,
    )
    .await;
    // The entry is confirmed published: if it moved the VTA's authentication
    // or key-agreement key to a new id (a raise binding its roles to new
    // keys, VTI-KEY-147, VTI-KEY-150), the running VTA switches to the keys
    // it lists now, in process (`own_key_switch`). An entry keeping the ids
    // switches nothing: the swap above replaced them in place.
    if switch_follows
        && let Err(e) = crate::operations::own_key_switch::switch_after_replace(
            vta_did,
            &crate::operations::own_key_switch::OwnKeyStores {
                keys_ks: deps.keys_ks,
                contexts_ks: deps.contexts_ks,
                webvh_ks: Some(deps.webvh_ks),
                webs_ks: deps.webs_ks,
                engine: deps.key_engine,
                audit: deps.audit,
            },
            holders,
            "own-rotation",
            end_session,
        )
        .await
    {
        // The rotation stays pending, and its refusal stands: the keys the
        // document does not list are out, and the switch is owed
        // (`own_key_switch::retry_owed_switch`; #3340 review, S1).
        return Err(OwnCompletionFailed {
            error: UpdateDidWebvhError::Conflict(format!(
                "a rotation of this VTA's own DID {vta_did} is published, and the switch to \
                 the keys it lists failed: {e}"
            )),
            held: HeldKeys::Unknown,
            refused_now: None,
        });
    }
    set_own_rotation_pending(vta_did, false);
    tracing::warn!(
        did = %vta_did,
        promoted = ?report.promoted,
        "completed a rotation of this VTA's own DID once its entry was confirmed published"
    );
    Ok(report.promoted)
}

/// Pacing of [`retry_pending_own_rotation`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct OwnRotationRetry {
    /// How often the flag is looked at while nothing is pending.
    pub(crate) idle: std::time::Duration,
    /// The first wait between attempts; doubled after each failure.
    pub(crate) first: std::time::Duration,
    /// The longest wait between attempts.
    pub(crate) cap: std::time::Duration,
    /// Pending longer than this, a failed attempt raises a `security_alert`:
    /// on the first such attempt, on a change into [`HeldKeys::Refused`], and
    /// otherwise at most once every `alert_every`.
    pub(crate) alert_after: std::time::Duration,
    /// The alert's own clock (#3284 fifth review, S7): how often an
    /// unchanged pending rotation is alerted again, whatever the attempts'
    /// cadence.
    pub(crate) alert_every: std::time::Duration,
}

impl OwnRotationRetry {
    /// The daemon's: an attempt within seconds, at most every five minutes,
    /// alerting once a rotation has been pending a minute, then on a refusal
    /// and at most hourly.
    pub(crate) const DAEMON: Self = Self {
        idle: std::time::Duration::from_secs(1),
        first: std::time::Duration::from_secs(5),
        cap: std::time::Duration::from_secs(300),
        alert_after: std::time::Duration::from_secs(60),
        alert_every: std::time::Duration::from_secs(3600),
    };
}

/// While `pending()` holds (a rotation of this VTA's own DID waits:
/// [`own_rotation_pending`]), run `attempt` (a [`complete_own_rotation`])
/// with capped exponential backoff, with no reconnect, update or restart
/// needed to drive it (#3284 third review, M2): a publish that landed
/// unconfirmed leaves the host serving the rotation while this VTA holds the
/// keys it retired, and a healthy session can last days.
///
/// `attempt` answers what is known of the keys held when the rotation stays
/// pending (`None` once it is done). On a [`HeldKeys::Served`] answer when
/// none came within twice `cap`, the wait goes back to `first` (fourth review,
/// L13): the supervisor may connect on that answer, and a republish the host
/// was still processing can retire those keys at any moment, so the next
/// look comes soon. Only then (fifth review, S7; sixth review, nit): an
/// answer that stays `Served` (a host that keeps refusing the republished
/// entry while serving the old document), or one that flaps between no
/// answer and `Served`, backs off like any other, to `cap`.
///
/// This loop is the alert: pending past `alert_after`, a failed attempt
/// raises one `security_alert` when none has been raised for this pending
/// rotation, on a change into [`HeldKeys::Refused`] (naming the way out), or
/// when `alert_every` has passed since the last, and nothing before (L14,
/// S7).
/// Returns when `shutdown` is cancelled.
pub(crate) async fn retry_pending_own_rotation<P, F, Fut>(
    policy: OwnRotationRetry,
    shutdown: tokio_util::sync::CancellationToken,
    pending: P,
    mut attempt: F,
) where
    P: Fn() -> bool,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<HeldKeys>>,
{
    let mut pending_since: Option<tokio::time::Instant> = None;
    let mut wait = policy.first;
    let mut last_served: Option<tokio::time::Instant> = None;
    let mut last_alert: Option<(tokio::time::Instant, Option<HeldKeys>)> = None;
    loop {
        if !pending() {
            pending_since = None;
            wait = policy.first;
            last_served = None;
            last_alert = None;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(policy.idle) => continue,
            }
        }
        let since = *pending_since.get_or_insert_with(tokio::time::Instant::now);
        let held = attempt().await;
        if !pending() {
            continue;
        }
        let pending_for = since.elapsed();
        // Only a change *into* `Refused` is alert-worthy at once (#3284
        // sixth review, nit): a host flapping between no answer and `Served`
        // would otherwise alert on every attempt.
        let refused = held == Some(HeldKeys::Refused);
        let alert_due = match last_alert {
            None => true,
            Some((at, alerted)) => {
                (refused && alerted != Some(HeldKeys::Refused))
                    || at.elapsed() >= policy.alert_every
            }
        };
        let alerting = pending_for >= policy.alert_after && alert_due;
        if alerting {
            last_alert = Some((tokio::time::Instant::now(), held));
            if refused {
                tracing::error!(
                    security_alert = true,
                    pending_secs = pending_for.as_secs(),
                    "a rotation of this VTA's own DID is not confirmed published, and the keys \
                     it holds are refused: they sign nothing, so it answers no request it must \
                     sign. It completes once the published document lists the rotation; a \
                     refusal that document never confirms is put to the host again hourly, \
                     and a restart puts it at once (#3284 sixth review, L19)"
                );
            } else {
                tracing::error!(
                    security_alert = true,
                    pending_secs = pending_for.as_secs(),
                    ?held,
                    "a rotation of this VTA's own DID is still not confirmed published; the \
                     keys it holds may already be retired by its host. Retrying"
                );
            }
        }
        // Back to `first` only on a `Served` answer when none came within
        // twice `cap` (sixth review, nit): a host whose answers flap stays
        // backed off — at `cap`, answers alternating with silence bring a
        // `Served` every two waits.
        if held == Some(HeldKeys::Served) {
            if last_served.is_none_or(|t| t.elapsed() > policy.cap * 2) {
                wait = policy.first;
            }
            last_served = Some(tokio::time::Instant::now());
        }
        #[cfg(test)]
        retry_cadence::record(wait, alerting);
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(policy.cap);
    }
}

/// Test seam: each wait [`retry_pending_own_rotation`] takes after a failed
/// attempt, and whether that attempt raised the alert, for the task that
/// records them.
#[cfg(test)]
pub(crate) mod retry_cadence {
    tokio::task_local! {
        pub(crate) static RECORDED: std::cell::RefCell<Vec<(std::time::Duration, bool)>>;
    }

    pub(super) fn record(wait: std::time::Duration, alerted: bool) {
        let _ = RECORDED.try_with(|r| r.borrow_mut().push((wait, alerted)));
    }
}

/// Whether any staging record of rotation `rotation_id` remains.
async fn rotation_staged(
    keys_ks: &KeyspaceHandle,
    rotated: &[Rotated],
    rotation_id: &uuid::Uuid,
) -> Result<bool, AppError> {
    for r in rotated {
        if keys_ks
            .get::<KeyRecord>(store_key(&staging_id(&r.vm_id, rotation_id)))
            .await?
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What a resolver reads for this VTA's own DID now, as a JSON document:
/// fetched afresh, never the copy this VTA seeded into its cache from its
/// local log at the commit.
async fn published_own_document(
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    did: &str,
) -> Result<Value, String> {
    #[cfg(test)]
    if let Some(answer) = published_hook::get(did) {
        return answer.ok_or_else(|| "unresolvable (test)".to_string());
    }
    resolver.remove(did).await;
    let resolved = resolver.resolve(did).await.map_err(|e| e.to_string())?;
    serde_json::to_value(&resolved.doc).map_err(|e| e.to_string())
}

/// Whether `doc` publishes the key of every staging record in `staged`.
async fn publishes_staged(
    keys_ks: &KeyspaceHandle,
    doc: &Value,
    did: &str,
    staged: &[String],
) -> Result<bool, AppError> {
    for id in staged {
        let Some(record) = keys_ks.get::<KeyRecord>(store_key(id)).await? else {
            return Ok(false);
        };
        let Some((vm_id, _)) = id.split_once(STAGING_MARK) else {
            return Ok(false);
        };
        if published_key(doc, did, vm_id).as_deref() != Some(record.public_key.as_str()) {
            return Ok(false);
        }
    }
    Ok(!staged.is_empty())
}

/// Test seam: the document [`published_own_document`] answers for a DID,
/// standing for the network resolution a unit test cannot make.
#[cfg(test)]
pub(crate) mod published_hook {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    type Source = std::sync::Arc<dyn Fn() -> Option<serde_json::Value> + Send + Sync>;

    static PUBLISHED: LazyLock<Mutex<HashMap<String, Source>>> = LazyLock::new(Default::default);

    /// Answer `doc` for `did`.
    #[allow(dead_code)]
    pub(crate) fn set(did: &str, doc: serde_json::Value) {
        set_with(did, move || Some(doc.clone()));
    }

    /// Answer whatever `source` returns when asked, e.g. the head a stub host
    /// serves at that moment; `None` is a resolution that fails.
    pub(crate) fn set_with(
        did: &str,
        source: impl Fn() -> Option<serde_json::Value> + Send + Sync + 'static,
    ) {
        PUBLISHED
            .lock()
            .unwrap()
            .insert(did.to_string(), std::sync::Arc::new(source));
    }

    /// `None` when no answer is set for `did`.
    pub(super) fn get(did: &str) -> Option<Option<serde_json::Value>> {
        let source = PUBLISHED.lock().unwrap().get(did).cloned()?;
        Some(source())
    }
}

/// The staging records of rotations of `did`'s methods whose key `head_doc`
/// (the local head's document) publishes under that method: the rotation
/// that wrote the head (#3284 third review, L12).
/// The key id of a `key:` row that names a staging record
/// (`{method id}@rotating-{uuid}`), read from the row's key alone — for a row
/// whose value cannot be decoded.
fn undecodable_staging_id(store_key: &[u8]) -> Option<String> {
    let key_id = std::str::from_utf8(store_key).ok()?.strip_prefix("key:")?;
    key_id.contains(STAGING_MARK).then(|| key_id.to_string())
}

async fn own_staged(
    keys_ks: &KeyspaceHandle,
    did: &str,
    head_doc: &Value,
) -> Result<Vec<String>, AppError> {
    let prefix = format!("{did}#");
    let mut out = Vec::new();
    for (key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(staged) = serde_json::from_slice::<KeyRecord>(&value) else {
            // A staging record of this DID that cannot be decoded may be the
            // rotation's: never read as "nothing staged" (#3292 re-review,
            // N-L2).
            if let Some(key_id) = undecodable_staging_id(&key)
                && key_id.starts_with(&prefix)
            {
                tracing::error!(
                    security_alert = true,
                    key_id,
                    "a staging record of this VTA's own DID cannot be decoded; the rotation \
                     stays pending and its keys refused"
                );
                return Err(AppError::Internal(format!(
                    "the staging record {key_id} cannot be decoded"
                )));
            }
            continue;
        };
        if !staged.key_id.starts_with(&prefix) {
            continue;
        }
        let Some((vm_id, _)) = staged.key_id.split_once(STAGING_MARK) else {
            continue;
        };
        if published_key(head_doc, did, vm_id).as_deref() == Some(staged.public_key.as_str()) {
            out.push(staged.key_id);
        }
    }
    Ok(out)
}

/// Whether a rotation of `vm_id` is staged with the key `public_key`: one
/// committed (the local head publishes it) and waiting for its publish to be
/// confirmed.
pub(crate) async fn held_rotation_of(
    keys_ks: &KeyspaceHandle,
    vm_id: &str,
    public_key: &str,
) -> Result<bool, AppError> {
    // The whole family: the store key census refuses a scan prefix that
    // ends inside a key segment.
    let staging = format!("{vm_id}{STAGING_MARK}");
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        if serde_json::from_slice::<KeyRecord>(&value).is_ok_and(|staged| {
            staged.key_id.starts_with(&staging) && staged.public_key == public_key
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A promoted own key's secret, derived under its record's context and seed
/// generation.
async fn own_record_secret(
    deps: &super::super::WebvhDeps<'_>,
    record: &KeyRecord,
) -> Result<Secret, AppError> {
    let context_id = record
        .context_id
        .as_deref()
        .ok_or_else(|| AppError::Internal(format!("{} names no context", record.key_id)))?;
    let context = crate::contexts::get_context(deps.contexts_ks, context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context `{context_id}` is missing")))?;
    crate::keys::custody::derive_secret_in_base(
        deps.keys_ks,
        deps.key_engine,
        record.seed_id,
        &context.base_path,
        &record.derivation_path,
        &record.key_type,
    )
    .await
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
    for r in rotated {
        replace_rotated_key(
            keys_ks,
            r.previous.as_ref().map(Expected::of),
            Some(&format!("{}@{prior_version_id}", r.vm_id)),
            &new_record(r, &r.vm_id, context_id, seed_id, true),
            None,
        )
        .await
        .map_err(|e| UpdateDidWebvhError::Persistence(format!("install rotated key: {e}")))?;
        if r.previous.is_some() {
            release_replaced_mark(keys_ks, &r.vm_id, None)
                .await
                .map_err(|e| UpdateDidWebvhError::Persistence(format!("release a mark: {e}")))?;
        }
        // After the mark: a staging record left behind says it may still be
        // held (`recover`).
        let _ = keys_ks
            .remove(store_key(&staging_id(&r.vm_id, rotation_id)))
            .await;
    }
    Ok(())
}

/// `instant` in whole seconds since the Unix epoch, the unit a mark's
/// `markedAt` is written in. An instant before the epoch (a clock that cannot
/// be) is `i64::MIN`: as a release's bound it releases nothing, failing
/// closed.
fn unix_secs(instant: std::time::SystemTime) -> i64 {
    instant
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MIN)
}

/// A pending retirement on `vm_id` (a revocation for compromise set aside or
/// lapsed, its marks kept: #3283 review, S1) named the material this rotation
/// replaced. That material is now only in the revoked history copy
/// (`<id>@<prior version>`, VTI-KEY-125), so the mark is released rather than
/// left to hold the successor out of force: the rotation is the recovery the
/// set-aside raise's alert names. Released only after the successor is
/// installed, so the replaced material is never in force meanwhile.
async fn release_replaced_mark(
    keys_ks: &KeyspaceHandle,
    vm_id: &str,
    written_no_later_than: Option<i64>,
) -> Result<(), AppError> {
    crate::operations::dids::role_keys::release_replaced_key_mark(
        keys_ks,
        vm_id,
        written_no_later_than,
    )
    .await
    .map(|_| ())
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
                next.updated_at = crate::clock::now();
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
    let now = crate::clock::now();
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
        // A rotation committed but not confirmed published leaves exactly
        // this: the head publishes its staged successor while the active
        // record keeps the key the host still serves. Realigning is the wrong
        // remedy there; the rotation completes (#3284 third review, L11).
        if held_rotation_of(keys_ks, &vm_id, &current_public)
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("read staged rotation: {e}")))?
        {
            return Err(UpdateDidWebvhError::Conflict(format!(
                "a rotation of `{vm_id}` is committed but its entry is not yet confirmed \
                 published; it completes on its own (retried in the background, and before any \
                 reconnect), or with any update of the DID. Rotate again once it has"
            )));
        }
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

    /// The waits and alerts of [`retry_pending_own_rotation`] over `script`,
    /// one answer per attempt.
    async fn cadence_of(script: &[HeldKeys]) -> (Vec<std::time::Duration>, Vec<bool>) {
        use std::time::Duration;
        let ms = Duration::from_millis;
        let shutdown = tokio_util::sync::CancellationToken::new();
        let next = std::sync::atomic::AtomicUsize::new(0);
        let recorded = retry_cadence::RECORDED
            .scope(std::cell::RefCell::new(Vec::new()), async {
                retry_pending_own_rotation(
                    OwnRotationRetry {
                        idle: ms(10),
                        first: ms(10),
                        cap: ms(80),
                        alert_after: Duration::ZERO,
                        alert_every: Duration::from_secs(3600),
                    },
                    shutdown.clone(),
                    || true,
                    || {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if i + 1 >= script.len() {
                            shutdown.cancel();
                        }
                        let held = script.get(i).copied().unwrap_or(HeldKeys::Unknown);
                        async move { Some(held) }
                    },
                )
                .await;
                retry_cadence::RECORDED.with(|r| r.borrow().clone())
            })
            .await;
        (
            recorded.iter().map(|(w, _)| *w).collect(),
            recorded.iter().map(|(_, a)| *a).collect(),
        )
    }

    /// #3284 fifth review, S7, and sixth review, nit: an answer that stays
    /// `Served` backs off like any other — the wait goes back to `first` only
    /// on a `Served` answer when none came for a while — and the alert keeps
    /// its own clock: raised on the first failed attempt past `alert_after`
    /// and on a change into `Refused`, not on every attempt or every change.
    #[tokio::test]
    async fn the_own_rotation_retry_backs_off_while_served_and_alerts_on_refusal() {
        let ms = std::time::Duration::from_millis;
        use HeldKeys::{Refused, Served, Unknown};
        let (waits, alerts) = cadence_of(&[
            Served, Served, Served, Served, Refused, Refused, Served, Served,
        ])
        .await;
        assert_eq!(
            waits,
            [10, 20, 40, 80, 80, 80, 10, 20].map(ms),
            "back to first only on a Served answer after a while without one"
        );
        assert_eq!(
            alerts,
            [true, false, false, false, true, false, false, false],
            "alerted first, then on the refusal, not on every attempt or change"
        );

        // A host flapping between no answer and `Served` stays backed off,
        // and alerts once.
        let (waits, alerts) =
            cadence_of(&[Served, Unknown, Served, Unknown, Served, Unknown]).await;
        assert_eq!(
            waits,
            [10, 20, 40, 80, 80, 80].map(ms),
            "flapping stays backed off"
        );
        assert_eq!(
            alerts,
            [true, false, false, false, false, false],
            "alerted once"
        );
    }

    /// The refusal while a rotation of the own DID is pending (#3284 sixth
    /// review, S8) covers an ML-KEM-1024 predecessor exactly as a classical
    /// one: its material is read from the active record its staging record
    /// replaces, and while the refusal stands the store's door refuses that
    /// record a use (VTI-KEY-125). The completion clears it with the rest.
    #[tokio::test]
    async fn a_pending_own_rotation_refuses_its_ml_kem_1024_predecessor_by_material() {
        use crate::operations::own_identity::own_material_refused;
        let ts = crate::test_support::open_test_store().await;
        let did = format!("did:webvh:Qm{}:vta.example", uuid::Uuid::new_v4().simple());
        let vm_id = format!("{did}#mlkem1024-0");
        let predecessor = format!("zMlKemPredecessor{}", uuid::Uuid::new_v4().simple());
        let mut active = super::super::ml_kem::staged_record(
            &vm_id,
            &vm_id,
            "m/26'/2'/0'/5'",
            &predecessor,
            "ctx",
            0,
        );
        active.status = KeyStatus::Active;
        ts.keys_ks.insert(store_key(&vm_id), &active).await.unwrap();
        let staged = staging_id(&vm_id, &uuid::Uuid::new_v4());
        ts.keys_ks
            .insert(
                store_key(&staged),
                &super::super::ml_kem::staged_record(
                    &staged,
                    &vm_id,
                    "m/26'/2'/0'/6'",
                    "zMlKemSuccessor",
                    "ctx",
                    0,
                ),
            )
            .await
            .unwrap();

        let material = RefusedMaterial::of(&ts.keys_ks, std::slice::from_ref(&staged)).await;
        assert_eq!(material, RefusedMaterial::Read(vec![predecessor.clone()]));
        set_own_rotation_pending(&did, true);
        assert!(refuse_own_keys_if_pending(&did, &material));
        assert!(own_material_refused(&predecessor));
        assert!(
            crate::operations::key_custody::require_key_in_force(
                &ts.keys_ks,
                &ts.audit,
                "test",
                &vm_id,
                "test",
            )
            .await
            .is_err(),
            "the predecessor is refused at the store's door"
        );
        set_own_rotation_pending(&did, false);
        assert!(
            !own_material_refused(&predecessor),
            "cleared by the completion"
        );
    }

    /// #3284 fifth review, L17: a refusal of the keys held is recorded only
    /// while the rotation is pending, and the completion's clearing of the
    /// pending rotation clears it, under the one lock: a refusal answered
    /// before a concurrent completion finished never lands after it.
    #[test]
    fn a_refusal_is_recorded_only_while_the_rotation_is_pending() {
        use crate::operations::own_identity::own_keys_refused;
        let did = format!("did:example:own-{}", uuid::Uuid::new_v4());
        assert!(
            !refuse_own_keys_if_pending(&did, &RefusedMaterial::Read(Vec::new())),
            "nothing pending"
        );
        assert!(!own_keys_refused(&did));
        set_own_rotation_pending(&did, true);
        assert!(refuse_own_keys_if_pending(
            &did,
            &RefusedMaterial::Read(Vec::new())
        ));
        assert!(own_keys_refused(&did));
        set_own_rotation_pending(&did, false);
        assert!(!own_keys_refused(&did), "the completion cleared it");
        assert!(
            !refuse_own_keys_if_pending(&did, &RefusedMaterial::Read(Vec::new())),
            "and it cannot return"
        );
        assert!(!own_keys_refused(&did));
    }
}
