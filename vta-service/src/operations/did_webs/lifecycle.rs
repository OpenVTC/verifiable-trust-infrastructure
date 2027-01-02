//! Update, rotate and delete a `did:webs` this VTA holds (`vta/webs/dids/*`,
//! step 5 of `docs/05-design-notes/did-webs-in-the-vta.md`).
//!
//! # Rules every write keeps
//!
//! - **Remote first (R2.1).** The host accepts the new stream before anything
//!   here changes. A refused or unreachable host leaves the record as it was.
//! - **A rotation is staged.** It is signed, then stored in the record with the
//!   new successor's key record, then published, then committed. The successor
//!   that signed it cannot sign a second, different rotation, so a staged one is
//!   only ever published again, never replaced: the next rotation answers with
//!   it (`resumed`), and every other write completes it first.
//! - **Keys a record names are re-derived through key custody**
//!   (`key_custody::derive_record_key`); only a key minted fresh here (a new
//!   successor, a new key agreement key) touches the seed, through
//!   [`super::fresh_key`].
//! - **A deactivated identifier signs nothing more.**

use affinidi_did_webs::key_roles::{KeyRole, KeyRoles, VerificationKey};
use affinidi_did_webs::{
    Artifacts, Change, ControlledUpdate, DesignatedService, Kels, KeyAgreementKey,
    complete_rotation, designated_aliases, designated_key_agreement, designated_services,
    prepare_rotation, update_controlled,
};
use affinidi_keri::controller::{ControllerState, KeySigner, NextKey, Rotation};
use affinidi_keri_core::threshold::Threshold;
use serde_json::{Value, json};
use vta_sdk::keys::{KeyRecord, KeyStatus};

use super::{
    CustodyKeySigner, DIDCOMM_FRAGMENT, WebsDeps, WebsError, WebsHost, WebsRefusal, ed25519_qb64,
    ed25519_raw, fresh_key,
};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::record_write::{Expected, amend_key_record, insert_new_key_record};
use crate::keys::{self, KeyType, store_key};
use crate::operations::protocol::document::{TSP_SERVICE_FRAGMENT, TSP_SERVICE_TYPE};
use crate::store::KeyspaceHandle;
use crate::webs_store::{self, StagedRoleKey, StagedRoleRotation, StagedRotation, WebsDidRecord};
use vta_sdk::protocol::matching::DIDCOMM_SERVICE_TYPE;

/// The version a write is based on: `<sn>:<said>` of the latest committed
/// event (the `vta/dids` webs profile §3).
pub fn version_id(state: &ControllerState) -> String {
    format!("{}:{}", state.sn, state.last_said)
}

/// The whole designated service set an update asks for.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct WebsServices {
    /// `#didcomm`, `DIDCommMessaging`, through this VTA's mediator.
    pub mediator: bool,
    /// `#tsp`, `TSPTransport`, through this VTA's mediator.
    pub tsp: bool,
    /// Any further services.
    pub additional: Vec<DesignatedService>,
}

impl WebsServices {
    pub fn new(mediator: bool, tsp: bool, additional: Vec<DesignatedService>) -> Self {
        Self {
            mediator,
            tsp,
            additional,
        }
    }
}

/// `vta/webs/dids/update/0.1`.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct UpdateDidWebsParams {
    pub did: String,
    /// Replaces the whole designated service set.
    pub services: Option<WebsServices>,
    /// Designate a freshly derived X25519 key in place of the current one.
    pub rotate_key_agreement_key: bool,
    /// Replaces the further aliases; the DID itself stays first.
    pub also_known_as: Option<Vec<String>>,
    /// Refuse unless this names the latest committed event (`<sn>:<said>`).
    pub expected_version_id: Option<String>,
    pub label: Option<String>,
}

impl UpdateDidWebsParams {
    pub fn new(did: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpdateDidWebsResult {
    pub did: String,
    /// What changed: `aliases`, `keyAgreement`, `services`.
    pub replaced: Vec<String>,
    pub sequence_number: u64,
    pub version_id: String,
    pub key_agreement_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotateDidWebsResult {
    pub did: String,
    pub sequence_number: u64,
    pub version_id: String,
    /// The key record of the key the rotation installed.
    pub signing_key_id: String,
    /// That key, qb64.
    pub signing_public_key: String,
    pub next_key_id: String,
    pub retired_key_id: String,
    /// The rotation answered was one already staged.
    pub resumed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeleteDidWebsResult {
    pub did: String,
    pub deactivated: bool,
    /// False when the DID was already deactivated before this request.
    pub newly_deactivated: bool,
    pub version_id: String,
    pub slot_removed: bool,
    /// Why the host did not confirm removing the slot. Not an error: the
    /// deactivation is committed either way.
    pub host_cleanup_error: Option<String>,
}

fn deactivated_error(did: &str) -> WebsError {
    WebsError::refused(
        WebsRefusal::Deactivated,
        format!("deactivated: {did} is deactivated, and nothing more is signed as it"),
    )
}

/// The record of `did`, for a caller who may act in its context.
async fn held(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    did: &str,
) -> Result<WebsDidRecord, WebsError> {
    webs_store::get(deps.webs_ks, did)
        .await?
        .filter(|r| auth.has_context_access(&r.context_id))
        .ok_or_else(|| {
            WebsError::refused(WebsRefusal::NotFound, format!("did:webs not found: {did}"))
        })
}

fn check_expected(record: &WebsDidRecord, expected: Option<&str>) -> Result<(), WebsError> {
    let current = version_id(&record.state);
    match expected {
        Some(expected) if expected != current => Err(WebsError::refused(
            WebsRefusal::VersionConflict,
            format!(
                "versionConflict: {} is at {current}, not {expected}",
                record.did
            ),
        )),
        _ => Ok(()),
    }
}

/// A signer for the key `key_id` names, through key custody: the record must
/// be an active Ed25519 key of the DID's own context.
async fn signer_for(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    record: &WebsDidRecord,
    key_id: &str,
    channel: &str,
) -> Result<CustodyKeySigner, AppError> {
    let key: KeyRecord = deps.keys_ks.get(store_key(key_id)).await?.ok_or_else(|| {
        AppError::Internal(format!(
            "the key record {key_id} of {} is missing; the identifier cannot sign",
            record.did
        ))
    })?;
    if key.status != KeyStatus::Active
        || key.key_type != KeyType::Ed25519
        || key.context_id.as_deref() != Some(record.context_id.as_str())
    {
        return Err(AppError::Internal(format!(
            "the key record {key_id} is not an active Ed25519 key of {}'s context",
            record.did
        )));
    }
    // A key event extends `record.did`'s history: a key bound to a role signs
    // one only as that identity's `update` key (VTI-KEY-113).
    crate::operations::key_custody::require_key_use(
        deps.keys_ks,
        deps.audit,
        &auth.did,
        key_id,
        vta_key_roles::key_use::KeyUse::HistoryEntry { did: &record.did },
        channel,
    )
    .await?;
    let derived = crate::operations::key_custody::derive_record_key(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        &auth.did,
        &key,
        channel,
    )
    .await?;
    CustodyKeySigner::ed25519(derived)
}

fn artifacts(keri_cesr: &[u8]) -> Artifacts {
    // Only the stream carries authority; `did_json` is re-derived from it.
    Artifacts {
        keri_cesr: keri_cesr.to_vec(),
        did_json: Vec::new(),
    }
}

async fn publish<H: WebsHost>(
    host: &H,
    record: &WebsDidRecord,
    keri_cesr: &[u8],
) -> Result<(), WebsError> {
    let text = std::str::from_utf8(keri_cesr).map_err(|_| {
        AppError::Internal("the key event stream is not text; it cannot be published".into())
    })?;
    let published = host
        .publish(&record.mnemonic, text, record.domain.as_deref())
        .await
        .map_err(WebsError::from_host)?;
    if published.did_id.as_deref() != Some(record.did.as_str()) {
        return Err(AppError::Internal(format!(
            "the hosting server published {} for slot {}, not {}",
            published.did_id.as_deref().unwrap_or("no identifier"),
            record.mnemonic,
            record.did
        ))
        .into());
    }
    Ok(())
}

/// Whether `key` is recorded for `record`'s context and is the key the method
/// `key_id` names: a did:webs method is named by its key.
fn is_key_of(key: &KeyRecord, record: &WebsDidRecord, key_id: &str) -> bool {
    key.context_id.as_deref() == Some(record.context_id.as_str())
        && ed25519_qb64(&key.public_key)
            .is_ok_and(|qb64| key_id == format!("{}#{qb64}", record.did))
}

/// Revoke the record of the signing or role key `key_id` of `record`'s DID,
/// which an event replaced. One that is recorded for another key or context is
/// not this DID's to change: it is reported and left, and the event stands.
async fn revoke_replaced(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
    key_id: &str,
    now: std::time::SystemTime,
) -> Result<(), AppError> {
    let Some(stored) = keys_ks.get::<KeyRecord>(store_key(key_id)).await? else {
        return Ok(());
    };
    if !is_key_of(&stored, record, key_id) {
        tracing::error!(
            security_alert = true,
            did = %record.did, key_id,
            "the record of a replaced key is for another key or context; leaving it for an \
             operator"
        );
        return Ok(());
    }
    if stored.status == KeyStatus::Revoked {
        return Ok(());
    }
    amend_key_record(keys_ks, key_id, Expected::of(&stored), |r| {
        r.status = KeyStatus::Revoked;
        r.updated_at = now;
    })
    .await?;
    Ok(())
}

/// Record the next key a rotation of `record`'s DID commits to, as `next`.
///
/// Its id carries the number of the event that commits to it, and that event is
/// staged after the record: a run cut short between the two leaves a record of
/// a key no event names. Only such a one is replaced — in the DID's context,
/// and not the id of a key the DID has.
async fn save_next_key(
    keys_ks: &KeyspaceHandle,
    record: &WebsDidRecord,
    next: &KeyRecord,
) -> Result<(), AppError> {
    let row = store_key(&next.key_id);
    let Some(raw) = keys_ks.get_raw(row.clone()).await? else {
        return insert_new_key_record(keys_ks, next).await;
    };
    let left: KeyRecord = serde_json::from_slice(&raw)?;
    let named = [&record.next_key_id, &record.signing_key_id];
    if record.staged.is_some()
        || named.contains(&&next.key_id)
        || left.key_id != next.key_id
        || left.context_id != next.context_id
        || left.key_type != next.key_type
    {
        return Err(AppError::Conflict(format!(
            "a key is already recorded as `{}`; it is left as it is",
            next.key_id
        )));
    }
    let mut batch = vti_common::store::Batch::new();
    batch.require_unchanged(row.clone(), raw.to_vec());
    batch.insert(row, next)?;
    if keys_ks.apply_batch(batch).await?.is_applied() {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "the record stored as `{}` changed while it was being written; try again",
            next.key_id
        )))
    }
}

/// Commit a staged rotation the host has accepted.
///
/// Each step is idempotent, so a commit cut short is finished by running it
/// again; the row, which says the rotation is staged, is written last.
async fn commit_staged(
    keys_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
    mut record: WebsDidRecord,
) -> Result<(WebsDidRecord, Option<String>), WebsError> {
    let Some(staged) = record.staged.take() else {
        return Ok((record, None));
    };
    let retired_key_id = staged.retired_key_id.clone();
    let now = crate::clock::now();
    // The installed successor becomes the signing key, under its VM id.
    if staged.signing_key_id != record.next_key_id
        && let Some(raw) = keys_ks.get_raw(store_key(&record.next_key_id)).await?
    {
        let mut successor: KeyRecord = serde_json::from_slice(&raw).map_err(AppError::from)?;
        if !is_key_of(&successor, &record, &staged.signing_key_id) {
            return Err(AppError::Conflict(format!(
                "{} is recorded for another key or context than the committed next key of {}; \
                 its rotation is not committed over it",
                record.next_key_id, record.did
            ))
            .into());
        }
        successor.key_id = staged.signing_key_id.clone();
        // The committed next key is now the identity's signing method, no
        // longer its update authority (VTI-KEY-021). Its status is carried as
        // it stands — never set `active`: a revocation of it that landed
        // meanwhile stays (VTI-KEY-125) — and the move is conditional on the
        // record as read, in one write (#3268 review).
        successor.purpose = Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod);
        successor.updated_at = now;
        let mut batch = vti_common::store::Batch::new();
        batch.require_unchanged(store_key(&record.next_key_id), raw.to_vec());
        match keys_ks.get_raw(store_key(&staged.signing_key_id)).await? {
            // Nothing at the signing id: the move lands there, only while it
            // stays empty.
            None => {
                batch.require_absent(store_key(&staged.signing_key_id));
                batch.insert(store_key(&staged.signing_key_id), &successor)?;
            }
            // A record of this same key already there (an interrupted commit
            // from before the move was one write). The more restrictive status
            // wins (VTI-KEY-125; #3268 review): if the next-key record was
            // revoked or retired since, the successor — carrying that status —
            // replaces the sitting copy, so the material stays recorded and
            // refused at the signing id; otherwise the sitting copy is kept.
            // Either way only the next-key record goes, and the material is
            // still held by a record, so no tombstone is owed.
            Some(sitting)
                if serde_json::from_slice::<KeyRecord>(&sitting).is_ok_and(|r| {
                    r.public_key == successor.public_key && r.context_id == successor.context_id
                }) =>
            {
                let sitting_active = serde_json::from_slice::<KeyRecord>(&sitting)
                    .is_ok_and(|r| r.status == KeyStatus::Active);
                batch.require_unchanged(store_key(&staged.signing_key_id), sitting.to_vec());
                if successor.status != KeyStatus::Active && sitting_active {
                    batch.insert(store_key(&staged.signing_key_id), &successor)?;
                }
            }
            Some(_) => {
                return Err(AppError::Conflict(format!(
                    "{} is already held by another key; the rotation of {} is not committed \
                     over it",
                    staged.signing_key_id, record.did
                ))
                .into());
            }
        }
        batch.remove(store_key(&record.next_key_id));
        if !keys_ks.apply_batch(batch).await?.is_applied() {
            return Err(AppError::Conflict(format!(
                "the committed next key of {} changed while its rotation was committed; run \
                 the commit again",
                record.did
            ))
            .into());
        }
    }
    revoke_replaced(keys_ks, &record, &staged.retired_key_id, now).await?;
    record.keri_cesr = staged.keri_cesr;
    record.state = staged.state;
    record.signing_key_id = staged.signing_key_id;
    match staged.next_key_id {
        Some(next) => record.next_key_id = next,
        None => {
            record.deactivated = true;
            record.next_key_id = String::new();
        }
    }
    record.updated_at = crate::clock::rfc3339_offset(now);
    webs_store::put(webs_ks, &record).await?;
    Ok((record, Some(retired_key_id)))
}

/// Publish the staged rotation of `record` again and commit it, answering the
/// key record it retired (`None` when nothing was staged).
async fn complete_staged<H: WebsHost>(
    deps: &WebsDeps<'_>,
    host: &H,
    record: WebsDidRecord,
) -> Result<(WebsDidRecord, Option<String>), WebsError> {
    // A role-key rotation left staged (its replaced keys held out of force)
    // is published again and committed first (VTI-KEY-125). A refusal now
    // withdraws nothing: the event may have been taken by the publish that
    // failed, so its keys stay refused and the write is refused with it.
    let record = match record.staged_roles.as_ref() {
        Some(staged) => {
            publish(host, &record, &staged.keri_cesr).await?;
            commit_staged_roles(deps.keys_ks, deps.webs_ks, record).await?
        }
        None => record,
    };
    let Some(staged) = record.staged.as_ref() else {
        return Ok((record, None));
    };
    publish(host, &record, &staged.keri_cesr).await?;
    commit_staged(deps.keys_ks, deps.webs_ks, record).await
}

/// The DIDs with a rotation staged and not yet committed: each is published
/// again and committed by its next write. Listed at startup, because finishing
/// one needs its host, which is reached only once the node is up.
pub async fn staged_webs_rotations(webs_ks: &KeyspaceHandle) -> Result<Vec<String>, AppError> {
    Ok(webs_store::list(webs_ks)
        .await?
        .into_iter()
        .filter(|r| r.staged.is_some() || r.staged_roles.is_some())
        .map(|r| r.did)
        .collect())
}

/// Sign, stage, publish and commit a rotation installing the committed
/// successor, committing `next` (none: the identifier is deactivated).
async fn rotate_to<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    host: &H,
    mut record: WebsDidRecord,
    channel: &str,
    deactivate: bool,
) -> Result<(WebsDidRecord, Option<String>), WebsError> {
    // The host was looked up, and may have been sent an earlier entry.
    crate::auth::standing::recheck(auth).await?;
    let ctx = crate::contexts::get_context(deps.contexts_ks, &record.context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context not found: {}", record.context_id)))?;
    let successor = signer_for(deps, auth, &record, &record.next_key_id, channel).await?;
    let successor_qb64 = successor
        .public_key()
        .map_err(|e| AppError::Internal(format!("encode the successor: {e}")))?;
    let label = record
        .label
        .clone()
        .unwrap_or_else(|| format!("did:webs in {}", record.context_id));

    let (rotation, next) = if deactivate {
        (
            Rotation::new(Threshold::Simple(1), Vec::new(), Threshold::Simple(0)),
            None,
        )
    } else {
        let (key, seed_id) = fresh_key(deps, &ctx.base_path, &label).await?;
        let qb64 = ed25519_qb64(&key.public_key)?;
        (
            Rotation::new(
                Threshold::Simple(1),
                vec![NextKey::PublicKey(qb64)],
                Threshold::Simple(1),
            ),
            Some((key, seed_id)),
        )
    };
    let mut pending = prepare_rotation(
        &record.did,
        &artifacts(&record.keri_cesr),
        &record.state,
        std::slice::from_ref(&successor_qb64),
        &rotation,
    )
    .map_err(|e| AppError::Internal(format!("prepare the rotation of {}: {e}", record.did)))?;
    pending
        .sign_with(&successor as &dyn KeySigner)
        .map_err(|e| AppError::Internal(format!("sign the rotation: {e}")))?;
    drop(successor);
    let rotated = complete_rotation(&record.did, &artifacts(&record.keri_cesr), pending)
        .map_err(|e| AppError::Internal(format!("complete the rotation of {}: {e}", record.did)))?;
    let (rotated, state) = rotated.into_parts();

    // Stage: the new successor's key record, then the signed event.
    let next_key_id = match next {
        Some((key, seed_id)) => {
            let id = format!("{}#pre-rotation-{}", record.did, state.sn);
            let now = crate::clock::now();
            save_next_key(
                deps.keys_ks,
                &record,
                &KeyRecord {
                    owner: None,
                    owner_handle: None,
                    purpose: Some(vta_sdk::keys::KeyPurpose::DidUpdate),
                    key_id: id.clone(),
                    derivation_path: key.path.clone(),
                    key_type: KeyType::Ed25519,
                    status: KeyStatus::Active,
                    public_key: key.public_key.clone(),
                    label: Some(key.label.clone()),
                    context_id: Some(record.context_id.clone()),
                    seed_id: Some(seed_id),
                    exportable: None,
                    origin: vta_sdk::keys::KeyOrigin::Derived,
                    created_at: now,
                    updated_at: now,
                },
            )
            .await?;
            Some(id)
        }
        None => None,
    };
    record.staged = Some(StagedRotation {
        keri_cesr: rotated.keri_cesr,
        state,
        signing_key_id: format!("{}#{successor_qb64}", record.did),
        next_key_id,
        retired_key_id: record.signing_key_id.clone(),
    });
    webs_store::put(deps.webs_ks, &record).await?;

    complete_staged(deps, host, record).await
}

/// Rotate `did` to its committed successor and commit a fresh one
/// (`vta/webs/dids/rotate-keys/0.1`).
///
/// # Errors
/// `NotFound`, `Conflict` (`deactivated`, `versionConflict`), or the host's
/// refusal, which leaves the rotation staged.
pub async fn rotate_did_webs_keys<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    expected_version_id: Option<&str>,
    host: &H,
    channel: &str,
) -> Result<RotateDidWebsResult, WebsError> {
    // As `webvh/dids/rotate-keys`: an admin of the DID's context.
    auth.require_admin()?;
    let record = held(deps, auth, did).await?;
    crate::operations::key_authority::require(
        auth,
        Some(&record.context_id),
        Some(&record.did),
        crate::operations::key_authority::Change::Other,
        "a change to a DID's keys",
    )
    .await?;
    if record.deactivated {
        return Err(deactivated_error(did));
    }
    let ((record, retired), resumed) = if record.staged.is_some() {
        (complete_staged(deps, host, record).await?, true)
    } else {
        check_expected(&record, expected_version_id)?;
        (
            rotate_to(deps, auth, host, record, channel, false).await?,
            false,
        )
    };
    vta_audit::record_best_effort(
        deps.audit,
        "did.rotate.webs",
        &auth.did,
        Some(did),
        "success",
        Some(channel),
        Some(&record.context_id),
    )
    .await;
    let signing_key = record
        .signing_key_id
        .rsplit_once('#')
        .map(|(_, k)| k.to_string())
        .unwrap_or_default();
    let retired_key_id = retired.unwrap_or_default();
    Ok(RotateDidWebsResult {
        did: record.did.clone(),
        sequence_number: record.state.sn,
        version_id: version_id(&record.state),
        signing_key_id: record.signing_key_id.clone(),
        signing_public_key: signing_key,
        next_key_id: record.next_key_id.clone(),
        retired_key_id,
        resumed,
    })
}

/// The further aliases in force: the designation less the three every
/// `did:webs` designates for itself (itself, its `did:web` twin, `did:keri`).
fn further_aliases(record: &WebsDidRecord, aliases: &[String]) -> Vec<String> {
    let web = record.did.replacen("did:webs:", "did:web:", 1);
    let keri = format!("did:keri:{}", record.aid);
    aliases
        .iter()
        .filter(|a| **a != record.did && **a != web && **a != keri)
        .cloned()
        .collect()
}

/// A service in a comparable form: its fragment, its types sorted, its
/// endpoint.
fn service_key(id: &str, type_: &Value, endpoint: &Value) -> (String, Vec<String>, String) {
    let fragment = id.rsplit_once('#').map_or(id, |(_, f)| f).to_string();
    let mut types: Vec<String> = match type_ {
        Value::Array(a) => a
            .iter()
            .filter_map(|t| t.as_str().map(str::to_string))
            .collect(),
        Value::String(t) => vec![t.clone()],
        _ => Vec::new(),
    };
    types.sort();
    (fragment, types, endpoint.to_string())
}

fn desired_services(
    deps: &WebsDeps<'_>,
    services: &WebsServices,
) -> Result<Vec<DesignatedService>, WebsError> {
    let mediator = deps
        .config
        .messaging
        .as_ref()
        .map(|m| m.mediator_did.trim().to_string())
        .filter(|did| !did.is_empty());
    let mut out = Vec::new();
    if services.mediator || services.tsp {
        let mediator = mediator.ok_or_else(|| {
            AppError::Validation(
                "a #didcomm or #tsp service routes through this VTA's mediator, and none is \
                 configured (`[messaging] mediator_did`)"
                    .into(),
            )
        })?;
        if services.mediator {
            out.push(DesignatedService::new(
                DIDCOMM_FRAGMENT,
                DIDCOMM_SERVICE_TYPE,
                json!([{ "accept": ["didcomm/v2"], "uri": mediator }]),
            ));
        }
        if services.tsp {
            out.push(DesignatedService::new(
                TSP_SERVICE_FRAGMENT,
                TSP_SERVICE_TYPE,
                json!(mediator),
            ));
        }
    }
    out.extend(services.additional.iter().cloned());
    // In transport-preference order, as a create designates them.
    super::sort_designated_services(&mut out);
    let mut ids = std::collections::BTreeSet::new();
    for s in &out {
        if !ids.insert(s.id.clone()) {
            return Err(WebsError::refused(
                WebsRefusal::ServiceIdConflict,
                format!("serviceIdConflict: two services have the id {}", s.id),
            ));
        }
    }
    Ok(out)
}

/// Replace designations of `did` without touching its keys
/// (`vta/webs/dids/update/0.1`).
///
/// Each replacement is applied with `affinidi_did_webs::update_controlled`,
/// which anchors it in interaction events: one change per call, so an update
/// asking for several writes the events of each in turn.
///
/// # Errors
/// `NotFound`, `Conflict` (`deactivated`, `versionConflict`,
/// `serviceIdConflict`), `Validation` (`noChange`), or the host's refusal,
/// which leaves the record as it was.
pub async fn update_did_webs<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    params: UpdateDidWebsParams,
    host: &H,
    channel: &str,
) -> Result<UpdateDidWebsResult, WebsError> {
    // As `webvh/dids/update`: an admin of the DID's context.
    auth.require_admin()?;
    let record = held(deps, auth, &params.did).await?;
    crate::operations::key_authority::require(
        auth,
        Some(&record.context_id),
        Some(&record.did),
        crate::operations::key_authority::Change::Other,
        "a change to a DID",
    )
    .await?;
    if record.deactivated {
        return Err(deactivated_error(&params.did));
    }
    let (mut record, _) = complete_staged(deps, host, record).await?;
    if record.deactivated {
        return Err(deactivated_error(&params.did));
    }
    check_expected(&record, params.expected_version_id.as_deref())?;

    let kels = Kels::parse(&record.keri_cesr)
        .map_err(|e| AppError::Internal(format!("read the stream of {}: {e}", record.did)))?;
    let mut changes = Vec::new();
    let mut replaced = Vec::new();

    if let Some(aliases) = &params.also_known_as {
        let current = designated_aliases(&kels, &record.aid)
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let mut have = further_aliases(&record, &current.aliases);
        let mut want = aliases.clone();
        have.sort();
        want.sort();
        if have != want {
            changes.push(Change::AlsoKnownAs(aliases.clone()));
            replaced.push("aliases".to_string());
        }
    }

    let mut new_ka = None;
    if params.rotate_key_agreement_key {
        let ctx = crate::contexts::get_context(deps.contexts_ks, &record.context_id)
            .await?
            .ok_or_else(|| {
                AppError::NotFound(format!("context not found: {}", record.context_id))
            })?;
        let label = format!(
            "{} key-agreement key",
            record.label.clone().unwrap_or_else(|| record.did.clone())
        );
        let (key, seed_id) = fresh_key(deps, &ctx.base_path, &label).await?;
        let (_, ed) = vta_sdk::bounded_multibase::decode(&key.public_key)
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let ed: [u8; 32] = ed
            .strip_prefix(&[0xed, 0x01][..])
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(|| AppError::Internal("a derived key is not Ed25519".into()))?;
        let x = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed)
            .map_err(|e| AppError::Internal(format!("X25519 image: {e}")))?;
        let ka = KeyAgreementKey::X25519(x);
        let cesr = ka
            .to_cesr()
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let current = designated_key_agreement(&kels, &record.aid)
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        if current.keys.contains(&cesr) {
            return Err(AppError::Internal(
                "a freshly derived key agreement key is already designated".into(),
            )
            .into());
        }
        changes.push(Change::KeyAgreement(vec![ka]));
        replaced.push("keyAgreement".to_string());
        new_ka = Some((key, seed_id, cesr, x));
    }

    if let Some(services) = &params.services {
        let want = desired_services(deps, services)?;
        let current = designated_services(&kels, &record.aid)
            .map_err(|e| AppError::Internal(format!("{e}")))?;
        let mut have: Vec<_> = current
            .services
            .iter()
            .map(|s| {
                service_key(
                    s["id"].as_str().unwrap_or_default(),
                    &s["type"],
                    &s["serviceEndpoint"],
                )
            })
            .collect();
        let mut wanted: Vec<_> = want
            .iter()
            .map(|s| service_key(&s.id, &s.type_, &s.service_endpoint))
            .collect();
        have.sort();
        wanted.sort();
        if have != wanted {
            changes.push(Change::DesignatedServices(want));
            replaced.push("services".to_string());
        }
    }

    if changes.is_empty() {
        return Err(WebsError::refused(
            WebsRefusal::NoChange,
            format!(
                "noChange: the update sets what {} already designates",
                record.did
            ),
        ));
    }

    let signer = signer_for(deps, auth, &record, &record.signing_key_id, channel).await?;
    let mut stream = record.keri_cesr.clone();
    let mut state = record.state.clone();
    for change in changes {
        let updated = update_controlled(
            ControlledUpdate::new(record.did.clone(), artifacts(&stream), state, change),
            &[&signer as &dyn KeySigner],
        )
        .map_err(|e| AppError::Internal(format!("update {}: {e}", record.did)))?;
        let (a, s) = updated.into_parts();
        stream = a.keri_cesr;
        state = s;
    }
    drop(signer);

    // ── Publish, then commit (R2.1) ────────────────────────────────────
    crate::auth::standing::recheck(auth).await?;
    publish(host, &record, &stream).await?;
    if let Some((key, seed_id, cesr, x)) = new_ka {
        let id = format!("{}#{cesr}", record.did);
        keys::save_key_record(
            deps.keys_ks,
            &id,
            &key.path,
            KeyType::X25519,
            &keys::encode_public_multibase(&KeyType::X25519, &x),
            &key.label,
            Some(&record.context_id),
            Some(seed_id),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
        // The replaced key stays held, to decrypt what was already sent to it,
        // and is never designated again.
        record.key_agreement_key_id = id;
    }
    record.keri_cesr = stream;
    record.state = state;
    if params.label.is_some() {
        record.label = params.label.clone();
    }
    record.updated_at = vta_sdk::tt_time::now_rfc3339_offset();
    webs_store::put(deps.webs_ks, &record).await?;

    vta_audit::record_best_effort(
        deps.audit,
        "did.update.webs",
        &auth.did,
        Some(&record.did),
        "success",
        Some(channel),
        Some(&record.context_id),
    )
    .await;

    Ok(UpdateDidWebsResult {
        did: record.did.clone(),
        replaced,
        sequence_number: record.state.sn,
        version_id: version_id(&record.state),
        key_agreement_key_id: record.key_agreement_key_id.clone(),
    })
}

/// What a role-key rotation replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RotateRoleKeysResult {
    pub did: String,
    /// The roles whose key was replaced (`attestation`, `operational`,
    /// `messaging`).
    pub rotated: Vec<String>,
    pub attestation_key_id: String,
    pub operational_key_id: String,
    pub key_agreement_key_id: String,
    pub sequence_number: u64,
    pub version_id: String,
    /// The DID is this VTA's own identity: the keys it authenticates,
    /// attests and decrypts with have changed ids. A running VTA switches
    /// every component that holds them (the bridge's signer, the DIDComm
    /// profile, TSP, audit checkpoints) to the new ids in process
    /// (`own_key_switch`); a caller with no running VTA (offline) restarts it.
    pub own_identity: bool,
}

/// Replace the keys bound to `roles` of a key-role did:webs (VTI-KEY-072,
/// VTI-KEY-173): planned rotation of role keys, by a new key-role designation
/// anchored in the key event log (`Change::KeyRoles`). Roles not named keep
/// their key. The key event log's own keys are untouched — that is
/// [`rotate_did_webs_keys`].
///
/// A replaced attestation or operational key is retired (its record revoked:
/// it signs nothing more); a replaced messaging key stays held, to decrypt
/// what was already sent to it, and is never designated again. New keys are
/// minted on fresh paths: a role key is never one of another role, nor a key
/// of the log (VTI-KEY-071), and the messaging key is the X25519 image of an
/// Ed25519 key on its own path that is published nowhere (VTI-KEY-184).
///
/// Staged and its replaced keys taken out of force before it is published,
/// published before it is recorded (R2.1, VTI-KEY-125): the host's refusal,
/// with the host serving a stream without the event, withdraws it and leaves
/// the keys as they were; any other failure from the
/// publish on leaves the replaced keys refused and the event staged, for the
/// next write (or, for this VTA's own identity, the next boot) to commit.
///
/// # Errors
/// `NotFound`; `Conflict` (`deactivated`, `versionConflict`); `Validation`
/// for an identifier without key roles or an empty `roles`; the host's
/// refusal.
pub async fn rotate_did_webs_role_keys<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    roles: &[KeyRole],
    expected_version_id: Option<&str>,
    host: &H,
    channel: &str,
) -> Result<RotateRoleKeysResult, WebsError> {
    auth.require_admin()?;
    if roles.is_empty() {
        return Err(AppError::Validation("name at least one key role to rotate".into()).into());
    }
    let record = held(deps, auth, did).await?;
    crate::operations::key_authority::require(
        auth,
        Some(&record.context_id),
        Some(&record.did),
        crate::operations::key_authority::Change::Other,
        "a change to a DID's keys",
    )
    .await?;
    if record.deactivated {
        return Err(deactivated_error(did));
    }
    let (mut record, _) = complete_staged(deps, host, record).await?;
    if record.deactivated {
        return Err(deactivated_error(did));
    }
    check_expected(&record, expected_version_id)?;
    let (Some(attestation_id), Some(operational_id)) = (
        record.attestation_key_id.clone(),
        record.operational_key_id.clone(),
    ) else {
        return Err(AppError::Validation(format!(
            "{did} is not a key-role identity: it has no role keys to rotate"
        ))
        .into());
    };
    let fragment = |id: &str| -> Result<String, AppError> {
        id.split_once('#')
            .map(|(_, f)| f.to_string())
            .ok_or_else(|| AppError::Internal(format!("key id {id} has no fragment")))
    };
    let verification = |id: &str| -> Result<VerificationKey, AppError> {
        VerificationKey::from_cesr(&fragment(id)?)
            .map_err(|e| AppError::Internal(format!("role key {id}: {e}")))
    };
    let mut attestation = verification(&attestation_id)?;
    let mut operational = verification(&operational_id)?;
    let mut messaging = KeyAgreementKey::from_cesr(&fragment(&record.key_agreement_key_id)?)
        .map_err(|e| AppError::Internal(format!("messaging key: {e}")))?;

    let ctx = crate::contexts::get_context(deps.contexts_ks, &record.context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context not found: {}", record.context_id)))?;
    let label = record.label.clone().unwrap_or_else(|| record.did.clone());
    // (role, new key record id, path, key type, public multibase, label, seed)
    let mut minted: Vec<(KeyRole, String, String, KeyType, String, String, u32)> = Vec::new();
    for role in roles {
        if minted.iter().any(|m| m.0 == *role) {
            continue;
        }
        let (key, seed_id) = fresh_key(
            deps,
            &ctx.base_path,
            &format!("{label} {} key", role.name()),
        )
        .await?;
        match role {
            KeyRole::Attestation | KeyRole::Operational => {
                let vk = VerificationKey::Ed25519(ed25519_raw(&key.public_key)?);
                let cesr = vk
                    .to_cesr()
                    .map_err(|e| AppError::Internal(format!("encode a role key: {e}")))?;
                minted.push((
                    *role,
                    format!("{did}#{cesr}"),
                    key.path.clone(),
                    KeyType::Ed25519,
                    key.public_key.clone(),
                    key.label.clone(),
                    seed_id,
                ));
                if *role == KeyRole::Attestation {
                    attestation = vk;
                } else {
                    operational = vk;
                }
            }
            KeyRole::Messaging => {
                let ed = ed25519_raw(&key.public_key)?;
                let x = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed)
                    .map_err(|e| AppError::Internal(format!("X25519 image: {e}")))?;
                let ka = KeyAgreementKey::X25519(x);
                let cesr = ka
                    .to_cesr()
                    .map_err(|e| AppError::Internal(format!("{e}")))?;
                minted.push((
                    *role,
                    format!("{did}#{cesr}"),
                    key.path.clone(),
                    KeyType::X25519,
                    keys::encode_public_multibase(&KeyType::X25519, &x),
                    key.label.clone(),
                    seed_id,
                ));
                messaging = ka;
            }
            other => {
                return Err(AppError::Validation(format!(
                    "the `{}` role is not one a node's identity holds",
                    other.name()
                ))
                .into());
            }
        }
    }

    let designation = KeyRoles::new()
        .with_attestation(attestation)
        .with_operational(operational)
        .with_messaging(messaging);
    let signer = signer_for(deps, auth, &record, &record.signing_key_id, channel).await?;
    let updated = update_controlled(
        ControlledUpdate::new(
            record.did.clone(),
            artifacts(&record.keri_cesr),
            record.state.clone(),
            Change::KeyRoles(designation),
        ),
        &[&signer as &dyn KeySigner],
    )
    .map_err(|e| AppError::Internal(format!("designate new role keys for {did}: {e}")))?;
    drop(signer);
    let (artifacts, state) = updated.into_parts();

    // ── Stage, take the replaced keys out of force, publish, commit ───────
    // (R2.1, VTI-KEY-125, VTI-VTA-009.) The event is staged in the record
    // with everything its commit needs, and the `attestation` and
    // `operational` keys it replaces are held out of force by `retire_pending`
    // marks it owns — both before the publish. From the publish on, a failure
    // at any step (the bindings, a key record, a revocation, the record) leaves
    // the replaced keys refused at every door: the attest door, the signing
    // oracle and the internal loaders all read the mark
    // (`key_custody::key_out_of_force`), and so does the boot that would load
    // them from the held stream. The next write to the DID publishes the
    // staged event again and commits it (`complete_staged`); for this VTA's
    // own identity the next boot commits it before loading its keys
    // (`commit_own_staged_role_rotation`).
    let own_identity = deps.config.vta_did.as_deref() == Some(record.did.as_str());
    let rotated: Vec<String> = minted.iter().map(|m| m.0.name().to_string()).collect();
    let preview_id = format!(
        "{}{}#{}",
        crate::operations::dids::role_keys::WEBS_ROLE_ROTATION_PREFIX,
        record.did,
        version_id(&state)
    );
    let retired: Vec<String> = minted
        .iter()
        .filter_map(|(role, ..)| match role {
            KeyRole::Attestation => record.attestation_key_id.clone(),
            KeyRole::Operational => record.operational_key_id.clone(),
            _ => None,
        })
        .collect();
    // Every replaced key, the messaging key included: what this VTA's own
    // live secrets drop once the event may be out.
    let out_of_use: Vec<String> = minted
        .iter()
        .filter_map(|(role, ..)| match role {
            KeyRole::Attestation => record.attestation_key_id.clone(),
            KeyRole::Operational => record.operational_key_id.clone(),
            _ => Some(record.key_agreement_key_id.clone()),
        })
        .collect();
    // A messaging session authenticates and decrypts with the operational
    // and key-agreement keys; an attestation key's rotation alone ends none
    // (#3284 review, N1).
    let session_keys = minted
        .iter()
        .any(|(role, ..)| !matches!(role, KeyRole::Attestation));
    let successors = minted
        .into_iter()
        .map(
            |(role, key_id, derivation_path, key_type, public_key, label, seed_id)| StagedRoleKey {
                role: role.name().to_string(),
                key_id,
                derivation_path,
                key_type,
                public_key,
                label,
                seed_id,
            },
        )
        .collect();
    // The staged event's SAID: how a served stream is read for it.
    let staged_said = state.last_said.clone();
    // Asked once, here: a staged rotation is completed whatever its caller loses.
    crate::auth::standing::recheck(auth).await?;
    record.staged_roles = Some(StagedRoleRotation {
        preview_id: preview_id.clone(),
        keri_cesr: artifacts.keri_cesr.clone(),
        state,
        successors,
        retired: retired.clone(),
    });
    webs_store::put(deps.webs_ks, &record).await?;
    let retired_ids: Vec<&str> = retired.iter().map(String::as_str).collect();
    if let Err(e) = crate::operations::dids::role_keys::mark_keys_pending_retirement(
        deps.keys_ks,
        &preview_id,
        &record.did,
        &retired_ids,
        crate::clock::now_secs(),
    )
    .await
    {
        // Nothing published and nothing marked (the marks are one write):
        // the rotation is withdrawn.
        discard_staged_roles(deps, record).await;
        return Err(e.into());
    }

    match publish(host, &record, &artifacts.keri_cesr).await {
        Ok(()) => {}
        // The host refused the event. A refusal alone does not prove it never
        // took it: a publish that landed and lost its reply, answered again
        // by a redelivery, is refused too. So what the host serves decides
        // (VTI-KEY-125). Serving a stream without the event, the rotation
        // never happened: its stage goes and its marks lift — the replaced
        // keys are the identity's, in force again — as a did:webvh plan's do
        // when its host never took the entry (`dids::role_keys`,
        // *Conformance*). Serving the event, nothing served, or a read that
        // fails: unknown, so the stage and the marks stay (below).
        Err(e @ (WebsError::Refused(..) | WebsError::RefusedWith(..))) => {
            let served = host
                .served_stream(&record.mnemonic, record.domain.as_deref())
                .await;
            match served {
                Ok(Some(stream)) if !stream.contains(staged_said.as_str()) => {
                    discard_staged_roles(deps, record).await;
                }
                other => {
                    tracing::error!(
                        security_alert = true,
                        did = %record.did,
                        preview_id = %preview_id,
                        served = match &other {
                            Ok(Some(_)) => "the staged event",
                            Ok(None) => "nothing",
                            Err(_) => "unknown (the read failed)",
                        },
                        "the host refused a role-key rotation it may have taken; the rotation \
                         stays staged and its replaced keys stay refused until the next write \
                         commits it"
                    );
                    if own_identity {
                        drop_own_live_keys(deps, &record.did, &out_of_use, session_keys).await;
                    }
                }
            }
            return Err(e);
        }
        // Unreachable, timed out, an answer naming another identifier: the
        // host may serve the event. The replaced keys stay out of force and
        // the event staged; this VTA's own live secrets drop them as if it
        // had been taken. Availability is given up, never the rule.
        Err(e) => {
            if own_identity {
                drop_own_live_keys(deps, &record.did, &out_of_use, session_keys).await;
            }
            return Err(e);
        }
    }
    // Published: the replaced keys leave every holder at once. The running VTA
    // then switches to the keys the committed record lists, under their new
    // ids, in process (`own_key_switch`; VTI-KEY-125, VTI-KEY-150): never a
    // moment when a replaced key is live after the publish, and no restart.
    let switch_follows = own_identity
        && deps
            .identity_secrets
            .is_some_and(|h| h.live_keys().is_some());
    if own_identity && !out_of_use.is_empty() {
        drop_own_live_keys_then(deps, &record.did, &out_of_use, session_keys, switch_follows).await;
    }
    // With a switch following, the keys were taken out asking no session end:
    // the switch ends it, once, whichever way it goes (#3340 review, L2).
    // A commit that fails leaves no switch to do it, so it is ended here.
    let session_end_owed = switch_follows && !out_of_use.is_empty() && session_keys;
    let record = match commit_staged_roles(deps.keys_ks, deps.webs_ks, record).await {
        Ok(record) => record,
        Err(e) => {
            if session_end_owed && let Some(holders) = deps.identity_secrets {
                crate::operations::own_identity::end_own_sessions(holders).await;
            }
            return Err(e);
        }
    };
    if switch_follows && let Some(holders) = deps.identity_secrets {
        // A failure is alerted, takes out every key the document does not
        // list, and leaves the switch owed (`own_key_switch`): the rotation
        // itself is published and committed, so it is answered as done.
        let _ = crate::operations::own_key_switch::switch_after_replace(
            &record.did,
            &crate::operations::own_key_switch::OwnKeyStores {
                keys_ks: deps.keys_ks,
                contexts_ks: deps.contexts_ks,
                webvh_ks: Some(deps.webvh_ks),
                webs_ks: Some(deps.webs_ks),
                engine: deps.key_engine,
                audit: deps.audit,
            },
            holders,
            channel,
            session_end_owed,
        )
        .await;
    }

    vta_audit::record_best_effort(
        deps.audit,
        "did.rotate_roles.webs",
        &auth.did,
        Some(did),
        "success",
        Some(channel),
        Some(&record.context_id),
    )
    .await;

    Ok(RotateRoleKeysResult {
        did: record.did.clone(),
        rotated,
        attestation_key_id: record.attestation_key_id.clone().unwrap_or_default(),
        operational_key_id: record.operational_key_id.clone().unwrap_or_default(),
        key_agreement_key_id: record.key_agreement_key_id.clone(),
        sequence_number: record.state.sn,
        version_id: version_id(&record.state),
        own_identity,
    })
}

/// Take the keys a rotation of this VTA's own identity replaced out of every
/// holder of its live secrets. Its signers hold the keys boot loaded: the
/// shared resolver (reply proofs, the bridge's document signer, the audit
/// checkpoint) and the live messaging session's own copy (DIDComm authcrypt,
/// TSP sealing and signing). A retired key is used for nothing (VTI-KEY-125),
/// and a retiring messaging key encrypts nothing (VTI-KEY-122), so every
/// replaced key leaves every holder once the event may be out, before any
/// record is written, so no failed write returns with it still live. Until
/// the restart loads the new keys under their new ids, the VTA signs,
/// encrypts and decrypts nothing as itself with them — a reply it cannot sign
/// names itself as such, a checkpoint is skipped, a DIDComm or TSP send fails
/// — rather than use a retired key. The replaced messaging key so also
/// decrypts nothing more sent to it: availability given up, not a rule.
async fn drop_own_live_keys(
    deps: &WebsDeps<'_>,
    did: &str,
    out_of_use: &[String],
    session_keys: bool,
) {
    drop_own_live_keys_then(deps, did, out_of_use, session_keys, false).await
}

/// [`drop_own_live_keys`]; `switch_follows` when the rotation is published
/// and the running VTA switches to the new keys in process once it is
/// committed (`own_key_switch`), so no restart is asked for.
async fn drop_own_live_keys_then(
    deps: &WebsDeps<'_>,
    did: &str,
    out_of_use: &[String],
    session_keys: bool,
    switch_follows: bool,
) {
    if switch_follows && let Some(holders) = deps.identity_secrets {
        // No session end asked here: the switch that follows ends it once
        // (#3340 review, L2).
        crate::operations::own_identity::replace_own_secrets(holders, out_of_use, &[], false).await;
        tracing::warn!(
            security_alert = true,
            did = %did,
            retired = ?out_of_use,
            "this VTA's own role keys were rotated and published; the replaced keys were taken \
             out of its live secrets, and it switches to the new keys once the rotation commits"
        );
        return;
    }
    let swapped = match deps.identity_secrets {
        // Under the lock a connect holds from its copy of the secrets to
        // installing its session (`own_identity::OWN_SECRETS_LOCK`): a connect
        // in progress is waited for, and its session is then among the
        // holders. Read twice regardless, and `connect_once` drops after
        // installing any key the shared resolver lost: belts.
        Some(holders) => Some(
            crate::operations::own_identity::replace_own_secrets(
                holders,
                out_of_use,
                &[],
                session_keys,
            )
            .await,
        ),
        None => None,
    };
    match swapped {
        Some(true) => tracing::error!(
            security_alert = true,
            did = %did,
            retired = ?out_of_use,
            "restart required: this VTA's own role keys were rotated; the replaced keys were \
             taken out of its live secrets, and its messaging session, which a replaced key \
             authenticated, was ended: it signs, encrypts and connects as itself with nothing \
             until the restart loads the new keys"
        ),
        Some(false) => tracing::error!(
            security_alert = true,
            did = %did,
            retired = ?out_of_use,
            "restart required: this VTA's own role keys were rotated; the replaced keys were \
             taken out of its live secrets, and it signs as itself with nothing in their \
             roles until the restart loads the new keys"
        ),
        None => tracing::error!(
            security_alert = true,
            did = %did,
            retired = ?out_of_use,
            "restart required: this VTA's own role keys were rotated on a path that holds no \
             live secrets; restart the VTA now, so the replaced keys leave its live secrets \
             and its messaging session"
        ),
    }
}

/// Withdraw a staged role-key rotation the host never took: the stage goes
/// first, then its marks, so a failure part way leaves the replaced keys
/// refused (a stage without marks would only be published again by the next
/// write). Logged, never answered: the caller is already answering the
/// failure that withdrew it.
async fn discard_staged_roles(deps: &WebsDeps<'_>, mut record: WebsDidRecord) {
    let Some(staged) = record.staged_roles.take() else {
        return;
    };
    if let Err(e) = webs_store::put(deps.webs_ks, &record).await {
        tracing::error!(
            security_alert = true,
            did = %record.did,
            error = %e,
            "a role-key rotation the host did not take could not be withdrawn; it stays staged, \
             its replaced keys stay refused, and the next write to the DID publishes it again"
        );
        return;
    }
    if let Err(e) = crate::operations::dids::role_keys::clear_pending_retirements(
        deps.keys_ks,
        &staged.preview_id,
    )
    .await
    {
        tracing::error!(
            security_alert = true,
            did = %record.did,
            preview_id = %staged.preview_id,
            error = %e,
            "a role-key rotation the host did not take was withdrawn, but the marks holding \
             its replaced keys out of force could not be lifted; those keys stay refused until \
             an operator lifts them (vta key-roles marks lift)"
        );
    }
}

/// Commit a staged role-key rotation whose event the host has (or, at the own
/// identity's boot, is about to be given): bind the successors to their roles
/// before their records exist (VTI-VTA-009), record them, revoke the replaced
/// keys with their marks in one write each, then write the record without
/// the stage.
///
/// Each step is idempotent, so a commit cut short is finished by running it
/// again, and the stage, which says the rotation is not committed, goes last.
/// A replaced key stays out of force throughout: its mark until it is
/// revoked.
async fn commit_staged_roles(
    keys_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
    record: WebsDidRecord,
) -> Result<WebsDidRecord, WebsError> {
    let Some(staged) = record.staged_roles.clone() else {
        return Ok(record);
    };
    #[cfg(test)]
    if crate::operations::key_custody::test_hooks::should_fail("webs-role-commit", &record.did) {
        return Err(
            AppError::Internal("injected: the commit fails after the publish".into()).into(),
        );
    }
    let mut next = record;
    next.keri_cesr = staged.keri_cesr.clone();
    next.state = staged.state.clone();
    let mut role_successors = Vec::new();
    for key in &staged.successors {
        match key.role.as_str() {
            "attestation" => next.attestation_key_id = Some(key.key_id.clone()),
            "operational" => next.operational_key_id = Some(key.key_id.clone()),
            "messaging" => {
                // The replaced messaging key stays held, for what was sent
                // to it — except by this VTA's own live session.
                next.key_agreement_key_id = key.key_id.clone();
                continue;
            }
            other => {
                return Err(AppError::Internal(format!(
                    "a staged role-key rotation of {} names the role `{other}`",
                    next.did
                ))
                .into());
            }
        }
        role_successors.push((key.key_id.clone(), key.public_key.clone()));
    }
    // The successors bound before their records exist, as at mint: checked
    // against the document the new stream derives, so a failure here leaves
    // no successor record and none is ever held unbound.
    super::bindings::bind_minted_role_keys(keys_ks, &next, &role_successors).await?;
    for key in &staged.successors {
        // Recorded once: a record already there (a commit cut short) is kept
        // as it stands, a revocation of it included (VTI-KEY-125).
        if keys_ks.get_raw(store_key(&key.key_id)).await?.is_some() {
            continue;
        }
        keys::save_key_record(
            keys_ks,
            &key.key_id,
            &key.derivation_path,
            key.key_type.clone(),
            &key.public_key,
            &key.label,
            Some(&next.context_id),
            Some(key.seed_id),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    }
    for old in &staged.retired {
        // The mark released and the record revoked in one write.
        if crate::operations::dids::role_keys::resolve_mark(keys_ks, old, &staged.preview_id, true)
            .await?
        {
            continue;
        }
        // The mark is gone (an operator lifted it) or another claim changed
        // it: the event replaced the key all the same, so it is revoked.
        revoke_replaced(keys_ks, &next, old, crate::clock::now()).await?;
    }
    next.staged_roles = None;
    next.updated_at = vta_sdk::tt_time::now_rfc3339_offset();
    webs_store::put(webs_ks, &next).await?;
    Ok(next)
}

/// At boot, before this VTA loads its own keys: commit a role-key rotation of
/// its own did:webs left staged (VTI-KEY-125). Its replaced keys are out of
/// force already (their marks), so the boot would otherwise load the held
/// stream's keys and find them refused. The host is not reachable this early,
/// so the commit is local and the identity is marked unpublished: the first
/// boot's publish (`publish_own_identity`, before messaging starts) gives the
/// host the committed stream, which a host that already took the event
/// serves already. A replaced key is never brought back either way.
///
/// `true` when a rotation was committed.
///
/// # Errors
/// A store failure, or a staged rotation whose successors cannot be bound.
pub async fn commit_own_staged_role_rotation(
    keys_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
    own_did: Option<&str>,
) -> Result<bool, WebsError> {
    let Some(did) = own_did.filter(|d| d.starts_with("did:webs:")) else {
        return Ok(false);
    };
    let Some(mut record) = webs_store::get(webs_ks, did)
        .await?
        .filter(|r| r.staged_roles.is_some())
    else {
        return Ok(false);
    };
    // Unpublished in the same write that commits (the stage's removal), so a
    // boot cut short between the two never leaves a committed stream the
    // host is not asked to take.
    record.published = false;
    commit_staged_roles(keys_ks, webs_ks, record).await?;
    OWN_ROTATION_REPUBLISH.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(true)
}

/// Set when this process committed its own identity's staged role-key
/// rotation at boot ([`commit_own_staged_role_rotation`]): its first-boot
/// publish is then a republish of a registered identity, not a
/// self-registration, and a failure is reported as such.
static OWN_ROTATION_REPUBLISH: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether this boot's publish of the VTA's own did:webs republishes a role-key
/// rotation it committed ([`commit_own_staged_role_rotation`]).
pub fn own_rotation_republish() -> bool {
    OWN_ROTATION_REPUBLISH.load(std::sync::atomic::Ordering::SeqCst)
}

/// End `did`: a rotation committing to no next keys, then the slot removed
/// (`vta/webs/dids/delete/0.1`). The record is kept, deactivated, with the
/// final stream. Deleting a deactivated DID retries the slot's removal.
///
/// # Errors
/// `NotFound`, `Conflict` (`versionConflict`), or the host's refusal of the
/// deactivation, which leaves the DID live. A failed slot removal is not an
/// error: it is reported in the result.
pub async fn delete_did_webs<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    expected_version_id: Option<&str>,
    host: &H,
    channel: &str,
) -> Result<DeleteDidWebsResult, WebsError> {
    // As `webvh/dids/delete`: an admin of the DID's context.
    auth.require_admin()?;
    // Deactivating this VTA's own identity would leave it with no DID a peer
    // can resolve and no key to recover with: a node's identity is retired by
    // re-identifying it, never by a delete addressed to it.
    if deps.config.vta_did.as_deref() == Some(did) {
        return Err(WebsError::App(AppError::Forbidden(format!(
            "`{did}` is this VTA's own DID; it cannot be deleted while it is. Set up the VTA \
             under another DID first (`vta setup`), then delete this one"
        ))));
    }
    let record = held(deps, auth, did).await?;
    crate::operations::key_authority::require(
        auth,
        Some(&record.context_id),
        Some(&record.did),
        crate::operations::key_authority::Change::Other,
        "a DID deletion",
    )
    .await?;
    // As `webvh/dids/delete`: a DID that is an access-control subject is ended
    // only by one who could write its entry. After the scope check above, so a
    // refusal says nothing of a DID the caller cannot reach.
    crate::operations::subject_authority::require_authority_over_did(
        deps.subjects(),
        deps.audit,
        auth,
        did,
        "a DID deletion",
        channel,
    )
    .await?;
    // On record before it is deactivated, which its host is told and nothing takes
    // back.
    let context_id = record.context_id.clone();
    let removal = vta_audit::Removal {
        sink: deps.audit,
        action: "did.delete.webs",
        actor: &auth.did,
        resource: did,
        channel,
        context_id: Some(&context_id),
        detail: None,
    };
    removal.requested().await?;
    let result = Box::pin(end_did(
        deps,
        auth,
        record,
        expected_version_id,
        host,
        channel,
    ))
    .await;
    removal.ended(result.is_ok()).await;
    result
}

/// End the DID of `record`, which [`delete_did_webs`] found the caller may end
/// and put on record.
async fn end_did<H: WebsHost>(
    deps: &WebsDeps<'_>,
    auth: &AuthClaims,
    record: WebsDidRecord,
    expected_version_id: Option<&str>,
    host: &H,
    channel: &str,
) -> Result<DeleteDidWebsResult, WebsError> {
    let newly_deactivated = !record.deactivated;
    let mut record = if record.deactivated {
        // What is left is its slot, on the host that was looked up.
        crate::auth::standing::recheck(auth).await?;
        record
    } else {
        let (record, _) = complete_staged(deps, host, record).await?;
        if record.deactivated {
            // The staged rotation completed was itself the deactivation. The host
            // was sent it; its slot is left.
            crate::auth::standing::recheck(auth).await?;
            record
        } else {
            check_expected(&record, expected_version_id)?;
            rotate_to(deps, auth, host, record, channel, true).await?.0
        }
    };

    let mut host_cleanup_error = None;
    if !record.slot_removed {
        match host
            .delete(&record.mnemonic, record.domain.as_deref())
            .await
        {
            Ok(()) => {
                record.slot_removed = true;
                record.updated_at = vta_sdk::tt_time::now_rfc3339_offset();
                webs_store::put(deps.webs_ks, &record).await?;
            }
            Err(e) => host_cleanup_error = Some(e.to_string()),
        }
    }

    Ok(DeleteDidWebsResult {
        did: record.did.clone(),
        deactivated: true,
        newly_deactivated,
        version_id: version_id(&record.state),
        slot_removed: record.slot_removed,
        host_cleanup_error,
    })
}
