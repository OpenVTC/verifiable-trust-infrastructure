//! The key-role log append: how a change to an existing key-role identity
//! becomes the next entry of its did:webvh log (key-roles plan, step 8b;
//! CONVENTIONS §5.3, §6.1; webvh method profile §2).
//!
//! Every change `vta/dids/update`, `keys/add` and `upgrade` make to a
//! key-role identity under did:webvh is one log entry, and under pre-rotation
//! every entry moves the update authority: it **reveals** the update key the
//! previous entry committed (`nextKeyHashes`), is **signed** by it, and
//! **commits** a fresh routine successor (VTI-KEY-116, VTI-KEY-124). This
//! module is that shared step, so each task decides only what its entry
//! changes:
//!
//! - [`read_head`] reads the identity's verified log and its head;
//! - [`committed_update_key`] finds the key the head committed, among the
//!   identity's own `update` keys (its custodian records), never by a path or
//!   key id a caller named;
//! - [`mint_successor`] mints the successor fresh, at preview time, as a
//!   pending key of the change's plan, through `key_custody::mint_role_key`
//!   (which requires the caller to act in the identity's context, and audits a
//!   refusal);
//! - [`apply`] signs, publishes and commits the entry for a claimed plan.
//!
//! # Signing
//!
//! The entry is signed through the signing chokepoint
//! (`operations::keys::sign_history_entry`): the key is held to its role as
//! `KeyUse::HistoryEntry` of this identity (`key_custody::require_key_use`,
//! VTI-KEY-113), so only an `update` key bound to the identity signs, and a
//! refusal is audited with `security_alert`; the signature is made by key
//! custody's record key, which signs with `vta-signing`, and recorded before it
//! leaves (VTI-VTA-006, VTI-KEY-115). `didwebvh-rs` builds the
//! `eddsa-jcs-2022` proof around it: a did:webvh log proof and its update keys
//! stay Ed25519 (method profile §2).
//!
//! The entry is signed at **apply** time, once the plan's bound step-up is
//! approved — never at preview, unlike a creation's first entry, whose DID is
//! derived from it. Nothing signed by the identity's update authority exists
//! before a human approved the plan (VTI-KEY-180). What the approval binds is
//! still exact: the resulting document, the key revealed and the successor
//! committed are all fixed by the plan; only the entry's `versionTime`, and so
//! its `versionId`, are set when it is signed.
//!
//! # Crash safety (R2.1)
//!
//! The remote effect comes first: nothing is committed locally before the
//! entry is durable where it is published, and the plan is the idempotency
//! anchor. Each step, and what a process that dies right after it leaves:
//!
//! 1. **Preview**: the successor is minted (a fresh path allocated — nothing
//!    else) and the plan stored. Dies before the plan is stored: a path is
//!    spent, nothing references it. After: the plan lapses and the sweep
//!    destroys the successor, or it is applied.
//! 2. **Claim** (`Applying`). Dies here: the plan is never reaped while
//!    `Applying`, and the same request resumes it after
//!    [`super::key_roles::APPLY_LEASE_SECS`].
//! 3. **Sign**, then hold the signed entry in the plan ([`PlanStore::set_prepared`])
//!    **before** publishing. Dies before it is held: nothing was published; a
//!    resume signs again. After: a resume publishes this same entry, never a
//!    second one.
//! 4. **Publish** the log with the entry to the hosting service. A refusal is
//!    not taken at its word: the host's head is read back (`did/info`). Serving
//!    the entry, the apply goes on; serving the base version, nothing landed and
//!    the plan is released (its approval kept); anything else — the host
//!    unreachable — is ambiguous, and the plan stays `Applying` for the same
//!    request to resume. Republishing is idempotent: the host accepts the same
//!    full log again.
//! 5. **Commit locally**: the log, the record, the published-version marker,
//!    the key handles. Each is idempotent, and a resume finds the local head
//!    already at the entry and goes on.
//! 6. **Activate and complete**: the successor's key record and custodian
//!    record (`KeyPurpose::DidUpdate`) in one batch, then the plan is spent.
//!    Dies between the two: the plan is still claimed and a resume recognises
//!    its own records.
//!
//! Until a claimed plan is completed, every other change to the identity is
//! refused — at preview and again at apply, under the identity's update lock —
//! because the claimed plan may already have published an entry revealing the
//! very key the other change would reveal: two entries at one version are a
//! fork resolvers cannot reconcile (CONVENTIONS §6.4, "a pending plan holds the
//! role").
//!
//! A self-published identity (`selfPublish`) has no hosting service: the
//! caller publishes the returned entry, and until it does resolvers see the
//! previous version. The local log is then the record, committed as a hosted
//! one would be after its publish.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use chrono::Utc;
use didwebvh_rs::Multibase;
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::update::{UpdateDIDConfig, update_did};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vta_key_roles::plan::{Plan, PlanSubject};
use vta_key_roles::role_keys::{KeySlot, PendingKey, PendingMaterial, RoleKeyRequest};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::{KeyRecord, KeyStatus, KeyType as SdkKeyType};
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};
use vta_sdk::webvh::WebvhDidRecord;

use super::concurrency::DID_UPDATE_LOCKS;
use super::update::state_from_jsonl_pub;
use super::webvh_keys;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{ClaimedPlan, PlanStore};
use crate::operations::dids::role_keys::{
    ActivateError, MintError, activate_and_complete, bindings_for, mint_pending,
};
use crate::store::KeyspaceHandle;
use crate::webvh_store;
use vta_support::version_time::next_version_time;

/// What the log append needs from the running service.
pub struct AppendDeps<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub imported_ks: &'a KeyspaceHandle,
    pub internal_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    pub acl_ks: &'a KeyspaceHandle,
    pub webvh_ks: &'a KeyspaceHandle,
    pub plans_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub key_engine: &'a crate::keys::engine::KeyEngine,
    pub config: &'a crate::config::AppConfig,
    pub did_resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
    pub didcomm_bridge: &'a std::sync::Arc<crate::didcomm_bridge::DIDCommBridge>,
    #[cfg(feature = "tsp")]
    pub tsp: Option<crate::operations::outbound::TspSender>,
}

impl<'a> AppendDeps<'a> {
    /// Borrow from an [`AppState`](crate::server::AppState); `config` (the
    /// read-guard snapshot) and the unwrapped `did_resolver` are threaded
    /// separately, as for [`super::CreateDidWebvhDeps`].
    pub fn from_app_state(
        s: &'a crate::server::AppState,
        config: &'a crate::config::AppConfig,
        did_resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
    ) -> Self {
        Self {
            keys_ks: &s.keys_ks,
            imported_ks: &s.imported_ks,
            internal_ks: &s.internal_ks,
            contexts_ks: &s.contexts_ks,
            acl_ks: &s.acl_ks,
            webvh_ks: &s.webvh_ks,
            plans_ks: &s.dids_plans_ks,
            audit: &s.audit_sink,
            key_engine: &s.key_engine,
            config,
            did_resolver,
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            didcomm_bridge: &s.didcomm_bridge,
            #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
            didcomm_bridge: crate::didcomm_bridge::DIDCommBridge::placeholder_ref(),
            #[cfg(feature = "tsp")]
            tsp: crate::operations::outbound::TspSender::from_app_state(s),
        }
    }
}

/// An identity's log as it stands: its record, the verified log and the head.
#[derive(Debug, Clone)]
pub struct IdentityHead {
    /// The identity's record; `record.did` is its did:webvh DID, the one its
    /// custodian records name.
    pub record: WebvhDidRecord,
    /// The stored log, every entry, as JSONL.
    pub log: String,
    /// The head's `versionId`.
    pub version_id: String,
    /// The head's document.
    pub document: Value,
    /// The head's `nextKeyHashes` in force: the commitment the next entry's
    /// update key must hash into.
    pub next_key_hashes: Vec<String>,
    /// The head's `watchers` in force.
    pub watchers: Option<Vec<String>>,
    /// The head's `ttl` in force.
    pub ttl: Option<u32>,
}

/// Read `log_did`'s record and verified log. `None` when this VTA holds no
/// record of it.
pub async fn read_head(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
) -> Result<Option<IdentityHead>, AppError> {
    let Some(record) = webvh_store::get_did(webvh_ks, log_did).await? else {
        return Ok(None);
    };
    let log = webvh_store::get_did_log(webvh_ks, log_did)
        .await?
        .ok_or_else(|| AppError::Internal(format!("the log of {log_did} is missing")))?;
    let state = state_from_jsonl_pub(&log)
        .map_err(|e| AppError::Internal(format!("read the log of {log_did}: {e}")))?;
    let head = state
        .log_entries()
        .last()
        .ok_or_else(|| AppError::Internal(format!("the log of {log_did} has no entry")))?;
    let params = &head.validated_parameters;
    Ok(Some(IdentityHead {
        version_id: head.get_version_id().to_string(),
        document: head.log_entry.get_state().clone(),
        next_key_hashes: params
            .next_key_hashes
            .as_ref()
            .map(|h| h.iter().map(|m| m.as_str().to_string()).collect())
            .unwrap_or_default(),
        watchers: params.watchers.as_deref().cloned(),
        ttl: params.ttl,
        record,
        log,
    }))
}

/// What an entry changes besides the update authority, which every entry
/// moves. `None` leaves a member as the head has it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryChange {
    /// The whole new document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
    /// The new `watchers`; empty removes every watcher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchers: Option<Vec<String>>,
    /// The new `ttl`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
}

impl EntryChange {
    /// Whether the entry would change nothing but the update authority.
    pub fn is_noop(&self, head: &IdentityHead) -> bool {
        self.document.as_ref().is_none_or(|d| *d == head.document)
            && self
                .watchers
                .as_ref()
                .is_none_or(|w| Some(w) == head.watchers.as_ref())
            && self.ttl.is_none_or(|t| Some(t) == head.ttl)
    }

    /// The document the entry would publish.
    pub fn resulting_document(&self, head: &IdentityHead) -> Value {
        self.document
            .clone()
            .unwrap_or_else(|| head.document.clone())
    }
}

/// The update key `head` committed — the one the next entry reveals and is
/// signed by — as this VTA holds it: an active Ed25519 key bound to the
/// identity's `update` role whose hash is in the head's `nextKeyHashes`.
///
/// Found among the identity's own custodian records, never by a path or key
/// id a caller named (FTL-29904). None found is refused, not guessed: either
/// the identity is not this VTA's to change, or an earlier change that
/// committed it was interrupted before its records were written, and resuming
/// that change is what brings the key back.
pub async fn committed_update_key(
    keys_ks: &KeyspaceHandle,
    head: &IdentityHead,
) -> Result<KeyRecord, AppError> {
    let did = &head.record.did;
    for (binding, record) in bindings_for(keys_ks, did).await? {
        let Some(record) = record else { continue };
        if binding.role != IdentityKeyRole::Update.to_string()
            || record.status != KeyStatus::Active
            || record.key_type != SdkKeyType::Ed25519
        {
            continue;
        }
        let hash = Secret::base58_hash_string(&record.public_key)
            .map_err(|e| AppError::Internal(format!("hash an update key: {e}")))?;
        if head.next_key_hashes.contains(&hash) {
            return Ok(record);
        }
    }
    Err(AppError::Conflict(format!(
        "this VTA holds no record of the update key {did} committed at {}; an earlier change \
         to it may have been interrupted — resend that change to finish it",
        head.version_id
    )))
}

/// Mint the routine successor the entry commits (VTI-KEY-116): an Ed25519
/// `update` key, derived at a fresh path under the identity's context at
/// level 2, held pending in the change's plan. Through
/// `key_custody::mint_role_key`, which refuses — audited, `security_alert` —
/// a caller that cannot act in the context.
pub async fn mint_successor(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
    level: KeyAssuranceLevel,
) -> Result<PendingKey, MintError> {
    let mut minted = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        context_id,
        level,
        &[RoleKeyRequest {
            role: IdentityKeyRole::Update,
            // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
            key_type: KeyType::Ed25519,
            slot: KeySlot::Successor,
        }],
    )
    .await?;
    minted
        .pop()
        .ok_or_else(|| AppError::Internal("no successor was minted".into()).into())
}

/// `base58btc(sha256(multibase))`: the commitment webvh writes for a key.
pub fn commitment_of(public_key_multibase: &str) -> Result<String, AppError> {
    Secret::base58_hash_string(public_key_multibase)
        .map_err(|e| AppError::Internal(format!("hash an update key: {e}")))
}

/// The entry a claimed plan publishes, held in the plan before it is
/// published ([`crate::operations::dids::plans::PlanStore::set_prepared`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreparedEntry {
    /// The identity's did:webvh DID.
    pub did: String,
    /// The version the entry follows.
    pub base_version_id: String,
    /// The entry's own `versionId`.
    pub version_id: String,
    /// The entry, one JSON line.
    pub log_entry: String,
    /// The public key (multibase) of the update key it reveals and is signed
    /// by — public, as the entry itself publishes it.
    pub revealed_multibase: String,
    /// The successor's commitment.
    pub successor_commitment: String,
}

/// What an applied entry left.
#[derive(Debug, Clone)]
pub struct Appended {
    pub entry: PreparedEntry,
    /// No hosting service holds the identity: the caller publishes
    /// [`PreparedEntry::log_entry`].
    pub self_publish: bool,
}

/// Why [`apply`] did not append.
#[derive(Debug)]
#[non_exhaustive]
pub enum AppendError {
    /// The identity moved past the plan's base version before the entry was
    /// published; the plan was released (`vta/dids:previewStale`).
    VersionMovedPast,
    /// Another change to the identity is claimed and unfinished; this plan was
    /// released and may be applied once that one is.
    OtherChangeInFlight(String),
    /// The publish failed and the host could not say whether the entry
    /// landed. The plan stays claimed: the same request resumes it after the
    /// apply lease.
    PublishUnconfirmed(AppError),
    /// Anything else. A failure before the publish released the plan; one
    /// after it left the plan claimed for a resume.
    App(AppError),
}

impl From<AppError> for AppendError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A did:webvh log-proof signer over a key the VTA holds, through the signing
/// chokepoint ([`crate::operations::keys::sign_history_entry`]). Only the
/// signature leaves it.
struct HistoryEntrySigner<'a> {
    deps: &'a AppendDeps<'a>,
    auth: &'a AuthClaims,
    key_id: String,
    did: String,
    /// `did:key:<mb>#<mb>`: didwebvh-rs names the proof's verification method
    /// by the update key's own did:key.
    verification_method: String,
    detail: String,
    channel: &'a str,
}

#[async_trait::async_trait]
impl affinidi_data_integrity::signer::Signer for HistoryEntrySigner<'_> {
    fn key_type(&self) -> affinidi_secrets_resolver::secrets::KeyType {
        affinidi_secrets_resolver::secrets::KeyType::Ed25519
    }

    fn verification_method(&self) -> &str {
        &self.verification_method
    }

    async fn sign(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, affinidi_data_integrity::DataIntegrityError> {
        crate::operations::keys::sign_history_entry(
            self.deps.keys_ks,
            self.deps.imported_ks,
            self.deps.internal_ks,
            self.deps.contexts_ks,
            self.deps.acl_ks,
            self.deps.key_engine,
            self.deps.audit,
            self.auth,
            &self.key_id,
            &self.did,
            data,
            &self.detail,
            self.channel,
        )
        .await
        .map_err(affinidi_data_integrity::DataIntegrityError::signing)
    }
}

/// Sign the entry `change` makes on `head`, revealing `committed` and
/// committing `successor`, as `auth`.
async fn sign_entry(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    head: &IdentityHead,
    change: &EntryChange,
    committed: &KeyRecord,
    successor: &PendingKey,
    preview_id: &str,
    channel: &str,
) -> Result<PreparedEntry, AppError> {
    let did = head.record.did.clone();
    // The gate, before anything is built: an update key of this identity, and
    // nothing else, signs its history (VTI-KEY-113). The chokepoint checks it
    // again as it signs.
    crate::operations::key_custody::require_key_use(
        deps.keys_ks,
        deps.audit,
        &auth.did,
        &committed.key_id,
        vta_key_roles::key_use::KeyUse::HistoryEntry { did: &did },
        channel,
    )
    .await?;

    let state = state_from_jsonl_pub(&head.log)
        .map_err(|e| AppError::Internal(format!("read the log of {did}: {e}")))?;
    let prior_time = state
        .log_entries()
        .last()
        .map(|e| e.log_entry.get_version_time())
        .ok_or_else(|| AppError::Internal(format!("the log of {did} has no entry")))?;
    let successor_commitment = commitment_of(&successor.public_key_multibase)?;
    let revealed = committed.public_key.clone();
    let signer = HistoryEntrySigner {
        deps,
        auth,
        key_id: committed.key_id.clone(),
        did: did.clone(),
        verification_method: format!("did:key:{revealed}#{revealed}"),
        detail: format!(
            "historyEntry did={did} base={} previewId={preview_id}",
            head.version_id
        ),
        channel,
    };
    let mut builder = UpdateDIDConfig::<HistoryEntrySigner<'_>, Secret>::builder_generic()
        .state(state)
        .signing_key(signer)
        // Strictly after the head (`next_version_time`): an entry no later
        // than its predecessor is one no resolver accepts.
        .version_time(next_version_time(Some(prior_time)).await)
        // The reveal: under pre-rotation the entry's own update keys must
        // hash into the head's commitment, and it is signed by them.
        .update_keys(vec![Multibase::from(revealed.clone())])
        .next_key_hashes(vec![Multibase::from(successor_commitment.clone())]);
    if let Some(doc) = &change.document {
        builder = builder.document(doc.clone());
    }
    if let Some(w) = &change.watchers {
        builder = builder.watchers(w.clone());
    }
    if let Some(t) = change.ttl {
        builder = builder.ttl(t);
    }
    let config = builder
        .build()
        .map_err(|e| AppError::Internal(format!("build the log entry: {e}")))?;
    let result = update_did(config)
        .await
        .map_err(|e| AppError::Validation(format!("did:webvh refused the entry for {did}: {e}")))?;
    let entry = result.log_entry();
    let version_id = entry
        .get_version_id_fields()
        .map(|(n, h)| format!("{n}-{h}"))
        .map_err(|e| AppError::Internal(format!("read the new version id: {e}")))?;
    let log_entry = serde_json::to_string(entry).map_err(AppError::from)?;
    // What a resolver would do with it, before anything leaves: the whole
    // log, with the entry, verifies.
    state_from_jsonl_pub(&format!("{}{log_entry}\n", with_newline(&head.log))).map_err(|e| {
        AppError::Internal(format!(
            "the signed entry does not verify on {did}'s log: {e}"
        ))
    })?;
    Ok(PreparedEntry {
        did,
        base_version_id: head.version_id.clone(),
        version_id,
        log_entry,
        revealed_multibase: revealed,
        successor_commitment,
    })
}

fn with_newline(log: &str) -> String {
    let mut s = log.trim_end().to_string();
    s.push('\n');
    s
}

/// The plan's successor key.
pub fn successor_of(plan: &Plan) -> Result<&PendingKey, AppError> {
    plan.pending_keys
        .iter()
        .find(|k| k.role == IdentityKeyRole::Update.to_string() && k.slot == KeySlot::Successor)
        .ok_or_else(|| AppError::Internal("the plan holds no update successor".into()))
}

/// Refuse while another plan for `did` is claimed and unfinished, other than
/// `own` (see the module docs).
pub async fn refuse_in_flight(
    plans: &PlanStore<'_>,
    did: &str,
    own: Option<&str>,
) -> Result<(), String> {
    let subject = PlanSubject::Identity {
        did: did.to_string(),
    };
    match plans.applying_for(&subject).await {
        Ok(found) => match found
            .into_iter()
            .find(|p| Some(p.preview_id.as_str()) != own)
        {
            Some(p) => Err(format!(
                "another change to {did} (preview {}, by {}) is being applied and has not \
                 finished; it must be resumed — by sending that same request again — before \
                 {did} can change again",
                p.preview_id, p.caller
            )),
            None => Ok(()),
        },
        Err(e) => Err(format!("read the plans of {did}: {e}")),
    }
}

/// Apply a claimed plan's entry: sign it (unless an interrupted apply already
/// did), publish it, commit it, and spend the plan. See the module docs for
/// the order and what each step leaves if the process dies after it.
pub async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    claimed: ClaimedPlan,
    change: &EntryChange,
    channel: &str,
) -> Result<Appended, AppendError> {
    let plans = PlanStore::new(deps.plans_ks);
    let plan = claimed.plan().clone();
    let PlanSubject::Identity { did } = &plan.subject else {
        plans.release(claimed).await?;
        return Err(AppError::Internal("a creation plan given to the log append".into()).into());
    };
    let base = plan.base_version_id.clone().unwrap_or_default();

    // One append at a time per identity, through publish and commit: the
    // level-1 update paths take the same lock.
    let _guard = DID_UPDATE_LOCKS.acquire(did).await;

    if let Err(why) = refuse_in_flight(&plans, did, Some(&plan.preview_id)).await {
        plans.release(claimed).await?;
        return Err(AppendError::OtherChangeInFlight(why));
    }
    let Some(head) = read_head(deps.webvh_ks, did).await? else {
        plans.release(claimed).await?;
        return Err(AppError::NotFound(format!("{did} is no longer held here")).into());
    };

    let prepared: Option<PreparedEntry> = match plan.prepared.clone() {
        None => None,
        Some(v) => Some(serde_json::from_value(v).map_err(|e| {
            AppError::Internal(format!("the plan's prepared entry cannot be read: {e}"))
        })?),
    };
    let (claimed, entry) = match prepared {
        // Signed by an earlier attempt of this request: publish that entry,
        // never a second one.
        Some(entry) => {
            if head.version_id != entry.base_version_id && head.version_id != entry.version_id {
                tracing::error!(
                    security_alert = true,
                    did = %did,
                    head = %head.version_id,
                    base = %entry.base_version_id,
                    entry = %entry.version_id,
                    "the identity's local head is neither the base nor the entry of a claimed \
                     plan; the plan is kept for review"
                );
                return Err(AppError::Conflict(format!(
                    "{did} is at {}, neither the version this change was built on nor the one \
                     it publishes; it is left for an operator to reconcile",
                    head.version_id
                ))
                .into());
            }
            (claimed, entry)
        }
        None => {
            if head.version_id != base {
                plans.release(claimed).await?;
                return Err(AppendError::VersionMovedPast);
            }
            let signed = async {
                let committed = committed_update_key(deps.keys_ks, &head).await?;
                let successor = successor_of(&plan)?;
                sign_entry(
                    deps,
                    auth,
                    &head,
                    change,
                    &committed,
                    successor,
                    &plan.preview_id,
                    channel,
                )
                .await
            }
            .await;
            let entry = match signed {
                Ok(e) => e,
                Err(e) => {
                    plans.release(claimed).await?;
                    return Err(e.into());
                }
            };
            let value = serde_json::to_value(&entry).map_err(AppError::from)?;
            // Held before it is published (R2.1). A failure to hold it means
            // nothing was published: release.
            let claimed = match plans.set_prepared(claimed, value).await {
                Ok(c) => c,
                Err(e) => return Err(e.into()),
            };
            (claimed, entry)
        }
    };

    let full_log = if head.version_id == entry.version_id {
        head.log.clone()
    } else {
        format!("{}{}\n", with_newline(&head.log), entry.log_entry)
    };
    let hosted = head.record.server_id != "serverless";
    if hosted {
        let published = webvh_store::get_published_version(deps.webvh_ks, did).await?;
        if published.as_deref() != Some(entry.version_id.as_str()) {
            match publish(deps, &head.record, &full_log).await {
                Ok(()) => {}
                Err(e) => match host_head(deps, &head.record).await {
                    Ok(Some(v)) if v == entry.version_id => {}
                    Ok(served) if served.as_deref() == Some(base.as_str()) || served.is_none() => {
                        if head.version_id == base {
                            plans.release(claimed).await?;
                            return Err(e.into());
                        }
                        return Err(AppendError::PublishUnconfirmed(e));
                    }
                    _ => return Err(AppendError::PublishUnconfirmed(e)),
                },
            }
        }
    }

    // The entry is durable where it is published: commit it locally.
    commit_local(deps, &head, &entry, &full_log, hosted).await?;
    install_successor_handle(
        deps.keys_ks,
        &head.record.scid,
        &entry,
        successor_of(claimed.plan())?,
    )
    .await?;
    match activate_and_complete(&plans, deps.keys_ks, claimed, did).await {
        Ok(_) => {}
        Err(ActivateError::Store(e)) => return Err(e.into()),
        Err(e) => return Err(AppError::Internal(e.to_string()).into()),
    }
    super::refresh_resolver_doc_from_log(deps.did_resolver, did, &full_log, channel).await;
    Ok(Appended {
        entry,
        self_publish: !hosted,
    })
}

/// The local half, each step idempotent: the log and the record (skipped when
/// an earlier attempt wrote them), the published marker, and the key handles
/// the level-1 machinery and `keys/list` read — the revealed key as the
/// version's update key, the successor as its pre-rotation commitment, the
/// base version's handles superseded.
async fn commit_local(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    entry: &PreparedEntry,
    full_log: &str,
    hosted: bool,
) -> Result<(), AppError> {
    let did = &head.record.did;
    if head.version_id != entry.version_id {
        webvh_store::store_did_log(deps.webvh_ks, did, full_log).await?;
    }
    let mut record = head.record.clone();
    let entries = full_log.lines().filter(|l| !l.trim().is_empty()).count();
    let entries = u32::try_from(entries).unwrap_or(u32::MAX);
    if record.log_entry_count != entries {
        record.log_entry_count = entries;
        record.pre_rotation_count = 1;
        record.updated_at = Utc::now();
        webvh_store::store_did(deps.webvh_ks, &record).await?;
    }
    if hosted {
        webvh_store::set_published_version(deps.webvh_ks, did, &entry.version_id).await?;
    }

    // The handles, from the key records the reveal and the plan name.
    let now = Utc::now();
    let revealed = committed_record(deps.keys_ks, did, &entry.revealed_multibase).await?;
    webvh_keys::install(
        deps.keys_ks,
        &webvh_keys::WebvhKeyHandle {
            scid: record.scid.clone(),
            version_id: entry.version_id.clone(),
            hash: commitment_of(&revealed.public_key)?,
            public_key: revealed.public_key.clone(),
            derivation_path: revealed.derivation_path.clone(),
            seed_id: revealed.seed_id,
            role: webvh_keys::WebvhKeyRole::UpdateKey,
            label: "update (revealed)".into(),
            created_at: now,
        },
    )
    .await?;
    Ok(())
}

/// The key record of `did`'s `update` key `public_key`.
async fn committed_record(
    keys_ks: &KeyspaceHandle,
    did: &str,
    public_key: &str,
) -> Result<KeyRecord, AppError> {
    bindings_for(keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(b, r)| r.filter(|_| b.role == IdentityKeyRole::Update.to_string()))
        .find(|r| r.public_key == public_key)
        .ok_or_else(|| {
            AppError::Internal(format!("the revealed update key of {did} has no record"))
        })
}

/// Install the plan's successor handle and supersede the base version's
/// handles. Idempotent.
async fn install_successor_handle(
    keys_ks: &KeyspaceHandle,
    scid: &str,
    entry: &PreparedEntry,
    successor: &PendingKey,
) -> Result<(), AppError> {
    let PendingMaterial::Derived {
        derivation_path,
        seed_id,
        ..
    } = &successor.material
    else {
        return Err(AppError::Internal(
            "an update successor held other than derived".into(),
        ));
    };
    webvh_keys::install(
        keys_ks,
        &webvh_keys::WebvhKeyHandle {
            scid: scid.to_string(),
            version_id: entry.version_id.clone(),
            hash: entry.successor_commitment.clone(),
            public_key: successor.public_key_multibase.clone(),
            derivation_path: derivation_path.clone(),
            seed_id: Some(*seed_id),
            role: webvh_keys::WebvhKeyRole::PreRotation,
            label: "update successor".into(),
            created_at: Utc::now(),
        },
    )
    .await?;
    webvh_keys::supersede_keys_for_version(keys_ks, scid, &entry.base_version_id).await
}

async fn publish(
    deps: &AppendDeps<'_>,
    record: &WebvhDidRecord,
    full_log: &str,
) -> Result<(), AppError> {
    host_client(deps, record)
        .await?
        .publish_did(&record.mnemonic, full_log, None)
        .await
}

async fn host_head(
    deps: &AppendDeps<'_>,
    record: &WebvhDidRecord,
) -> Result<Option<String>, AppError> {
    host_client(deps, record)
        .await?
        .latest_version_id(&record.mnemonic, None)
        .await
}

async fn host_client<'a>(
    deps: &AppendDeps<'a>,
    record: &WebvhDidRecord,
) -> Result<crate::webvh_host::WebvhHostClient<'a>, AppError> {
    let server = webvh_store::get_server(deps.webvh_ks, &record.server_id)
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "webvh server `{}` referenced by {} is missing",
                record.server_id, record.did
            ))
        })?;
    super::create_path_host_client(
        deps.did_resolver,
        deps.didcomm_bridge,
        deps.config.vta_did.as_deref(),
        &server,
        #[cfg(feature = "tsp")]
        deps.tsp.clone(),
    )
    .await
}
