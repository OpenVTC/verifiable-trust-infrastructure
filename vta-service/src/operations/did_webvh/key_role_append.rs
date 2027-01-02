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
//! **One exception: the raise.** `vta/dids/upgrade` raises a single-key
//! (level-1) identity, whose update authority is a key no role holds — held
//! by its webvh handle, not a key record. That entry alone is signed by it,
//! through `operations::keys::sign_raise_entry`, which admits the key as
//! `KeyUse::RaiseEntry` (`key_custody::require_raise_key_use`): unbound, the
//! head at level 1, the head's own authority, and once. The caller asks for
//! it by [`EntryAuthority::RaiseFromLevelOne`]; it is never inferred from the
//! head. After the entry the head is a key-role identity, so the key passes
//! no gate again, and its handle is superseded when the entry is committed.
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
//!    second one. From here the plan [holds a signed
//!    entry](vta_key_roles::plan::Plan::holds_signed_entry): it is never
//!    released, aborted or reaped, so its successor survives.
//!    Plan and key records are forced to the disk here, so this holds for a
//!    power failure too.
//! 4. **Publish** the log with the entry to the hosting service. A refusal is
//!    not taken at its word, and neither is any read-back that does not
//!    confirm: a failed or timed-out send may still land (R1.1). The host's
//!    head is read back (`did/info`): serving the entry, the apply goes on;
//!    serving anything else — the base, nothing, or no answer — the plan stays
//!    claimed for the same request to resume. Republishing is idempotent: the
//!    host accepts the same full log again.
//! 5. **Commit locally**: the log, the record, the published-version marker,
//!    and the base version's webvh key handles superseded (no new handle is
//!    installed: see [`commit_local`]). Each is idempotent, and a resume finds
//!    the local head already at the entry and goes on.
//! 6. **Activate and complete**: the successor's key record and custodian
//!    record (`KeyPurpose::DidUpdate`) in one batch, then the plan is spent.
//!    Dies between the two: the plan is still claimed and a resume recognises
//!    its own records.
//!
//! Until a plan in flight is completed, every other change to the identity is
//! refused — at preview and again at apply, under the identity's update lock —
//! because the claimed plan may already have published an entry revealing the
//! very key the other change would reveal: two entries at one version are a
//! fork resolvers cannot reconcile (CONVENTIONS §6.4, "a pending plan holds the
//! role"). The single-key update path, which would sign around all of this,
//! refuses a key-role identity outright (`update::run_update`).
//!
//! **One exception: a revocation for compromise**
//! ([`ChangePurpose::CompromiseRevocation`]). It is never blocked by a pending
//! change, which it supersedes (VTI-KEY-182): its preview is held past a plan
//! in flight, and its apply — once its one approval is given, under the
//! identity's update lock — sets every such plan aside, whatever its role
//! (the identity has one linear log, which is broader than VTI-KEY-182's
//! "same role"). Every check that can refuse the revocation runs first
//! (`key_role_reconcile::prepare_for_compromise`); the plans are set aside
//! only once its entry is signed and matches what was approved
//! (`key_role_reconcile::set_aside_for_compromise`: quarantined with their
//! entries and keys, audited, `security_alert`), and put back if that entry
//! is then not held: a revocation refused before its entry is held sets
//! nothing aside. One refused after (the host refusing the published entry)
//! leaves them set aside, by design: the entry is held and resumed (R2.1).
//!
//! What it does **not** do is make a second signed entry impossible. A stuck
//! plan whose base is the head holds an entry at the version the revocation
//! signs, revealing the same update key. This VTA commits locally only what
//! the host takes (its own entry once the host confirms it; a quarantined
//! entry the host serves after all is adopted, not destroyed), and a plan
//! whose base its log no longer holds is set aside only when the host is read
//! serving exactly the local log. But if the stuck entry was ever served, only
//! the host's refusal of a log that does not extend its own keeps both from
//! being published.
//!
//! A self-published identity (`selfPublish`) has no hosting service: the
//! caller publishes the returned entry, and until it does resolvers see the
//! previous version. The local log is then the record, committed as a hosted
//! one would be after its publish.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::Multibase;
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::update::{UpdateDIDConfig, update_did};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use vta_key_roles::plan::{Plan, PlanSubject, StaleReason};
use vta_key_roles::role_keys::{KeySlot, PendingKey, RoleKeyRequest};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::{KeyRecord, KeyStatus, KeyType as SdkKeyType};
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};
use vta_sdk::webvh::WebvhDidRecord;

use super::concurrency::DID_UPDATE_LOCKS;
use super::holder_guard::{self, AcknowledgedBreak};
use super::update::state_from_jsonl_pub;
use super::webvh_keys;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{ClaimedPlan, PlanStore};
use crate::operations::dids::role_keys::{ActivateError, MintError, bindings_for, mint_pending};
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
    /// The entries that sign as an identity, which a `pq` posture is refused
    /// for (`vault::pq_principal`).
    pub vault_ks: &'a KeyspaceHandle,
    /// The `provisioned:` markers and the audit trail: what the held-key
    /// guard reads (`holder_guard`, VTI-KEY-227).
    pub collection_ks: &'a KeyspaceHandle,
    pub audit_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub key_engine: &'a crate::keys::engine::KeyEngine,
    pub config: &'a crate::config::AppConfig,
    pub did_resolver: &'a affinidi_did_resolver_cache_sdk::DIDCacheClient,
    pub didcomm_bridge: &'a std::sync::Arc<crate::didcomm_bridge::DIDCommBridge>,
    /// The running VTA's live own key ids, which an in-place posture change
    /// of its own identity updates (`OwnKeyIds::reply_pq`); `None` where no
    /// VTA is running (an offline reconciler).
    pub own_keys: Option<&'a crate::operations::own_identity::LiveOwnKeys>,
    #[cfg(feature = "tsp")]
    pub tsp: Option<crate::operations::outbound::TspSender>,
}

impl<'a> AppendDeps<'a> {
    /// What the held-key guard reads (`holder_guard`).
    pub fn guard_stores(&self) -> super::holder_guard::GuardStores<'_> {
        super::holder_guard::GuardStores {
            webvh_ks: self.webvh_ks,
            collection_ks: self.collection_ks,
            audit_ks: self.audit_ks,
            audit: self.audit,
            mediator_did: super::holder_guard::mediator_did(self.config),
            acl_ks: self.acl_ks,
        }
    }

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
            vault_ks: &s.vault_ks,
            collection_ks: &s.collection_ks,
            audit_ks: &s.audit_ks,
            audit: &s.audit_sink,
            key_engine: &s.key_engine,
            config,
            did_resolver,
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            didcomm_bridge: &s.didcomm_bridge,
            #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
            didcomm_bridge: crate::didcomm_bridge::DIDCommBridge::placeholder_ref(),
            own_keys: Some(&s.own_keys),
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
    /// The update keys in force at the head (`active_update_keys`: declared
    /// there or inherited), which sign the next entry when no `nextKeyHashes`
    /// are committed.
    pub active_update_keys: Vec<String>,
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
        active_update_keys: params
            .active_update_keys
            .iter()
            .map(|k| k.as_str().to_string())
            .collect(),
        record,
        log,
    }))
}

/// What an entry changes besides the update authority, which every entry
/// moves. `None` leaves a member as the head has it.
///
/// Only what a preview can show (VTI-KEY-180): the document. Method
/// parameters (`watchers`, `ttl`, `witnesses`) carry over from the head
/// unchanged until `IdentityChangePreview` can show a change of them; a field
/// for one belongs here only together with its preview member.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryChange {
    /// The whole new document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
}

impl EntryChange {
    /// Whether the entry would change nothing but the update authority.
    pub fn is_noop(&self, head: &IdentityHead) -> bool {
        self.document.as_ref().is_none_or(|d| *d == head.document)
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

/// Which key signs an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryAuthority {
    /// The update key the head committed, bound to the identity's `update`
    /// role ([`committed_update_key`]): every change to a key-role identity.
    RoleKey,
    /// The single-key head's own update key, which no role holds
    /// ([`level_one_authority`]): only the entry of `vta/dids/upgrade` that
    /// raises a level-1 identity to level 2, admitted once
    /// (`KeyUse::RaiseEntry`).
    RaiseFromLevelOne,
}

/// The level-1 update authority of `head`: the key that signs its next entry,
/// held by a webvh handle — under pre-rotation the key whose hash the head
/// committed, otherwise one of the update keys in force. Found by the head's
/// own commitments, never by a path a caller named, and re-derivable only
/// under the identity's context base (key custody rule 6).
pub async fn level_one_authority(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
) -> Result<webvh_keys::WebvhKeyHandle, AppError> {
    let context = crate::contexts::get_context(deps.contexts_ks, &head.record.context_id)
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!("the context of {} is missing", head.record.did))
        })?;
    let base = context.base_path;
    let scid = &head.record.scid;
    let found = if head.next_key_hashes.is_empty() {
        let keys: Vec<Multibase> = head
            .active_update_keys
            .iter()
            .map(|k| Multibase::from(k.clone()))
            .collect();
        super::update::keys::load_active_update_key(
            deps.keys_ks,
            deps.key_engine,
            &base,
            scid,
            &keys,
        )
        .await
    } else {
        super::update::keys::load_pre_rotation_signing_key(
            deps.keys_ks,
            deps.key_engine,
            &base,
            scid,
            &head.next_key_hashes,
        )
        .await
    };
    found.map_err(|e| {
        AppError::Conflict(format!(
            "this VTA holds no update key of {} it can sign with: {e}",
            head.record.did
        ))
    })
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

/// Why a change to a key-role identity is made, as far as other changes in
/// flight are concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ChangePurpose {
    /// Every change but one: refused while another change to the identity is
    /// in flight ([`refuse_in_flight`]).
    #[default]
    Routine,
    /// A revocation for compromise: never blocked by a pending, staged or
    /// overlapping change, which it supersedes (VTI-KEY-182). Every plan in
    /// flight for the identity, whatever its role, is set aside once its
    /// entry is signed (`key_role_reconcile::set_aside_for_compromise`).
    CompromiseRevocation,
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
    /// A key of the plan was put out of force since the preview, or a signed
    /// raise did not match its preview (VTI-KEY-180): nothing was
    /// held or published, and the plan was set aside rather than released —
    /// the level-1 key's one admission is spent, so applying it again could
    /// only be refused. The message names the recovery.
    PreviewMismatch(String),
    /// Anything else. A failure before the publish released the plan; one
    /// after it left the plan claimed for a resume.
    App(AppError),
}

impl AppendError {
    fn why(&self) -> String {
        match self {
            Self::VersionMovedPast => "the identity moved past the previewed version".into(),
            Self::OtherChangeInFlight(why) | Self::PreviewMismatch(why) => why.clone(),
            Self::PublishUnconfirmed(e) | Self::App(e) => e.to_string(),
        }
    }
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
    refusal: Refusal,
}

/// The signing chokepoint's refusal, kept for [`sign_entry`] to return as it
/// is: through didwebvh-rs it would surface only as a proof that could not be
/// generated (`malformedRequest`), losing its code (#3242 re-review).
type Refusal = std::sync::Arc<std::sync::Mutex<Option<AppError>>>;

fn keep_refusal(slot: &Refusal, e: AppError) -> affinidi_data_integrity::DataIntegrityError {
    let shown =
        affinidi_data_integrity::DataIntegrityError::signing(std::io::Error::other(e.to_string()));
    if let Ok(mut slot) = slot.lock() {
        *slot = Some(e);
    }
    shown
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
        .map_err(|e| keep_refusal(&self.refusal, e))
    }
}

/// The raise's signer: the single-key head's own update key, through the
/// signing chokepoint's one admission of it (`sign_raise_entry`).
struct RaiseEntrySigner<'a> {
    deps: &'a AppendDeps<'a>,
    auth: &'a AuthClaims,
    head: &'a IdentityHead,
    handle: webvh_keys::WebvhKeyHandle,
    preview_id: String,
    verification_method: String,
    detail: String,
    channel: &'a str,
    refusal: Refusal,
}

#[async_trait::async_trait]
impl affinidi_data_integrity::signer::Signer for RaiseEntrySigner<'_> {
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
        crate::operations::keys::sign_raise_entry(
            self.deps.keys_ks,
            self.deps.contexts_ks,
            self.deps.plans_ks,
            self.deps.key_engine,
            self.deps.audit,
            self.auth,
            raise_head(self.head),
            &crate::operations::keys::RaiseKey {
                context_id: &self.head.record.context_id,
                public_key: &self.handle.public_key,
                derivation_path: &self.handle.derivation_path,
                seed_id: self.handle.seed_id,
            },
            &self.preview_id,
            data,
            &self.detail,
            self.channel,
        )
        .await
        .map_err(|e| keep_refusal(&self.refusal, e))
    }
}

/// `head` as `key_custody::require_raise_key_use` judges it.
fn raise_head(head: &IdentityHead) -> crate::operations::key_custody::RaiseHead<'_> {
    crate::operations::key_custody::RaiseHead {
        did: &head.record.did,
        version_id: &head.version_id,
        document: &head.document,
        next_key_hashes: &head.next_key_hashes,
        active_update_keys: &head.active_update_keys,
    }
}

/// The key an entry is signed with, as [`sign_entry`] takes it.
enum Signing {
    /// A bound `update` key's record.
    RoleKey(KeyRecord),
    /// The single-key head's own update key, by its handle.
    Raise(webvh_keys::WebvhKeyHandle),
}

/// Sign the entry `change` makes on `head`, revealing `signing`'s key and
/// committing `successor`, as `auth`.
#[allow(clippy::too_many_arguments)]
async fn sign_entry(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    head: &IdentityHead,
    change: &EntryChange,
    signing: Signing,
    successor: &PendingKey,
    preview_id: &str,
    channel: &str,
) -> Result<PreparedEntry, AppError> {
    let did = head.record.did.clone();
    if let Signing::RoleKey(committed) = &signing {
        // The gate, before anything is built: an update key of this identity,
        // and nothing else — an unbound key neither — signs its history
        // (VTI-KEY-113). The chokepoint checks it again as it signs.
        crate::operations::key_custody::require_bound_key_use(
            deps.keys_ks,
            deps.audit,
            &auth.did,
            &committed.key_id,
            vta_key_roles::key_use::KeyUse::HistoryEntry { did: &did },
            channel,
        )
        .await?;
    }

    let state = state_from_jsonl_pub(&head.log)
        .map_err(|e| AppError::Internal(format!("read the log of {did}: {e}")))?;
    // Before the update key signs anything: a head that names witnesses takes
    // no entry this VTA can complete.
    super::update::refuse_witnessed_log(&did, &state).map_err(AppError::from)?;
    let prior_time = state
        .log_entries()
        .last()
        .map(|e| e.log_entry.get_version_time())
        .ok_or_else(|| AppError::Internal(format!("the log of {did} has no entry")))?;
    let successor_commitment = commitment_of(&successor.public_key_multibase)?;
    let version_time = next_version_time(Some(prior_time)).await;
    let detail = format!(
        "historyEntry did={did} base={} previewId={preview_id}",
        head.version_id
    );
    let revealed = match &signing {
        Signing::RoleKey(committed) => committed.public_key.clone(),
        Signing::Raise(handle) => handle.public_key.clone(),
    };
    let refusal = Refusal::default();
    let result = match signing {
        Signing::RoleKey(committed) => {
            let signer = HistoryEntrySigner {
                deps,
                auth,
                key_id: committed.key_id.clone(),
                did: did.clone(),
                verification_method: format!("did:key:{revealed}#{revealed}"),
                detail,
                channel,
                refusal: refusal.clone(),
            };
            let mut builder = UpdateDIDConfig::<HistoryEntrySigner<'_>, Secret>::builder_generic()
                .state(state)
                .signing_key(signer)
                // Strictly after the head (`next_version_time`): an entry
                // no later than its predecessor is one no resolver accepts.
                .version_time(version_time)
                // The reveal: under pre-rotation the entry's own update
                // keys must hash into the head's commitment, and it is
                // signed by them.
                .update_keys(vec![Multibase::from(revealed.clone())])
                .next_key_hashes(vec![Multibase::from(successor_commitment.clone())]);
            if let Some(doc) = &change.document {
                builder = builder.document(doc.clone());
            }
            let config = builder
                .build()
                .map_err(|e| AppError::Internal(format!("build the log entry: {e}")))?;
            update_did(config).await
        }
        Signing::Raise(handle) => {
            let pre_rotation = !head.next_key_hashes.is_empty();
            let signer = RaiseEntrySigner {
                deps,
                auth,
                head,
                handle,
                preview_id: preview_id.to_string(),
                verification_method: format!("did:key:{revealed}#{revealed}"),
                detail: format!("raiseEntry {detail}"),
                channel,
                refusal: refusal.clone(),
            };
            let mut builder = UpdateDIDConfig::<RaiseEntrySigner<'_>, Secret>::builder_generic()
                .state(state)
                .signing_key(signer)
                .version_time(version_time)
                .next_key_hashes(vec![Multibase::from(successor_commitment.clone())]);
            // Under pre-rotation the entry reveals the committed key, as every
            // entry does. Without it, this entry is the one that switches
            // pre-rotation on, and restates no update keys: the commitment
            // binds the next entry, and an entry that inherits its update
            // keys resolves alike under both readings of did:webvh's
            // authorized-keys rule.
            if pre_rotation {
                builder = builder.update_keys(vec![Multibase::from(revealed.clone())]);
            }
            if let Some(doc) = &change.document {
                builder = builder.document(doc.clone());
            }
            let config = builder
                .build()
                .map_err(|e| AppError::Internal(format!("build the log entry: {e}")))?;
            update_did(config).await
        }
    };
    let result = match result {
        Ok(r) => r,
        // The chokepoint refused to sign: that refusal, with its own code.
        Err(e) => {
            if let Some(refused) = refusal.lock().ok().and_then(|mut slot| slot.take()) {
                return Err(refused);
            }
            return Err(AppError::Validation(format!(
                "did:webvh refused the entry for {did}: {e}"
            )));
        }
    };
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

/// Whether a signed raise is the change `plan` previewed (VTI-KEY-180): its
/// document is the previewed document, it commits exactly the plan's
/// successor, and its update keys are what the raise intends — the revealed
/// committed key under pre-rotation, none restated without it.
pub(crate) fn raise_matches_preview(
    plan: &Plan,
    head: &IdentityHead,
    entry: &PreparedEntry,
) -> Result<(), String> {
    let signed: Value = serde_json::from_str(&entry.log_entry)
        .map_err(|e| format!("the entry cannot be read: {e}"))?;
    let previewed = plan
        .preview
        .get("document")
        .ok_or("the plan holds no previewed document")?;
    if signed.get("state") != Some(previewed) {
        return Err("its document is not the previewed document".into());
    }
    let successor = successor_of(plan).map_err(|e| e.to_string())?;
    let commitment = commitment_of(&successor.public_key_multibase).map_err(|e| e.to_string())?;
    let params = signed.get("parameters").cloned().unwrap_or(Value::Null);
    // Every member is one the preview shows, and nothing else: a
    // `deactivated`, `witness`, `watchers`, `ttl` or any other parameter the
    // approver was not shown is refused, not ignored (VTI-KEY-180).
    let Some(members) = params.as_object() else {
        return Err("it has no parameters object".into());
    };
    if let Some(extra) = members
        .keys()
        .find(|k| !RAISE_PARAMETERS.contains(&k.as_str()))
    {
        return Err(format!(
            "its parameters change `{extra}`, which the preview does not show"
        ));
    }
    if params.get("nextKeyHashes") != Some(&serde_json::json!([commitment])) {
        return Err("it does not commit exactly the plan's successor".into());
    }
    let update_keys = params.get("updateKeys");
    let intended = if head.next_key_hashes.is_empty() {
        update_keys.is_none() || update_keys == Some(&Value::Null)
    } else {
        update_keys == Some(&serde_json::json!([entry.revealed_multibase]))
    };
    if !intended {
        return Err("its updateKeys are not the ones the raise intends".into());
    }
    Ok(())
}

/// The method parameters a raise's entry may carry: the successor it commits
/// and, under pre-rotation, the update key it reveals. Every other member
/// changes something its preview does not show (VTI-KEY-180).
const RAISE_PARAMETERS: [&str; 2] = ["nextKeyHashes", "updateKeys"];

pub(super) fn with_newline(log: &str) -> String {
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

/// Refuse while another plan for `did` is in flight
/// ([`Plan::is_in_flight`]), other than `own` (see the module docs).
///
/// The refusal names another caller's plan to `caller` by nothing: who else
/// administers the identity, and what they are changing, is theirs. Only a
/// plan of `caller`'s own is named, by its `previewId`, so it can be resumed.
/// The operator's log names both.
pub async fn refuse_in_flight(
    plans: &PlanStore<'_>,
    did: &str,
    caller: &str,
    own: Option<&str>,
) -> Result<(), String> {
    refuse_in_flight_for(plans, did, caller, own, ChangePurpose::Routine).await
}

/// [`refuse_in_flight`] for a change made for `purpose`. A revocation for
/// compromise is never refused for a plan in flight (VTI-KEY-182): those it
/// finds are named in the operator's log, and set aside when it is applied
/// (`key_role_reconcile::set_aside_for_compromise`), never at its preview,
/// which has no approval yet.
pub async fn refuse_in_flight_for(
    plans: &PlanStore<'_>,
    did: &str,
    caller: &str,
    own: Option<&str>,
    purpose: ChangePurpose,
) -> Result<(), String> {
    if purpose == ChangePurpose::CompromiseRevocation {
        let subject = PlanSubject::Identity {
            did: did.to_string(),
        };
        if let Ok(found) = plans.in_flight_for(&subject).await {
            for p in found.iter().filter(|p| Some(p.preview_id.as_str()) != own) {
                tracing::warn!(
                    did,
                    in_flight = %p.preview_id,
                    held_by = %p.caller,
                    revoking = caller,
                    "a revocation for compromise goes ahead past a change in flight, which it \
                     sets aside when it is applied (VTI-KEY-182)"
                );
            }
        }
        return Ok(());
    }
    let subject = PlanSubject::Identity {
        did: did.to_string(),
    };
    match plans.in_flight_for(&subject).await {
        Ok(found) => match found
            .into_iter()
            .find(|p| Some(p.preview_id.as_str()) != own)
        {
            Some(p) => {
                tracing::info!(
                    did,
                    in_flight = %p.preview_id,
                    held_by = %p.caller,
                    refused = caller,
                    "a change to a key-role identity was refused: another is in flight"
                );
                Err(if p.caller == caller {
                    format!(
                        "your earlier change to {did} (preview {}) is being applied and has not \
                         finished; send that same request again to resume it before {did} can \
                         change again",
                        p.preview_id
                    )
                } else {
                    format!(
                        "another change to {did} is being applied and has not finished; {did} \
                         cannot change again until it is"
                    )
                })
            }
            None => Ok(()),
        },
        Err(e) => Err(format!("read the plans of {did}: {e}")),
    }
}

/// The first key `plan` would publish as `did`'s whose record exists and is
/// not in force, or is another key's.
async fn out_of_force(
    deps: &AppendDeps<'_>,
    plan: &Plan,
    did: &str,
) -> Result<Option<String>, AppError> {
    for key in &plan.pending_keys {
        let Ok(fragment) = key.fragment() else {
            continue;
        };
        let id = format!("{did}#{fragment}");
        let record: Option<crate::keys::KeyRecord> =
            deps.keys_ks.get(crate::keys::store_key(&id)).await?;
        if record.is_some_and(|r| {
            r.status != crate::keys::KeyStatus::Active || r.public_key != key.public_key_multibase
        }) {
            return Ok(Some(id));
        }
        // One staged for a holder is published by its open change alone.
        let staged = crate::operations::dids::role_keys::schedule(deps.keys_ks, &id)
            .await?
            .is_some_and(|row| row.is_unpublished());
        if staged
            && !crate::operations::dids::held_change::is_delivering(deps.webvh_ks, did, &id).await?
        {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// An acknowledged break of the DID's holder on its way through
/// [`apply_for`]: recorded as `pending` before the entry is signed.
struct Breaking<'a> {
    brk: Option<&'a AcknowledgedBreak>,
    /// Begun, and its entry not held: a failure now means it did not happen.
    /// Once the entry is held the outcome is the plan's, whoever finishes it.
    unheld: bool,
}

/// Apply a claimed plan's entry: sign it (unless an interrupted apply already
/// did), publish it, commit it, and spend the plan. See the module docs for
/// the order and what each step leaves if the process dies after it.
pub async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    claimed: ClaimedPlan,
    change: &EntryChange,
    authority: EntryAuthority,
    channel: &str,
) -> Result<Appended, AppendError> {
    apply_for(
        deps,
        auth,
        claimed,
        change,
        authority,
        ChangePurpose::Routine,
        None,
        channel,
    )
    .await
}

/// [`apply`] for a change made for `purpose`: a revocation for compromise
/// first sets aside every other plan in flight for the identity, under its
/// update lock ([`ChangePurpose::CompromiseRevocation`]). `holder_break` is
/// what the change breaks and its caller acknowledged: without its `pending`
/// audit row nothing is signed, and its outcome is recorded once the entry is
/// committed, or here where the entry was never held.
#[allow(clippy::too_many_arguments)]
pub async fn apply_for(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    claimed: ClaimedPlan,
    change: &EntryChange,
    authority: EntryAuthority,
    purpose: ChangePurpose,
    holder_break: Option<&AcknowledgedBreak>,
    channel: &str,
) -> Result<Appended, AppendError> {
    let plans = PlanStore::new(deps.plans_ks);
    let plan = claimed.plan().clone();
    let PlanSubject::Identity { did } = &plan.subject else {
        plans.release(claimed).await?;
        return Err(AppError::Internal("a creation plan given to the log append".into()).into());
    };

    // One append at a time per identity, through publish and commit: the
    // level-1 update paths take the same lock.
    let _guard = DID_UPDATE_LOCKS.acquire(did).await;

    let mut breaking = Breaking {
        brk: holder_break,
        unheld: false,
    };
    let applied = apply_locked(
        deps,
        auth,
        claimed,
        change,
        authority,
        purpose,
        &mut breaking,
        channel,
    )
    .await;
    if let Err(e) = &applied
        && breaking.unheld
    {
        let why = e.why();
        holder_guard::planned_break_not_applied(
            &plans,
            deps.audit,
            &plan.preview_id,
            &why,
            channel,
        )
        .await;
    }
    applied
}

/// [`apply_for`], under the identity's update lock.
#[allow(clippy::too_many_arguments)]
async fn apply_locked(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    claimed: ClaimedPlan,
    change: &EntryChange,
    authority: EntryAuthority,
    purpose: ChangePurpose,
    breaking: &mut Breaking<'_>,
    channel: &str,
) -> Result<Appended, AppendError> {
    let plans = PlanStore::new(deps.plans_ks);
    let plan = claimed.plan().clone();
    let PlanSubject::Identity { did } = &plan.subject else {
        plans.release(claimed).await?;
        return Err(AppError::Internal("a creation plan given to the log append".into()).into());
    };
    let base = plan.base_version_id.clone().unwrap_or_default();

    if let Err(why) =
        refuse_in_flight_for(&plans, did, &auth.did, Some(&plan.preview_id), purpose).await
    {
        plans.release(claimed).await?;
        return Err(AppendError::OtherChangeInFlight(why));
    }
    let Some(head) = read_head(deps.webvh_ks, did).await? else {
        plans.release(claimed).await?;
        return Err(AppError::NotFound(format!("{did} is no longer held here")).into());
    };
    let compromise = purpose == ChangePurpose::CompromiseRevocation;
    // A raise of this VTA's own identity (VTI-KEY-147, `own_raise`): marked
    // before anything is held or published, and never unmarked, so neither a
    // boot nor a read of its own keys falls back to the level-1 convention
    // once the raise may be served.
    let own_vta = match deps.config.vta_did.clone() {
        Some(vta_did)
            if crate::operations::dids::role_keys::is_raise_plan(&plan)
                && super::key_roles_rotate::is_own_identity(deps, did, did).await? =>
        {
            webvh_store::mark_own_raised(deps.webvh_ks, did, &plan.preview_id).await?;
            Some(vta_did)
        }
        _ => None,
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
            // The attempt that signed this entry wrote the row. One made
            // before breaks were kept did not: it is written now, while the
            // entry may still be unpublished.
            if let Some(brk) = breaking.brk {
                if head.version_id == entry.version_id
                    || plans.holder_break(&plan.preview_id).await?.is_some()
                {
                    brk.begun_before();
                } else {
                    let id = &plan.preview_id;
                    holder_guard::begin_planned_break(&plans, deps.audit, id, brk, channel).await?;
                }
            }
            // A resumed revocation: the plans in flight were set aside when
            // it first signed, and none can have been claimed since (this one
            // holds the identity). Made sure of, all the same.
            if compromise {
                use super::key_role_reconcile as reconcile;
                let clearance =
                    reconcile::prepare_for_compromise(deps, &head, &plan.preview_id).await?;
                let set_aside = reconcile::set_aside_for_compromise(
                    deps,
                    &head,
                    &plan.preview_id,
                    &auth.did,
                    channel,
                    clearance,
                )
                .await?;
                // Its entry is held already: they stay set aside.
                if let Err(e) = plans.clear_set_aside(&set_aside).await {
                    tracing::warn!(
                        did = %did,
                        error = %e,
                        "the changes a resumed revocation for compromise set aside are still \
                         marked; the reconciler puts them back"
                    );
                }
            }
            (claimed, entry)
        }
        None => {
            if head.version_id != base {
                plans.release(claimed).await?;
                return Err(AppendError::VersionMovedPast);
            }
            // Under the update lock, last before the signature: a key whose
            // record is out of force is never published.
            if let Some(key) = out_of_force(deps, &plan, did).await? {
                plans.set_aside(claimed, crate::clock::now_secs()).await?;
                return Err(AppendError::PreviewMismatch(format!(
                    "{key} is no longer one this VTA may publish; preview the change again"
                )));
            }
            // A revocation for compromise: every check that can refuse it
            // past the plans in flight, before it signs; nothing is set aside
            // yet (#3242 review).
            let clearance = if compromise {
                match super::key_role_reconcile::prepare_for_compromise(
                    deps,
                    &head,
                    &plan.preview_id,
                )
                .await
                {
                    Ok(c) => Some(c),
                    Err(e) => {
                        plans.release(claimed).await?;
                        return Err(e.into());
                    }
                }
            } else {
                None
            };
            if let Some(brk) = breaking.brk {
                let id = &plan.preview_id;
                if let Err(e) =
                    holder_guard::begin_planned_break(&plans, deps.audit, id, brk, channel).await
                {
                    plans.release(claimed).await?;
                    return Err(e.into());
                }
                breaking.unheld = true;
            }
            let signed = async {
                let successor = successor_of(&plan)?;
                let signing = match authority {
                    EntryAuthority::RoleKey => {
                        Signing::RoleKey(committed_update_key(deps.keys_ks, &head).await?)
                    }
                    EntryAuthority::RaiseFromLevelOne => {
                        Signing::Raise(level_one_authority(deps, &head).await?)
                    }
                };
                sign_entry(
                    deps,
                    auth,
                    &head,
                    change,
                    signing,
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
            // A raise publishes exactly the change its approver saw, or
            // nothing (VTI-KEY-180): checked against the plan before the
            // entry is held, so a mismatch never reaches the host.
            if matches!(authority, EntryAuthority::RaiseFromLevelOne)
                && let Err(why) = raise_matches_preview(&plan, &head, &entry)
            {
                tracing::error!(
                    security_alert = true,
                    did = %entry.did,
                    preview_id = %plan.preview_id,
                    reason = %why,
                    channel,
                    "a signed raise does not match its preview; not held, not published"
                );
                vta_audit::record_with_detail_best_effort(
                    deps.audit,
                    "did.upgrade",
                    &auth.did,
                    Some(&entry.did),
                    "denied",
                    Some(channel),
                    Some(&head.record.context_id),
                    Some(&format!(
                        "code=previewMismatch previewId={} base={}: {why}",
                        plan.preview_id, entry.base_version_id
                    )),
                )
                .await;
                // Set aside, not released: the level-1 key's one admission is
                // spent on this signature, so the same request could only be
                // refused again (#3241).
                if !plans.set_aside(claimed, crate::clock::now_secs()).await? {
                    tracing::warn!(
                        preview_id = %plan.preview_id,
                        "a raise that did not match its preview changed before it was set aside"
                    );
                }
                return Err(AppendError::PreviewMismatch(format!(
                    "the signed raise of {did} does not match its preview ({why}); nothing was \
                     published, and the plan is set aside. Its level-1 update key was admitted \
                     for it, and is admitted once: rotate {did}'s level-1 update key with \
                     vta/webvh/dids/rotate-keys, then preview the upgrade again",
                    did = entry.did
                )));
            }
            let value = serde_json::to_value(&entry).map_err(AppError::from)?;
            // Signed, and the entry what was approved: only holding and
            // publishing it remain. Now, and only now, the plans in flight are
            // set aside (#3242 review) — all or nothing, and undone if this
            // entry is not held.
            // The checks are local: the host was read, if at all, before
            // signing (`clearance`), so a transient host failure cannot refuse
            // here (#3242 re-review).
            let set_aside = match clearance {
                Some(clearance) => match super::key_role_reconcile::set_aside_for_compromise(
                    deps,
                    &head,
                    &plan.preview_id,
                    &auth.did,
                    channel,
                    clearance,
                )
                .await
                {
                    Ok(set_aside) => set_aside,
                    // A raise's signature spent the level-1 key's one
                    // admission: released, the same request could only be
                    // refused at the door. Set aside, with the recovery, as a
                    // mismatched raise is (#3241).
                    Err(e) if matches!(authority, EntryAuthority::RaiseFromLevelOne) => {
                        if !plans.set_aside(claimed, crate::clock::now_secs()).await? {
                            tracing::warn!(
                                preview_id = %plan.preview_id,
                                "a raise whose set-aside of the changes in flight failed changed \
                                 before it was set aside"
                            );
                        }
                        return Err(AppError::Conflict(format!(
                            "{e}. Nothing was published, and the signed raise is set aside: \
                             {did}'s level-1 update key was admitted for it, and is admitted \
                             once. Rotate {did}'s level-1 update key with \
                             vta/webvh/dids/rotate-keys, then preview the upgrade again"
                        ))
                        .into());
                    }
                    Err(e) => {
                        plans.release(claimed).await?;
                        return Err(e.into());
                    }
                },
                None => Vec::new(),
            };
            // Held before it is published (R2.1). If it cannot be held,
            // nothing was published and the plan is left claimed as it is:
            // the compare-and-set failing means the plan moved under this
            // request, and only the request holding it may say what happened.
            // The same request resumes it once the lease has passed. The
            // plans set aside lose their `aside:` marks in the same write.
            // The keys this entry takes out of the identity are out of force
            // from here, before it is published: a crash between publishing
            // and retiring their records then leaves them refused, never
            // usable (R2.1, fail-safe; `role_keys::RETIRE_PENDING_PREFIX`).
            // Refused here — material another record holds, or an abort now
            // too near its switch (#3272 review) — nothing is held or
            // published: the plan is handed back, and any plans set aside
            // for it are put back.
            // The identity's holders of record, snapshot here, before the
            // entry is held for publication: the decryption hold of a
            // `messaging` key the entry removes names them as they stand at
            // publication, never an entry that became one later, whoever
            // activates the plan (VTI-KEY-236 item 1).
            let held_then = async {
                // The last step at which its caller is asked about: a change
                // held for publication is completed whatever its caller loses.
                crate::auth::standing::recheck(auth).await?;
                let holds = crate::operations::dids::role_keys::RemovalHolds::read(
                    deps.acl_ks,
                    did,
                    head.ttl,
                    &head.document,
                )
                .await?;
                crate::operations::dids::role_keys::snapshot_holders(
                    deps.keys_ks,
                    &plan,
                    did,
                    &holds,
                )
                .await?;
                crate::operations::dids::role_keys::mark_pending_retirements(
                    deps.keys_ks,
                    &plan,
                    did,
                    compromise,
                )
                .await
            };
            if let Err(e) = held_then.await {
                // An earlier attempt of this plan that died before holding
                // its entry may have left marks (a resume takes an unprepared
                // claim once its lease has passed). No entry is held, so
                // nothing was published: lift them before the plan is handed
                // back, as the reconciler's `settle` does, or the keys they
                // name stay out of force with no change in flight to lift
                // them (#3275 review, S2). If they cannot be lifted, a plan
                // handed back for its request stays claimed and the
                // reconciler settles it (lifting them); a raise is still set
                // aside (#3241) and the plans set aside for it put back, its
                // marks left to keep their keys refused (fail closed) until
                // the reconciler resolves them as orphaned (#3275 re-review,
                // N4). A revocation for compromise's marks are never lifted
                // (#3283 review, S1; *Conformance* item 1): they are kept,
                // as the reconciler and the sweep keep them.
                let revokes = crate::operations::dids::role_keys::is_compromise_plan(&plan);
                let cleared = if revokes {
                    Ok(())
                } else {
                    crate::operations::dids::role_keys::clear_pending_retirements(
                        deps.keys_ks,
                        &plan.preview_id,
                    )
                    .await
                };
                if let Err(clear) = cleared {
                    if matches!(authority, EntryAuthority::RaiseFromLevelOne) {
                        let aside = plans.set_aside(claimed, crate::clock::now_secs()).await;
                        let undo = super::key_role_reconcile::undo_set_aside(
                            deps,
                            &plans,
                            &set_aside,
                            did,
                            &plan.preview_id,
                            &auth.did,
                            channel,
                        )
                        .await;
                        return Err(AppError::Internal(format!(
                            "{e}; {clear}; set aside: {}; plans put back: {}",
                            match aside {
                                Ok(true) => "yes".to_string(),
                                Ok(false) => "it changed first".to_string(),
                                Err(a) => a.to_string(),
                            },
                            match undo {
                                Ok(()) => "yes".to_string(),
                                Err(u) => u.to_string(),
                            }
                        ))
                        .into());
                    }
                    return Err(AppError::Internal(format!("{e}; {clear}")).into());
                }
                // A raise's signature spent the level-1 key's one admission:
                // set aside, as a mismatched raise is (#3241); anything else
                // is handed back for its request.
                if matches!(authority, EntryAuthority::RaiseFromLevelOne) {
                    if !plans.set_aside(claimed, crate::clock::now_secs()).await? {
                        tracing::warn!(
                            preview_id = %plan.preview_id,
                            "a raise refused before its entry was held changed before it was \
                             set aside"
                        );
                    }
                } else {
                    plans.release(claimed).await?;
                }
                if let Err(undo) = super::key_role_reconcile::undo_set_aside(
                    deps,
                    &plans,
                    &set_aside,
                    did,
                    &plan.preview_id,
                    &auth.did,
                    channel,
                )
                .await
                {
                    return Err(AppError::Internal(format!("{e}; {undo}")).into());
                }
                return Err(e.into());
            }
            let claimed = match plans.set_prepared_past(claimed, value, &set_aside).await {
                Ok(c) => c,
                Err(e) => {
                    // Not held by this attempt, so not published by it: its
                    // keys stay in force — unless the plan, read again, holds
                    // a signed entry another attempt of the same request
                    // held (this one stalled past the lease): the marks are
                    // then that attempt's too, and stay (#3244 re-review).
                    // A mark that cannot be lifted keeps them refused (safe)
                    // until the plan is resolved. A revocation for
                    // compromise's are never lifted (#3283 review, S1).
                    let held_elsewhere = match plans.get(&plan.preview_id).await {
                        Ok(Some(p)) => p.holds_signed_entry(),
                        Ok(None) => false,
                        Err(_) => true,
                    };
                    if held_elsewhere {
                        breaking.unheld = false;
                        tracing::warn!(preview_id = %plan.preview_id,
                            "an apply that did not hold its entry leaves the pending retirements \
                             to the attempt that did");
                    } else if crate::operations::dids::role_keys::is_compromise_plan(&plan) {
                        tracing::error!(security_alert = true, preview_id = %plan.preview_id,
                            "an approved revocation for compromise did not hold its entry; its \
                             keys stay out of force");
                    } else if let Err(lift) =
                        crate::operations::dids::role_keys::clear_pending_retirements(
                            deps.keys_ks,
                            &plan.preview_id,
                        )
                        .await
                    {
                        tracing::warn!(preview_id = %plan.preview_id, error = %lift,
                            "the pending retirements of an entry never held could not be lifted");
                    }
                    // Every plan is attempted; one that cannot be put back is
                    // kept, alerted, and put back by the reconciler.
                    if let Err(undo) = super::key_role_reconcile::undo_set_aside(
                        deps,
                        &plans,
                        &set_aside,
                        did,
                        &plan.preview_id,
                        &auth.did,
                        channel,
                    )
                    .await
                    {
                        return Err(AppError::Internal(format!("{e}; {undo}")).into());
                    }
                    return Err(e.into());
                }
            };
            breaking.unheld = false;
            (claimed, entry)
        }
    };

    // The held entry and the records of its keys, on the disk before anybody
    // else gets the entry: after a power failure the host may have it, and the
    // plan is what this VTA finishes it by. Here as well as in [`publish`]: a
    // self-published entry goes to the caller, and a failure here is this
    // VTA's own, not an unconfirmed publish.
    deps.plans_ks.persist().await?;

    let full_log = if head.version_id == entry.version_id {
        head.log.clone()
    } else {
        format!("{}{}\n", with_newline(&head.log), entry.log_entry)
    };
    let hosted = head.record.server_id != "serverless";
    if let Some(vta_did) = &own_vta {
        // From the publish the host may serve the level-2 document, which
        // lists no level-1 key: every key held for the identity is refused at
        // every door, and the session a level-1 key authenticated is ended,
        // until the switch (VTI-KEY-125, the retired-key rule). The publish
        // and its read-back are the one ask the refusal allows.
        crate::operations::own_identity::begin_own_raise(vta_did);
        crate::operations::own_identity::end_own_sessions(&**deps.didcomm_bridge).await;
    }
    if hosted {
        let published = webvh_store::get_published_version(deps.webvh_ks, did).await?;
        if published.as_deref() != Some(entry.version_id.as_str()) {
            // Counted before it is sent, so a crash after the send still
            // counts it: the operator escape reads the last attempt's time
            // (`key_role_reconcile::discardable`).
            plans
                .record_publish_attempt(&plan.preview_id, crate::clock::now_secs())
                .await?;
            let own_ask = own_vta.as_deref();
            match super::own_raise::as_own_ask(own_ask, publish(deps, &head.record, &full_log))
                .await
            {
                Ok(()) => {}
                // A failed or timed-out send is no proof the publish was
                // dropped (R1.1): it may land after any read-back. So the
                // read-back only ever confirms. Serving the entry, the apply
                // goes on; serving anything else — the base, nothing, or no
                // answer — the plan, which now holds a signed entry, stays
                // claimed: never released, never reaped, holding the identity
                // against every other change, and resumed by the same request
                // with this same entry.
                Err(e) => {
                    // The VTA's own raise is read back from the log the host
                    // serves publicly, unsigned: a `did/info` would be signed
                    // with the level-1 key, which a host serving the raise no
                    // longer lists (#3342 review, L1).
                    // Any other identity's host is asked first, and its public
                    // log read when it does not name the entry: a hosting
                    // service whose own DID this entry changes can serve the
                    // entry and yet sign no answer with a key it lists.
                    let named = own_ask.is_none()
                        && matches!(
                            host_head(deps, &head.record).await,
                            Ok(Some(v)) if v == entry.version_id
                        );
                    let confirmed = named
                        || super::own_raise::host_serves_log(
                            &head.record.did,
                            &head.log,
                            &full_log,
                        )
                        .await;
                    if !confirmed {
                        return Err(AppendError::PublishUnconfirmed(e));
                    }
                }
            }
        }
    }

    // The entry is durable where it is published: commit it locally.
    commit_local(deps, &head, &entry, &full_log, hosted).await?;
    holder_guard::planned_break_applied(
        &plans,
        deps.audit,
        &plan.preview_id,
        &entry.version_id,
        channel,
    )
    .await;
    match crate::operations::dids::role_keys::activate_and_complete_reporting(
        &plans,
        deps.keys_ks,
        claimed,
        did,
    )
    .await
    {
        Ok(activated) => {
            crate::operations::dids::role_keys::audit_compromised_revoked(
                deps.keys_ks,
                deps.audit,
                &auth.did,
                Some(channel),
                did,
                &plan.preview_id,
                &activated.revoked_foreign,
            )
            .await;
        }
        Err(ActivateError::Store(e)) => return Err(e.into()),
        Err(e) => return Err(AppError::Internal(e.to_string()).into()),
    }
    // Spent: what was recorded of its publication goes too (the sweep drops
    // any row this leaves).
    if let Err(e) = plans.forget_observation(&plan.preview_id).await {
        tracing::warn!(preview_id = %plan.preview_id, error = %e, "a spent plan's observation was not dropped");
    }
    super::refresh_resolver_doc_from_log(deps.did_resolver, did, &full_log, channel).await;
    Ok(Appended {
        entry,
        self_publish: !hosted,
    })
}

/// An apply request — one carrying the `previewId` of a plan computed against
/// an existing identity — as [`claim_and_append`] takes it.
#[derive(Debug, Clone, Copy)]
pub struct ApplyArgs<'a> {
    /// The task's Type URI.
    pub type_uri: &'a str,
    /// The identity, as the request named it (for messages).
    pub did: &'a str,
    /// The plan named.
    pub preview_id: &'a str,
    /// [`vta_key_roles::plan::request_digest`] of the request.
    pub request_digest: &'a str,
    /// The identity's head as the request found it.
    pub head_version_id: &'a str,
    /// Whether this VTA holds the change for a step-up bound to the plan.
    pub step_up: bool,
    /// Which key signs the entry.
    pub authority: EntryAuthority,
    /// What the change breaks for the DID's holder, acknowledged by its caller.
    pub holder_break: Option<&'a AcknowledgedBreak>,
}

/// What an apply request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum ApplyOutcome {
    /// The plan waits for its bound step-up (*A step-up hold is a next step*,
    /// item 1); nothing was claimed.
    AwaitingStepUp(Box<Plan>),
    /// Applied: the plan as it was claimed, and the entry.
    Applied { plan: Box<Plan>, appended: Appended },
}

/// Why an apply request applied nothing. Each task maps these to its own
/// declared codes.
#[derive(Debug)]
#[non_exhaustive]
pub enum ApplyError {
    /// `vta/dids:previewStale`.
    Stale(StaleReason),
    /// The bound step-up was declined (`permissionDenied`).
    Declined,
    /// The plan is claimed by an apply still within its lease.
    BeingApplied,
    /// Another change to the identity is in flight.
    InFlight(String),
    /// The publish was not confirmed; the plan stays claimed, holding its
    /// entry, for the same request to resume.
    Unconfirmed(AppError),
    /// A signed raise did not match its preview; the plan is set aside
    /// ([`AppendError::PreviewMismatch`]). The message names the recovery.
    PreviewMismatch(String),
    /// Anything else.
    App(AppError),
}

impl ApplyError {
    /// Why the request applied nothing, where that is decided: not while
    /// another attempt of it, or its unconfirmed publish, may still apply it.
    fn refused(&self) -> Option<String> {
        match self {
            Self::BeingApplied | Self::Unconfirmed(_) => None,
            Self::Stale(reason) => Some(format!("the preview is stale ({reason:?})")),
            Self::Declined => Some("its step-up was declined".into()),
            Self::InFlight(why) | Self::PreviewMismatch(why) => Some(why.clone()),
            Self::App(e) => Some(e.to_string()),
        }
    }
}

impl From<AppError> for ApplyError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// Apply the plan an apply request names (CONVENTIONS §6.1 items 1 – 3): hold
/// it for its step-up, or claim it — or resume an interrupted claim of this
/// same request once [`super::key_roles::APPLY_LEASE_SECS`] have passed — and
/// [`apply`] the entry `change` computes from the claimed plan.
///
/// A resume is taken whatever the local head now says and however long ago the
/// plan was previewed: the entry may already be published, and a claimed plan
/// is never reaped, so refusing the resume would hold the identity for ever.
pub async fn claim_and_append<F>(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    args: ApplyArgs<'_>,
    change: F,
    channel: &str,
) -> Result<ApplyOutcome, ApplyError>
where
    F: FnOnce(&Plan) -> Result<EntryChange, AppError>,
{
    claim_and_append_for(deps, auth, args, ChangePurpose::Routine, change, channel).await
}

/// What claiming the plan an apply request names came to.
#[derive(Debug)]
pub(crate) enum Claim {
    /// The plan waits for its bound step-up; nothing was claimed.
    AwaitingStepUp(Box<Plan>),
    /// The plan is this request's alone, to apply, release or complete.
    Claimed(Box<ClaimedPlan>),
}

/// Hold the plan `args` names for its step-up, or claim it, or resume an
/// interrupted claim of this same request: the first half of
/// [`claim_and_append`].
pub(crate) async fn claim(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    args: ApplyArgs<'_>,
) -> Result<Claim, ApplyError> {
    use vta_key_roles::plan::{ApplyRefusal, ApplyRequest, PlanState};

    use crate::operations::dids::plans::ClaimError;

    let plans = PlanStore::new(deps.plans_ks);
    let now = crate::clock::now_secs();
    let apply_request = ApplyRequest {
        type_uri: args.type_uri,
        caller: &auth.did,
        request_digest: args.request_digest,
        current_version_id: Some(args.head_version_id),
    };
    let refusal = |r: ApplyRefusal| match r {
        ApplyRefusal::Stale(reason) => ApplyError::Stale(reason),
        ApplyRefusal::Declined => ApplyError::Declined,
        _ => ApplyError::Stale(StaleReason::Unknown),
    };

    if args.step_up
        && let Some(plan) = plans.get(args.preview_id).await?
        && plan.approval.is_none()
        && plan.check_apply(&apply_request, now).is_ok()
    {
        return Ok(Claim::AwaitingStepUp(Box::new(plan)));
    }

    let claimed = match plans.claim(args.preview_id, &apply_request, now).await {
        Ok(c) => c,
        Err(ClaimError::Refused(
            first @ ApplyRefusal::Stale(
                StaleReason::Applied | StaleReason::VersionMovedPast | StaleReason::Expired,
            ),
        )) => {
            let resume_request = ApplyRequest {
                current_version_id: None,
                ..apply_request
            };
            match plans
                .resume(
                    args.preview_id,
                    &resume_request,
                    now,
                    super::key_roles::APPLY_LEASE_SECS,
                )
                .await
            {
                Ok(c) => c,
                Err(ClaimError::Refused(_)) => {
                    let applying = matches!(
                        plans.get(args.preview_id).await?.map(|p| p.state),
                        Some(PlanState::Applying { .. })
                    );
                    return Err(if applying {
                        ApplyError::BeingApplied
                    } else {
                        refusal(first)
                    });
                }
                Err(ClaimError::Store(e)) => return Err(e.into()),
            }
        }
        Err(ClaimError::Refused(r)) => return Err(refusal(r)),
        Err(ClaimError::Store(e)) => return Err(e.into()),
    };
    if args.step_up && claimed.plan().approval.is_none() {
        let plan = claimed.plan().clone();
        plans.release(claimed).await?;
        return Ok(Claim::AwaitingStepUp(Box::new(plan)));
    }
    Ok(Claim::Claimed(Box::new(claimed)))
}

/// [`claim_and_append`] for a change made for `purpose`
/// ([`ChangePurpose::CompromiseRevocation`]: applied past every other plan in
/// flight, which it sets aside).
pub async fn claim_and_append_for<F>(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    args: ApplyArgs<'_>,
    purpose: ChangePurpose,
    change: F,
    channel: &str,
) -> Result<ApplyOutcome, ApplyError>
where
    F: FnOnce(&Plan) -> Result<EntryChange, AppError>,
{
    let out = claim_and_append_inner(deps, auth, args, purpose, change, channel).await;
    if let Some(brk) = args.holder_break
        && let Err(e) = &out
        && let Some(why) = e.refused()
    {
        brk.refused(deps.audit, args.preview_id, &why, channel)
            .await;
    }
    out
}

async fn claim_and_append_inner<F>(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    args: ApplyArgs<'_>,
    purpose: ChangePurpose,
    change: F,
    channel: &str,
) -> Result<ApplyOutcome, ApplyError>
where
    F: FnOnce(&Plan) -> Result<EntryChange, AppError>,
{
    let claimed = match claim(deps, auth, args).await? {
        Claim::Claimed(claimed) => *claimed,
        Claim::AwaitingStepUp(plan) => return Ok(ApplyOutcome::AwaitingStepUp(plan)),
    };
    let plans = PlanStore::new(deps.plans_ks);
    let plan = claimed.plan().clone();
    let change = match change(&plan) {
        Ok(c) => c,
        Err(e) => {
            plans.release(claimed).await?;
            return Err(e.into());
        }
    };
    match apply_for(
        deps,
        auth,
        claimed,
        &change,
        args.authority,
        purpose,
        args.holder_break,
        channel,
    )
    .await
    {
        Ok(appended) => Ok(ApplyOutcome::Applied {
            plan: Box::new(plan),
            appended,
        }),
        Err(AppendError::VersionMovedPast) => Err(ApplyError::Stale(StaleReason::VersionMovedPast)),
        Err(AppendError::OtherChangeInFlight(why)) => Err(ApplyError::InFlight(why)),
        Err(AppendError::PublishUnconfirmed(e)) => {
            tracing::warn!(
                did = %args.did,
                preview_id = %args.preview_id,
                error = %e,
                "a key-role entry's publish could not be confirmed; the plan stays claimed"
            );
            Err(ApplyError::Unconfirmed(e))
        }
        Err(AppendError::PreviewMismatch(why)) => Err(ApplyError::PreviewMismatch(why)),
        Err(AppendError::App(e)) => Err(ApplyError::App(e)),
    }
}

/// The `publication` member of an applied response.
pub fn publication(appended: &Appended) -> Value {
    if appended.self_publish {
        serde_json::json!({
            "selfPublish": true,
            "artifacts": [{
                "name": "did.jsonl",
                "mediaType": "application/jsonl",
                // The appended part of an append-only artefact.
                "content": format!("{}\n", appended.entry.log_entry),
            }],
        })
    } else {
        serde_json::json!({ "selfPublish": false })
    }
}

/// The local half, each step idempotent: the log and the record (skipped when
/// an earlier attempt wrote them), the published marker, and the webvh key
/// handles superseded.
///
/// No webvh key handles are installed. Handles are what the single-key update
/// path (`update::run_update`) signs with, and that path refuses a key-role
/// identity; a handle would only be a second way to the update key around the
/// chokepoint. The base version's handles — which a creation made before this
/// rule installed — are superseded, so no live handle names a key-role
/// identity's update key once it has changed. `pre_rotation_count` is the
/// single-key path's setting and is left as it is.
pub(super) async fn commit_local(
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
        record.updated_at = crate::clock::now();
        webvh_store::store_did(deps.webvh_ks, &record).await?;
    }
    if hosted {
        webvh_store::set_published_version(deps.webvh_ks, did, &entry.version_id).await?;
    }
    webvh_keys::supersede_keys_for_version(deps.keys_ks, &record.scid, &entry.base_version_id)
        .await?;
    // And every handle of the key the entry revealed, whichever version
    // installed it: a raise reveals the level-1 key, whose handle may be older
    // than the base when the head inherited its update keys. Here rather than
    // in the apply, so the reconciler's completion of a held raise supersedes
    // it too.
    webvh_keys::supersede_handles_of_key(deps.keys_ks, &record.scid, &entry.revealed_multibase)
        .await
}

/// Send the log to its host, what this VTA holds of it forced to the disk
/// first: if that fails, nothing is sent.
pub(super) async fn publish(
    deps: &AppendDeps<'_>,
    record: &WebvhDidRecord,
    full_log: &str,
) -> Result<(), AppError> {
    deps.plans_ks.persist().await?;
    host_client(deps, record)
        .await?
        .publish_did(&record.mnemonic, full_log, None)
        .await
}

pub(super) async fn host_head(
    deps: &AppendDeps<'_>,
    record: &WebvhDidRecord,
) -> Result<Option<String>, AppError> {
    host_client(deps, record)
        .await?
        .latest_version_id(&record.mnemonic, None)
        .await
}

/// The log the identity's host serves publicly
/// (`WebvhHostClient::served_log`): what a resolver reads, not the host's word
/// for its head.
pub(super) async fn served_log(
    deps: &AppendDeps<'_>,
    record: &WebvhDidRecord,
) -> Result<Option<String>, AppError> {
    host_client(deps, record)
        .await?
        .served_log(&record.mnemonic, None)
        .await
}

/// Both reads of the slot `path_label` (in `domain`) at the hosting service
/// `server_id` — the head it names and what its public log URL serves — for a
/// creation, which has no DID record yet (`key_role_reconcile`; #3387
/// review, M1).
pub(super) async fn slot_reading_at(
    deps: &AppendDeps<'_>,
    server_id: &str,
    path_label: &str,
    domain: Option<&str>,
    did: &str,
) -> Result<crate::webvh_host::SlotReading, AppError> {
    host_client_for(deps, server_id, did)
        .await?
        .slot_reading(path_label, domain, did)
        .await
}

async fn host_client<'a>(
    deps: &AppendDeps<'a>,
    record: &WebvhDidRecord,
) -> Result<crate::webvh_host::WebvhHostClient<'a>, AppError> {
    host_client_for(deps, &record.server_id, &record.did).await
}

async fn host_client_for<'a>(
    deps: &AppendDeps<'a>,
    server_id: &str,
    did: &str,
) -> Result<crate::webvh_host::WebvhHostClient<'a>, AppError> {
    let server = webvh_store::get_server(deps.webvh_ks, server_id)
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "webvh server `{server_id}` referenced by {did} is missing"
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
