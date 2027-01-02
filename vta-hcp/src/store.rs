//! [`HcpStores`]: the HCP keyspaces, and the reads and writes over them
//! (hcp.md §10).
//!
//! Requirements: HCP 6.2.2 (a revocation stands: tombstones are never
//! removed), 4.2 (tokens kept only as hashes), 4.8 via VTI's key custody
//! (`storage_encryption` `server`, hcp.md §10).
//!
//! Every keyspace is opened by its `vta_keyspaces::HCP_*` const, never a
//! literal. Key formats are this module's, in one place:
//!
//! | Keyspace | Key | Value |
//! |---|---|---|
//! | `hcp_grants` | `grant:<grantId>` | [`GrantRecord`] |
//! | `hcp_clients` | `client:<vid>` | [`ClientRegistration`] |
//! | `hcp_tokens` | `token:<sha256 hex>` | [`TokenRecord`] |
//! | `hcp_tokens` | `mgmt:<sha256 hex>` | [`ManagementTokenRecord`] |
//! | `hcp_tombstones` | `tomb:<grantId>` | [`Tombstone`] |
//! | `hcp_holds` | `hold:<threadId>\0<issuer>` | [`HoldRecord`] |
//! | `hcp_holds` | `consent:<task-consent digest>` | the [`HoldKey`] that consent decides, and the digest |
//! | `hcp_holds` | `mcnotice:<threadId>` | [`RemovalNoticeDelivery`] |
//! | `hcp_entries` | `entry:<entryId>` | [`EntryRecord`], the current version |
//! | `hcp_entries` | `version:<entryId>\0<version, 20 digits>` | [`EntryRecord`], a version a revision replaced |
//! | `hcp_entries` | `erased:<entryId>` | the entry id, and when a hard delete erased it (HCP 5.4.2); no content |
//! | `hcp_entries` | `done:withdrawals` | when [`crate::withdrawals::carry_through`] finished |
//! | `hcp_directives` | `directive:<directiveId>` | [`DirectiveRecord`] |
//! | `hcp_directives` | `rule:<ruleId>` | [`RuleRecord`] |
//! | `hcp_directives` | `ctxsrc:setting` | [`ContextSourcesRecord`], the person's HCP context sources |
//! | `hcp_notices` | `notice:<noticeId>` | [`NoticeRecord`] |
//! | `hcp_audit_index` | see [`crate::events`] | index rows |
//! | `hcp_settings` | `management-client` | [`ManagementClientRecord`] |
//!
//! Every value written names what its key does (a `consent:` row's digest, an
//! `erased:` marker's entry id), so a reader takes the id from the value and
//! never needs to decode it from a key, which a store hiding its keys cannot
//! give back (`vta_keyspaces::layouts`). A row written before the value named
//! it falls back to decoding its key.
//!
//! A tombstone is written with `insert_if_absent` and never removed: the first
//! revocation's time stands, and a repeat revoke finds it (`hcp/grants/revoke`,
//! "Repeated requests").

use std::sync::Arc;

use async_trait::async_trait;
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle, Store};

use crate::context_sources::ContextSourcesRecord;
use crate::ctx::Vid;
use crate::error::HcpError;
use crate::model::{
    ClientRegistration, DirectiveId, DirectiveRecord, EntryId, EntryRecord, FetchedRequest,
    GrantId, GrantRecord, HoldKey, HoldRecord, ManagementClientRecord, ManagementTokenRecord,
    NoticeId, NoticeRecord, RemovalNoticeDelivery, RuleId, RuleRecord, TokenRecord, Tombstone,
};
use crate::token::TokenHash;
use std::time::SystemTime;

/// The one row holding the person's context sources.
const CONTEXT_SOURCES_KEY: &str = "ctxsrc:setting";

fn grant_key(id: &GrantId) -> String {
    format!("grant:{id}")
}
fn renewed_key(id: &GrantId) -> String {
    format!("issued:{id}")
}
fn client_key(vid: &Vid) -> String {
    format!("client:{vid}")
}
fn token_key(hash: &TokenHash) -> String {
    format!("token:{}", hash.to_hex())
}
fn management_token_key(hash: &TokenHash) -> String {
    format!("mgmt:{}", hash.to_hex())
}
fn tomb_key(id: &GrantId) -> String {
    format!("tomb:{id}")
}
fn hold_prefix(thread_id: &str) -> String {
    format!("hold:{thread_id}\0")
}
fn hold_key(key: &HoldKey) -> String {
    format!("{}{}", hold_prefix(&key.thread_id), key.issuer)
}
fn consent_key(digest: &str) -> String {
    format!("consent:{digest}")
}

/// A `consent:` row's value: the hold the consent decides, with the digest
/// that keys the row beside its fields. A row written before the digest was
/// recorded is a bare [`HoldKey`] and reads with `digest` absent; it keeps
/// reading as one, so an older reader still reads a new row.
#[derive(serde::Serialize, serde::Deserialize)]
struct ConsentRow {
    #[serde(flatten)]
    key: HoldKey,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
}
fn fetched_key(key: &HoldKey) -> String {
    format!("fetched:{}\0{}", key.thread_id, key.issuer)
}
fn entry_key(id: &EntryId) -> String {
    format!("entry:{id}")
}
fn version_prefix(id: &EntryId) -> String {
    format!("version:{id}\0")
}
/// The marker a hard delete leaves (HCP 5.4.2). The id alone, never content:
/// it is what lets a restore drop the entry again ([`HcpStores::erase_restored`]).
pub const ERASED_PREFIX: &str = "erased:";
fn erased_key(id: &EntryId) -> String {
    format!("{ERASED_PREFIX}{id}")
}

/// Set once every withdrawal recorded before is carried through
/// ([`crate::withdrawals::carry_through`]). Beside the entries, so a restore
/// brings it back only with the state it describes.
const WITHDRAWALS_DONE: &str = "done:withdrawals";

/// An `erased:` marker's value: the erased entry's id and when it was erased;
/// never content. A marker written before the id was recorded is a bare
/// timestamp, and its id is decoded from its key.
#[derive(serde::Serialize, serde::Deserialize)]
struct ErasedRow {
    id: EntryId,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    at: SystemTime,
}

impl ErasedRow {
    fn now(id: &EntryId) -> Self {
        Self {
            id: id.clone(),
            at: crate::clock::now(),
        }
    }
}

/// The entry id an `erased:` row names: its value's, else (a row from before
/// the value named it, or one that does not decode) its key's.
fn erased_row_id(key: &[u8], raw: Option<&[u8]>) -> Option<EntryId> {
    raw.and_then(|v| serde_json::from_slice::<ErasedRow>(v).ok())
        .map(|row| row.id)
        .or_else(|| {
            std::str::from_utf8(key)
                .ok()
                .and_then(|k| k.strip_prefix(ERASED_PREFIX))
                .map(EntryId::new)
        })
}
fn version_key(id: &EntryId, version: u64) -> String {
    format!("{}{version:020}", version_prefix(id))
}
fn directive_key(id: &DirectiveId) -> String {
    format!("directive:{id}")
}

fn rule_key(id: &RuleId) -> String {
    format!("rule:{id}")
}
/// The one `hcp_settings` row holding the Management Client set through
/// `hcp/management-client/set`.
const MANAGEMENT_CLIENT_KEY: &str = "management-client";

/// A removal notice's delivery rows in `hcp_holds`.
const REMOVAL_NOTICE_PREFIX: &str = "mcnotice:";
fn removal_notice_key(thread_id: &str) -> String {
    format!("{REMOVAL_NOTICE_PREFIX}{thread_id}")
}

fn notice_key(id: &NoticeId) -> String {
    format!("notice:{id}")
}

/// Every value under `prefix`, decoded; a row that does not decode is an
/// internal error, never skipped silently.
async fn all_under<V: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    prefix: &str,
) -> Result<Vec<V>, HcpError> {
    let rows = ks.prefix_iter_raw(prefix.to_owned()).await?;
    rows.into_iter()
        .map(|(_, v)| {
            serde_json::from_slice(&v)
                .map_err(|e| HcpError::Internal(format!("corrupt {prefix} row: {e}")))
        })
        .collect()
}

/// The row at `key` as stored (the plaintext a compare-and-set compares) and
/// decoded.
async fn read_raw<V: serde::de::DeserializeOwned>(
    ks: &KeyspaceHandle,
    key: String,
) -> Result<Option<(Vec<u8>, V)>, HcpError> {
    let Some(raw) = ks.get_raw(key.clone()).await? else {
        return Ok(None);
    };
    let v = serde_json::from_slice(&raw)
        .map_err(|e| HcpError::Internal(format!("corrupt {key} row: {e}")))?;
    Ok(Some((raw, v)))
}

/// Write `new` at `key` only if the row is still exactly `read` (compare and
/// set); `false` when someone wrote it since.
async fn replace_if_unchanged<V: serde::Serialize>(
    ks: &KeyspaceHandle,
    key: String,
    read: Vec<u8>,
    new: &V,
) -> Result<bool, HcpError> {
    let mut batch = Batch::new();
    batch
        .require_unchanged(key.clone(), read)
        .insert(key, new)?;
    Ok(ks.apply_batch(batch).await?.is_applied())
}

/// The key of one `hcp_tokens` row, as [`HcpStores::token_rows`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRowKey(Vec<u8>);

/// A row read for a compare-and-set: the bytes as stored, and the record.
#[derive(Debug, Clone)]
pub struct Read<V> {
    raw: Vec<u8>,
    /// The record as read.
    pub record: V,
}

impl<V> Read<V> {
    /// A row read by an [`EntryBackend`]: `raw` is what its compare-and-set
    /// compares (the row as stored), `record` the record it holds.
    #[must_use]
    pub fn from_parts(raw: Vec<u8>, record: V) -> Self {
        Self { raw, record }
    }

    /// The row as stored when it was read.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }
}

/// Where the entries live when the VTA keeps the person's HCP context in its
/// agent memory (`docs/05-design-notes/hcp-memory-one-store.md` §3, §8): each
/// entry a memory item of the source context, its HCP metadata in a sidecar
/// beside it. `vta-service` implements it (this crate never reaches the
/// memory store); with one installed ([`HcpStores::with_entry_backend`]),
/// every entry read and write of [`HcpStores`] goes through it, so the
/// handlers, the query ranking, export and import keep their shape.
///
/// Requirements on an implementation:
/// - [`entry`](Self::entry) and [`entries`](Self::entries) with
///   `managed: false` return only what a Context Client may be disclosed:
///   never an entry whose current version was written by anyone but the
///   person or a Context Client under a grant (design §5: `model-inferred`,
///   withheld until the Memory Manager profile), never one whose key the
///   setting in effect excludes or whose context is not a source. Failing
///   closed is the default: a caller that forgets which view it wants gets
///   the narrower one.
/// - [`entry_version`](Self::entry_version) and
///   [`entry_versions`](Self::entry_versions) never return a
///   `model-inferred` version.
/// - [`check_write`](Self::check_write) refuses, before anything is audited,
///   a write that cannot be stored: no source set (`permissionDenied`), or
///   content that has no memory form (not a string `value`, or over the
///   memory value cap).
/// - A hard delete erases the item's value, every prior version and the
///   sidecar, and leaves an `erased:` marker in the same batch (HCP 5.4.2).
#[async_trait]
pub trait EntryBackend: Send + Sync {
    /// Refuse a write that cannot be stored as a memory item, before it is
    /// audited.
    async fn check_write(&self, write: &serde_json::Value) -> Result<(), HcpError>;
    /// An entry: `managed` includes those withheld from Context Clients.
    async fn entry(&self, id: &EntryId, managed: bool) -> Result<Option<EntryRecord>, HcpError>;
    /// Store a new entry; `false` if the id is taken.
    async fn insert_entry(&self, rec: &EntryRecord) -> Result<bool, HcpError>;
    /// Store a new entry a Context Client created under a grant
    /// ([`HcpStores::insert_client_entry`]): where the client already holds
    /// `max_entries` live entries it created in the context the entry would
    /// go to, refuse it with [`HcpError::EntryLimitReached`], before `record`
    /// runs and before anything is stored. `record` (the `context.created`
    /// audit row) runs once the count allows the create, and the entry is
    /// stored after it; an implementation holds one lock across the count,
    /// `record` and the store, so concurrent creates cannot pass the cap.
    /// `false`, with `record` not run, if the id is taken.
    ///
    /// The default counts nothing: it runs `record`, then
    /// [`insert_entry`](Self::insert_entry). An implementation that holds
    /// contexts overrides it.
    async fn insert_client_entry(
        &self,
        rec: &EntryRecord,
        max_entries: u64,
        record: AuditStep<'_>,
    ) -> Result<bool, HcpError> {
        let _ = max_entries;
        record.await?;
        self.insert_entry(rec).await
    }
    /// An entry in any state, read for a compare-and-set.
    async fn entry_for_update(&self, id: &EntryId) -> Result<Option<Read<EntryRecord>>, HcpError>;
    /// [`HcpStores::replace_entry`].
    async fn replace_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError>;
    /// [`HcpStores::revise_entry`].
    async fn revise_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError>;
    /// [`HcpStores::entry_version`].
    async fn entry_version(
        &self,
        id: &EntryId,
        version: u64,
    ) -> Result<Option<EntryRecord>, HcpError>;
    /// [`HcpStores::entry_versions`].
    async fn entry_versions(&self, id: &EntryId) -> Result<Vec<EntryRecord>, HcpError>;
    /// [`HcpStores::hard_delete_entry`].
    async fn hard_delete_entry(&self, read: &Read<EntryRecord>) -> Result<bool, HcpError>;
    /// [`HcpStores::is_erased`].
    async fn is_erased(&self, id: &EntryId) -> Result<bool, HcpError>;
    /// [`HcpStores::erased_ids`].
    async fn erased_ids(&self) -> Result<Vec<EntryId>, HcpError>;
    /// [`HcpStores::erase_restored`].
    async fn erase_restored(&self, ids: &[EntryId]) -> Result<usize, HcpError>;
    /// Every entry, newest first: `managed` includes those withheld from
    /// Context Clients.
    async fn entries(&self, managed: bool) -> Result<Vec<EntryRecord>, HcpError>;
}

/// The audit write a create runs once its count allows it
/// ([`EntryBackend::insert_client_entry`]).
pub type AuditStep<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), HcpError>> + Send + 'a>>;

/// The HCP keyspace handles.
#[derive(Clone)]
pub struct HcpStores {
    pub(crate) grants: KeyspaceHandle,
    pub(crate) clients: KeyspaceHandle,
    pub(crate) tokens: KeyspaceHandle,
    tombstones: KeyspaceHandle,
    pub(crate) holds: KeyspaceHandle,
    entries: KeyspaceHandle,
    directives: KeyspaceHandle,
    notices: KeyspaceHandle,
    pub(crate) audit_index: KeyspaceHandle,
    settings: KeyspaceHandle,
    /// The one store, where installed: every entry read and write goes
    /// through it instead of `hcp_entries`.
    backend: Option<Arc<dyn EntryBackend>>,
}

impl HcpStores {
    /// Open every HCP keyspace of `store` by its `vta_keyspaces` const.
    pub fn open(store: &Store) -> Result<Self, HcpError> {
        Self::open_with(|name| store.keyspace(name))
    }

    /// Open every HCP keyspace through `open`, by its `vta_keyspaces` const:
    /// how `vta-service` applies its at-rest encryption, and how a restore
    /// reaches the target store.
    pub fn open_with<F>(open: F) -> Result<Self, HcpError>
    where
        F: Fn(&str) -> Result<KeyspaceHandle, AppError>,
    {
        Ok(Self {
            grants: open(vta_keyspaces::HCP_GRANTS)?,
            clients: open(vta_keyspaces::HCP_CLIENTS)?,
            tokens: open(vta_keyspaces::HCP_TOKENS)?,
            tombstones: open(vta_keyspaces::HCP_TOMBSTONES)?,
            holds: open(vta_keyspaces::HCP_HOLDS)?,
            entries: open(vta_keyspaces::HCP_ENTRIES)?,
            directives: open(vta_keyspaces::HCP_DIRECTIVES)?,
            notices: open(vta_keyspaces::HCP_NOTICES)?,
            audit_index: open(vta_keyspaces::HCP_AUDIT_INDEX)?,
            settings: open(vta_keyspaces::HCP_SETTINGS)?,
            backend: None,
        })
    }

    /// These stores with `backend` holding the entries
    /// ([`EntryBackend`]; design hcp-memory-one-store.md §8).
    #[must_use]
    pub fn with_entry_backend(mut self, backend: Arc<dyn EntryBackend>) -> Self {
        self.backend = Some(backend);
        self
    }

    /// These stores reading and writing entries in `hcp_entries` alone: what
    /// an [`EntryBackend`] uses for the entries recorded before the one store.
    #[must_use]
    pub fn without_entry_backend(&self) -> Self {
        let mut s = self.clone();
        s.backend = None;
        s
    }

    /// Whether an [`EntryBackend`] holds the entries.
    #[must_use]
    pub fn has_entry_backend(&self) -> bool {
        self.backend.is_some()
    }

    /// Refuse, before it is audited, an entry write the store cannot hold
    /// ([`EntryBackend::check_write`]); with no backend, every write fits.
    pub async fn check_entry_write<W: serde::Serialize>(&self, write: &W) -> Result<(), HcpError> {
        match &self.backend {
            Some(b) => {
                let v = serde_json::to_value(write)
                    .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
                b.check_write(&v).await
            }
            None => Ok(()),
        }
    }

    /// `hcp_directives`, the raw handle (kept for its existing callers; the
    /// typed reads and writes are below).
    #[must_use]
    pub fn directives(&self) -> &KeyspaceHandle {
        &self.directives
    }

    // ---- directives (`hcp_directives`, A7) --------------------------------

    /// Store a newly set directive; `false` if the id is taken.
    pub async fn insert_directive(&self, rec: &DirectiveRecord) -> Result<bool, HcpError> {
        Ok(self
            .directives
            .insert_if_absent(directive_key(&rec.id()), rec)
            .await?)
    }

    /// A directive.
    pub async fn directive(&self, id: &DirectiveId) -> Result<Option<DirectiveRecord>, HcpError> {
        Ok(self.directives.get(directive_key(id)).await?)
    }

    /// Forget a directive (`hcp/directives/remove`); `false` if it was not
    /// held, a concurrent removal having taken it first.
    pub async fn remove_directive(&self, id: &DirectiveId) -> Result<bool, HcpError> {
        let key = directive_key(id);
        if self
            .directives
            .get::<DirectiveRecord>(key.clone())
            .await?
            .is_none()
        {
            return Ok(false);
        }
        self.directives.remove(key).await?;
        Ok(true)
    }

    /// Every directive, oldest first.
    pub async fn all_directives(&self) -> Result<Vec<DirectiveRecord>, HcpError> {
        let mut all: Vec<DirectiveRecord> = all_under(&self.directives, "directive:").await?;
        all.sort_by(|a, b| {
            a.created_at()
                .cmp(&b.created_at())
                .then_with(|| a.id().cmp(&b.id()))
        });
        Ok(all)
    }

    // ---- standing rules (`hcp_directives`, `rule:`) --------------------------

    /// Store a newly set standing rule; `false` if the id is taken.
    pub async fn insert_rule(&self, rec: &RuleRecord) -> Result<bool, HcpError> {
        Ok(self
            .directives
            .insert_if_absent(rule_key(&rec.id()), rec)
            .await?)
    }

    /// A standing rule.
    pub async fn rule(&self, id: &RuleId) -> Result<Option<RuleRecord>, HcpError> {
        Ok(self.directives.get(rule_key(id)).await?)
    }

    /// Remove a standing rule (HCP 6.3: a removed rule is no longer held).
    pub async fn remove_rule(&self, id: &RuleId) -> Result<(), HcpError> {
        Ok(self.directives.remove(rule_key(id)).await?)
    }

    /// Every standing rule, oldest first.
    pub async fn all_rules(&self) -> Result<Vec<RuleRecord>, HcpError> {
        let mut all: Vec<RuleRecord> = all_under(&self.directives, "rule:").await?;
        all.sort_by(|a, b| {
            a.created_at()
                .cmp(&b.created_at())
                .then_with(|| a.id().cmp(&b.id()))
        });
        Ok(all)
    }

    // ---- context sources (`hcp_directives`, `ctxsrc:`) ----------------------

    /// The person's HCP context sources in effect, `None` when never set.
    pub async fn context_sources(&self) -> Result<Option<ContextSourcesRecord>, HcpError> {
        Ok(self.directives.get(CONTEXT_SOURCES_KEY).await?)
    }

    /// Replace the setting whole, in one row write, so no reader sees part of
    /// the old setting and part of the new (`hcp/context-sources/set`,
    /// "Changing the setting"). Nothing else is touched: no item or entry is
    /// deleted when a context leaves.
    pub async fn put_context_sources(&self, rec: &ContextSourcesRecord) -> Result<(), HcpError> {
        Ok(self.directives.insert(CONTEXT_SOURCES_KEY, rec).await?)
    }

    /// `hcp_audit_index`, for [`crate::events`].
    #[must_use]
    pub fn audit_index(&self) -> &KeyspaceHandle {
        &self.audit_index
    }

    // ---- grants (`hcp_grants`) and registrations (`hcp_clients`) ----------

    /// A grant.
    pub async fn grant(&self, id: &GrantId) -> Result<Option<GrantRecord>, HcpError> {
        Ok(self.grants.get(grant_key(id)).await?)
    }

    /// Store a newly issued grant; `false` if the id is taken.
    pub async fn insert_grant(&self, rec: &GrantRecord) -> Result<bool, HcpError> {
        Ok(self
            .grants
            .insert_if_absent(grant_key(&rec.grant_id()), rec)
            .await?)
    }

    /// Replace a stored grant (its `first_response_at`, say).
    pub async fn put_grant(&self, rec: &GrantRecord) -> Result<(), HcpError> {
        Ok(self.grants.insert(grant_key(&rec.grant_id()), rec).await?)
    }

    /// When a token was last issued under a grant by `hcp/grants/renew`
    /// (`issued:<grantId>`, beside the grant and backed up with it, outside
    /// the `grant:` prefix): a persistent grant's renewal horizon runs from
    /// it. `None` until the first renewal.
    pub async fn last_renewed(&self, id: &GrantId) -> Result<Option<SystemTime>, HcpError> {
        // Stored as a bare RFC 3339 string, as chrono's serde wrote it.
        let Some(text) = self.grants.get::<String>(renewed_key(id)).await? else {
            return Ok(None);
        };
        crate::clock::parse(&text)
            .map(Some)
            .ok_or_else(|| HcpError::Internal(format!("corrupt {} row", renewed_key(id))))
    }

    /// Record that a token was issued under `id` by a renewal at `at`.
    pub async fn record_renewal(&self, id: &GrantId, at: SystemTime) -> Result<(), HcpError> {
        Ok(self
            .grants
            .insert(renewed_key(id), &crate::clock::rfc3339(at))
            .await?)
    }

    /// Every grant, newest first (for the summary and the audit read).
    pub async fn grants(&self) -> Result<Vec<GrantRecord>, HcpError> {
        let mut all: Vec<GrantRecord> = all_under(&self.grants, "grant:").await?;
        // By instant, as written in any offset.
        all.sort_by_key(|a| std::cmp::Reverse(a.grant.issued_at.0.system_time()));
        Ok(all)
    }

    /// A client's registration.
    pub async fn client(&self, client: &Vid) -> Result<Option<ClientRegistration>, HcpError> {
        Ok(self.clients.get(client_key(client)).await?)
    }

    /// Record a client's registration; the first one stands (`false` if one
    /// was already recorded).
    pub async fn register_client(&self, reg: &ClientRegistration) -> Result<bool, HcpError> {
        Ok(self
            .clients
            .insert_if_absent(client_key(&reg.client), reg)
            .await?)
    }

    // ---- tokens (`hcp_tokens`) ---------------------------------------------

    /// The token row for a presented token's hash.
    pub async fn token(&self, hash: &TokenHash) -> Result<Option<TokenRecord>, HcpError> {
        Ok(self.tokens.get(token_key(hash)).await?)
    }

    /// Store a freshly minted token's hash. A collision of 256 random bits is
    /// treated as the failure it would be.
    pub async fn insert_token(&self, hash: &TokenHash, rec: &TokenRecord) -> Result<(), HcpError> {
        if self.tokens.insert_if_absent(token_key(hash), rec).await? {
            Ok(())
        } else {
            Err(HcpError::Internal("token hash collision".into()))
        }
    }

    /// Every token row: its key (an opaque handle for [`Self::remove_token_row`])
    /// and its record. The hash itself is never handed out.
    pub async fn token_rows(&self) -> Result<Vec<(TokenRowKey, TokenRecord)>, HcpError> {
        let rows = self.tokens.prefix_iter_raw("token:".to_owned()).await?;
        rows.into_iter()
            .map(|(k, v)| {
                let record = serde_json::from_slice(&v)
                    .map_err(|e| HcpError::Internal(format!("corrupt token: row: {e}")))?;
                Ok((TokenRowKey(k), record))
            })
            .collect()
    }

    /// The Management Client token row for a presented token's hash.
    pub async fn management_token(
        &self,
        hash: &TokenHash,
    ) -> Result<Option<ManagementTokenRecord>, HcpError> {
        Ok(self.tokens.get(management_token_key(hash)).await?)
    }

    /// Store a freshly minted Management Client token's hash.
    pub async fn insert_management_token(
        &self,
        hash: &TokenHash,
        rec: &ManagementTokenRecord,
    ) -> Result<(), HcpError> {
        if self
            .tokens
            .insert_if_absent(management_token_key(hash), rec)
            .await?
        {
            Ok(())
        } else {
            Err(HcpError::Internal("token hash collision".into()))
        }
    }

    /// Every Management Client token row, as [`Self::token_rows`] lists grant
    /// tokens; removed through [`Self::remove_token_row`].
    pub async fn management_token_rows(
        &self,
    ) -> Result<Vec<(TokenRowKey, ManagementTokenRecord)>, HcpError> {
        let rows = self.tokens.prefix_iter_raw("mgmt:".to_owned()).await?;
        rows.into_iter()
            .map(|(k, v)| {
                let record = serde_json::from_slice(&v)
                    .map_err(|e| HcpError::Internal(format!("corrupt mgmt: row: {e}")))?;
                Ok((TokenRowKey(k), record))
            })
            .collect()
    }

    /// Remove a token row read by [`Self::token_rows`]: the token then reads as
    /// unknown, which answers as a revoked or expired one does (`hcp:invalidToken`).
    pub async fn remove_token_row(&self, key: &TokenRowKey) -> Result<(), HcpError> {
        Ok(self.tokens.remove(key.0.clone()).await?)
    }

    // ---- tombstones (`hcp_tombstones`) -------------------------------------

    /// The grant's tombstone, if revoked.
    pub async fn tombstone(&self, id: &GrantId) -> Result<Option<Tombstone>, HcpError> {
        Ok(self.tombstones.get(tomb_key(id)).await?)
    }

    /// Tombstone a grant. `false` when it was already revoked (the first
    /// tombstone stands). There is no removal.
    pub async fn insert_tombstone(&self, tomb: &Tombstone) -> Result<bool, HcpError> {
        Ok(self
            .tombstones
            .insert_if_absent(tomb_key(&tomb.grant_id), tomb)
            .await?)
    }

    // ---- holds (`hcp_holds`) ----------------------------------------------

    /// A hold.
    pub async fn hold(&self, key: &HoldKey) -> Result<Option<HoldRecord>, HcpError> {
        Ok(self.holds.get(hold_key(key)).await?)
    }

    /// Store or replace a hold.
    pub async fn put_hold(&self, rec: &HoldRecord) -> Result<(), HcpError> {
        Ok(self.holds.insert(hold_key(&rec.key), rec).await?)
    }

    /// A hold, read for [`replace_hold`](Self::replace_hold).
    pub async fn hold_for_update(
        &self,
        key: &HoldKey,
    ) -> Result<Option<Read<HoldRecord>>, HcpError> {
        Ok(read_raw(&self.holds, hold_key(key))
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Store a new hold only if the thread has none from this issuer; `false`
    /// when a concurrent first submission stored one first.
    pub async fn insert_hold(&self, rec: &HoldRecord) -> Result<bool, HcpError> {
        Ok(self.holds.insert_if_absent(hold_key(&rec.key), rec).await?)
    }

    /// Replace the hold `read` with `new` only if it is unchanged since it was
    /// read (compare and set); `false` when another request changed it.
    pub async fn replace_hold(
        &self,
        read: &Read<HoldRecord>,
        new: &HoldRecord,
    ) -> Result<bool, HcpError> {
        replace_if_unchanged(
            &self.holds,
            hold_key(&read.record.key),
            read.raw.clone(),
            new,
        )
        .await
    }

    /// Every hold on `thread_id`, whatever its issuer (a document on a held
    /// thread from another issuer is refused, rule 3).
    pub async fn holds_on_thread(&self, thread_id: &str) -> Result<Vec<HoldRecord>, HcpError> {
        // The prefix is `hold:<threadId>\0`; a thread id that itself holds a
        // NUL would share it, so the thread is compared, not trusted.
        let mut holds: Vec<HoldRecord> = all_under(&self.holds, &hold_prefix(thread_id)).await?;
        holds.retain(|h| h.key.thread_id == thread_id);
        Ok(holds)
    }

    /// Record which hold the pending task-consent request keyed by `digest`
    /// decides, so the person's decision can be delivered to it (A3). Kept
    /// beside the holds, and excluded from backup with them.
    pub async fn put_consent_hold(&self, digest: &str, key: &HoldKey) -> Result<(), HcpError> {
        let row = ConsentRow {
            key: key.clone(),
            digest: Some(digest.to_owned()),
        };
        Ok(self.holds.insert(consent_key(digest), &row).await?)
    }

    /// The hold the task-consent request keyed by `digest` decides.
    pub async fn consent_hold(&self, digest: &str) -> Result<Option<HoldKey>, HcpError> {
        Ok(self
            .holds
            .get::<ConsentRow>(consent_key(digest))
            .await?
            .map(|row| row.key))
    }

    /// Every hold, whatever its thread or state.
    pub async fn holds(&self) -> Result<Vec<HoldRecord>, HcpError> {
        all_under(&self.holds, "hold:").await
    }

    /// Forget a hold ([`crate::request::sweep_ended_holds`] only).
    pub async fn remove_hold(&self, key: &HoldKey) -> Result<(), HcpError> {
        Ok(self.holds.remove(hold_key(key)).await?)
    }

    /// Every `consent:` row: the task-consent digest and the hold it decides.
    /// The digest is the value's; a row from before the value named it falls
    /// back to its key.
    pub async fn consent_holds(&self) -> Result<Vec<(String, HoldKey)>, HcpError> {
        let rows = self.holds.prefix_iter_raw("consent:".to_owned()).await?;
        rows.into_iter()
            .map(|(k, v)| {
                let row: ConsentRow = serde_json::from_slice(&v)
                    .map_err(|e| HcpError::Internal(format!("corrupt consent: row: {e}")))?;
                let digest = row.digest.unwrap_or_else(|| {
                    String::from_utf8_lossy(&k)
                        .strip_prefix("consent:")
                        .unwrap_or_default()
                        .to_owned()
                });
                Ok((digest, row.key))
            })
            .collect()
    }

    /// Forget a `consent:` row ([`crate::request::sweep_ended_holds`] only).
    pub async fn remove_consent_hold(&self, digest: &str) -> Result<(), HcpError> {
        Ok(self.holds.remove(consent_key(digest)).await?)
    }

    /// Record that the hold `rec.key` is a request the provider fetched
    /// (`hcp/grants/fetch-request`), or replace that record. Kept beside the
    /// holds, excluded from backup with them, and forgotten with the hold.
    pub async fn put_fetched(&self, rec: &FetchedRequest) -> Result<(), HcpError> {
        Ok(self.holds.insert(fetched_key(&rec.key), rec).await?)
    }

    /// The fetched-request record of the hold `key`, if it is one.
    pub async fn fetched(&self, key: &HoldKey) -> Result<Option<FetchedRequest>, HcpError> {
        Ok(self.holds.get(fetched_key(key)).await?)
    }

    /// A fetched-request record, read for
    /// [`replace_fetched`](Self::replace_fetched).
    pub async fn fetched_for_update(
        &self,
        key: &HoldKey,
    ) -> Result<Option<Read<FetchedRequest>>, HcpError> {
        Ok(read_raw(&self.holds, fetched_key(key))
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Replace the fetched-request record `read` with `new` only if it is
    /// unchanged since it was read (compare and set).
    pub async fn replace_fetched(
        &self,
        read: &Read<FetchedRequest>,
        new: &FetchedRequest,
    ) -> Result<bool, HcpError> {
        replace_if_unchanged(
            &self.holds,
            fetched_key(&read.record.key),
            read.raw.clone(),
            new,
        )
        .await
    }

    /// Every fetched-request record.
    pub async fn fetched_requests(&self) -> Result<Vec<FetchedRequest>, HcpError> {
        all_under(&self.holds, "fetched:").await
    }

    /// Forget a fetched-request record
    /// ([`crate::request::sweep_ended_holds`] only).
    pub async fn remove_fetched(&self, key: &HoldKey) -> Result<(), HcpError> {
        Ok(self.holds.remove(fetched_key(key)).await?)
    }

    // ---- entries (`hcp_entries`) ------------------------------------------

    /// An entry.
    ///
    /// With an [`EntryBackend`], only an entry a Context Client may be
    /// disclosed; the Management Client's paths use
    /// [`entry_managed`](Self::entry_managed).
    pub async fn entry(&self, id: &EntryId) -> Result<Option<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entry(id, false).await;
        }
        Ok(self.entries.get(entry_key(id)).await?)
    }

    /// An entry, including one withheld from Context Clients (a
    /// `model-inferred` write in the one store): the Management Client's
    /// view.
    pub async fn entry_managed(&self, id: &EntryId) -> Result<Option<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entry(id, true).await;
        }
        Ok(self.entries.get(entry_key(id)).await?)
    }

    /// Store a new entry a Context Client created under a grant, refused
    /// with [`HcpError::EntryLimitReached`] where the client already holds
    /// `max_entries` live entries it created in that context
    /// ([`EntryBackend::insert_client_entry`]); `record` runs only once the
    /// count allows it, before the entry is stored. Without a backend
    /// (`hcp_entries`, which holds no contexts) nothing is counted: `record`
    /// runs, then [`insert_entry`](Self::insert_entry). A VTA built with
    /// `hcp` always installs the one store.
    pub async fn insert_client_entry(
        &self,
        rec: &EntryRecord,
        max_entries: u64,
        record: AuditStep<'_>,
    ) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.insert_client_entry(rec, max_entries, record).await;
        }
        record.await?;
        self.insert_entry(rec).await
    }

    /// Store a new entry; `false` if the id is taken.
    pub async fn insert_entry(&self, rec: &EntryRecord) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.insert_entry(rec).await;
        }
        Ok(self
            .entries
            .insert_if_absent(entry_key(&rec.id), rec)
            .await?)
    }

    /// An entry, read for [`revise_entry`](Self::revise_entry) or
    /// [`replace_entry`](Self::replace_entry).
    pub async fn entry_for_update(
        &self,
        id: &EntryId,
    ) -> Result<Option<Read<EntryRecord>>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entry_for_update(id).await;
        }
        Ok(read_raw(&self.entries, entry_key(id))
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Replace the entry `read` with `new` only if it is unchanged since it
    /// was read (compare and set); `false` when another writer changed it.
    pub async fn replace_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.replace_entry(read, new).await;
        }
        replace_if_unchanged(
            &self.entries,
            entry_key(&read.record.id),
            read.raw.clone(),
            new,
        )
        .await
    }

    /// Write `new` as the entry's current version and keep the version `read`
    /// held, in one batch, only if the entry is unchanged since it was read
    /// (HCP 5.2.4: the prior version is versioned, never deleted). `false`
    /// when another writer changed it first: nothing is written.
    pub async fn revise_entry(
        &self,
        read: &Read<EntryRecord>,
        new: &EntryRecord,
    ) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.revise_entry(read, new).await;
        }
        let prior = &read.record;
        let mut batch = Batch::new();
        batch
            .require_unchanged(entry_key(&prior.id), read.raw.clone())
            .insert(version_key(&prior.id, prior.version.get()), prior)?
            .insert(entry_key(&prior.id), new)?;
        Ok(self.entries.apply_batch(batch).await?.is_applied())
    }

    /// The version `version` of an entry: the current one, or one a revision
    /// replaced. `None` for a version it does not have.
    pub async fn entry_version(
        &self,
        id: &EntryId,
        version: u64,
    ) -> Result<Option<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entry_version(id, version).await;
        }
        match self.entry(id).await? {
            Some(current) if current.version.get() == version => Ok(Some(current)),
            Some(current) if version < current.version.get() => {
                Ok(self.entries.get(version_key(id, version)).await?)
            }
            _ => Ok(None),
        }
    }

    /// Every version a revision replaced, oldest first.
    pub async fn entry_versions(&self, id: &EntryId) -> Result<Vec<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entry_versions(id).await;
        }
        let mut all: Vec<EntryRecord> = all_under(&self.entries, &version_prefix(id)).await?;
        all.retain(|v| &v.id == id);
        all.sort_by_key(|v| v.version);
        Ok(all)
    }

    /// Erase the entry `read` and every version a revision replaced, in one
    /// batch, only if the entry is unchanged since it was read (HCP 5.4.2:
    /// unrecoverable, every version with it). `false` when another writer
    /// changed it first: nothing is removed. No other `hcp_*` row holds an
    /// entry's content: a `ref` is derived, never stored, and audit rows name
    /// the entry by id only (VTI-AUD-005).
    pub async fn hard_delete_entry(&self, read: &Read<EntryRecord>) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.hard_delete_entry(read).await;
        }
        let id = &read.record.id;
        let versions = self.entries.prefix_iter_raw(version_prefix(id)).await?;
        let mut batch = Batch::new();
        batch
            .require_unchanged(entry_key(id), read.raw.clone())
            .remove(entry_key(id));
        for (key, _) in versions {
            batch.remove(key);
        }
        // In the same batch: an entry is never gone without its marker.
        batch.insert(erased_key(id), &ErasedRow::now(id))?;
        Ok(self.entries.apply_batch(batch).await?.is_applied())
    }

    /// Whether a hard delete erased the entry `id` in this store (its
    /// `erased:` marker is held). An erased entry is never reinstated by any
    /// operation, an import included (HCP 5.4.2).
    pub async fn is_erased(&self, id: &EntryId) -> Result<bool, HcpError> {
        if let Some(b) = &self.backend {
            return b.is_erased(id).await;
        }
        Ok(self.entries.get_raw(erased_key(id)).await?.is_some())
    }

    /// The ids of every entry a hard delete erased in this store, read from
    /// the markers' values; a marker from before the value named its entry
    /// falls back to its key. Where the values cannot be read at all (a store
    /// sealed under another storage key, before a restore), every id comes
    /// from the keys.
    pub async fn erased_ids(&self) -> Result<Vec<EntryId>, HcpError> {
        if let Some(b) = &self.backend {
            return b.erased_ids().await;
        }
        let ids = match self.entries.prefix_iter_raw(ERASED_PREFIX).await {
            Ok(rows) => rows
                .iter()
                .filter_map(|(k, v)| erased_row_id(k, Some(v)))
                .collect(),
            Err(_) => self
                .entries
                .prefix_keys(ERASED_PREFIX)
                .await?
                .iter()
                .filter_map(|k| erased_row_id(k, None))
                .collect(),
        };
        Ok(ids)
    }

    /// After a restore (hcp.md §10): erase again every entry in `ids`, every
    /// version, and leave its marker, so a hard delete made after the backup
    /// was taken survives restoring it (HCP 5.4.2). Idempotent; returns how
    /// many entries a restore had brought back.
    pub async fn erase_restored(&self, ids: &[EntryId]) -> Result<usize, HcpError> {
        if let Some(b) = &self.backend {
            return b.erase_restored(ids).await;
        }
        let mut dropped = 0;
        for id in ids {
            let versions = self.entries.prefix_iter_raw(version_prefix(id)).await?;
            let held = self.entries.get_raw(entry_key(id)).await?.is_some();
            let mut batch = Batch::new();
            batch.remove(entry_key(id));
            for (key, _) in &versions {
                batch.remove(key.clone());
            }
            if self.entries.get_raw(erased_key(id)).await?.is_none() {
                batch.insert(erased_key(id), &ErasedRow::now(id))?;
            }
            self.entries.apply_batch(batch).await?;
            if held || !versions.is_empty() {
                dropped += 1;
            }
        }
        Ok(dropped)
    }

    /// Every entry, newest first. With an [`EntryBackend`], only those a
    /// Context Client may be disclosed (and an export carries, design §7);
    /// the Management Client's own reads use
    /// [`entries_managed`](Self::entries_managed).
    pub async fn entries(&self) -> Result<Vec<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entries(false).await;
        }
        self.legacy_entries().await
    }

    /// Every entry, newest first, including those withheld from Context
    /// Clients: the Management Client's view.
    pub async fn entries_managed(&self) -> Result<Vec<EntryRecord>, HcpError> {
        if let Some(b) = &self.backend {
            return b.entries(true).await;
        }
        self.legacy_entries().await
    }

    /// Whether every withdrawal recorded before was carried through.
    pub(crate) async fn withdrawals_done(&self) -> Result<bool, HcpError> {
        Ok(self.entries.get_raw(WITHDRAWALS_DONE).await?.is_some())
    }

    /// Record that every withdrawal recorded before was carried through.
    pub(crate) async fn set_withdrawals_done(&self, at: SystemTime) -> Result<(), HcpError> {
        Ok(self
            .entries
            .insert(WITHDRAWALS_DONE, &crate::clock::secs(at))
            .await?)
    }

    #[cfg(test)]
    pub(crate) async fn clear_withdrawals_done(&self) {
        self.entries.remove(WITHDRAWALS_DONE).await.unwrap();
    }

    async fn legacy_entries(&self) -> Result<Vec<EntryRecord>, HcpError> {
        let mut all: Vec<EntryRecord> = all_under(&self.entries, "entry:").await?;
        all.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(all)
    }

    // ---- notices (`hcp_notices`) ------------------------------------------

    /// A notice.
    pub async fn notice(&self, id: &NoticeId) -> Result<Option<NoticeRecord>, HcpError> {
        Ok(self.notices.get(notice_key(id)).await?)
    }

    /// Store or replace a notice.
    pub async fn put_notice(&self, rec: &NoticeRecord) -> Result<(), HcpError> {
        Ok(self.notices.insert(notice_key(&rec.notice_id), rec).await?)
    }

    /// A notice, read for [`replace_notice`](Self::replace_notice).
    pub async fn notice_for_update(
        &self,
        id: &NoticeId,
    ) -> Result<Option<Read<NoticeRecord>>, HcpError> {
        Ok(read_raw(&self.notices, notice_key(id))
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Replace the notice `read` with `new` only if it is unchanged since it
    /// was read (compare and set); `false` when another writer changed it.
    pub async fn replace_notice(
        &self,
        read: &Read<NoticeRecord>,
        new: &NoticeRecord,
    ) -> Result<bool, HcpError> {
        replace_if_unchanged(
            &self.notices,
            notice_key(&read.record.notice_id),
            read.raw.clone(),
            new,
        )
        .await
    }

    /// Every notice, oldest first.
    pub async fn notices(&self) -> Result<Vec<NoticeRecord>, HcpError> {
        let mut all: Vec<NoticeRecord> = all_under(&self.notices, "notice:").await?;
        all.sort_by_key(|a| a.first_attempt_at);
        Ok(all)
    }

    /// Every notice sent for `grant`, oldest first.
    pub async fn notices_for(&self, grant: &GrantId) -> Result<Vec<NoticeRecord>, HcpError> {
        let mut all: Vec<NoticeRecord> = all_under(&self.notices, "notice:").await?;
        all.retain(|n| &n.grant_id == grant);
        all.sort_by_key(|a| a.first_attempt_at);
        Ok(all)
    }

    // ---- removal notices (`hcp_holds`, `mcnotice:`) --------------------------

    /// The delivery of a removal notice on `thread_id`.
    pub async fn removal_notice(
        &self,
        thread_id: &str,
    ) -> Result<Option<RemovalNoticeDelivery>, HcpError> {
        Ok(self.holds.get(removal_notice_key(thread_id)).await?)
    }

    /// Store or replace the delivery of a removal notice.
    pub async fn put_removal_notice(&self, rec: &RemovalNoticeDelivery) -> Result<(), HcpError> {
        Ok(self
            .holds
            .insert(removal_notice_key(&rec.thread_id), rec)
            .await?)
    }

    /// A removal notice's delivery, read for
    /// [`replace_removal_notice`](Self::replace_removal_notice).
    pub async fn removal_notice_for_update(
        &self,
        thread_id: &str,
    ) -> Result<Option<Read<RemovalNoticeDelivery>>, HcpError> {
        Ok(read_raw(&self.holds, removal_notice_key(thread_id))
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Replace the delivery `read` with `new` only if it is unchanged since it
    /// was read (compare and set).
    pub async fn replace_removal_notice(
        &self,
        read: &Read<RemovalNoticeDelivery>,
        new: &RemovalNoticeDelivery,
    ) -> Result<bool, HcpError> {
        replace_if_unchanged(
            &self.holds,
            removal_notice_key(&read.record.thread_id),
            read.raw.clone(),
            new,
        )
        .await
    }

    /// Every removal notice delivery.
    pub async fn removal_notices(&self) -> Result<Vec<RemovalNoticeDelivery>, HcpError> {
        all_under(&self.holds, REMOVAL_NOTICE_PREFIX).await
    }

    /// Forget the delivery on `thread_id`.
    pub async fn remove_removal_notice(&self, thread_id: &str) -> Result<(), HcpError> {
        Ok(self.holds.remove(removal_notice_key(thread_id)).await?)
    }

    // ---- settings (`hcp_settings`) -----------------------------------------

    /// The Management Client set through `hcp/management-client/set`, as
    /// read, for a compare-and-set replacement.
    pub async fn management_client_for_update(
        &self,
    ) -> Result<Option<Read<ManagementClientRecord>>, HcpError> {
        Ok(read_raw(&self.settings, MANAGEMENT_CLIENT_KEY.to_owned())
            .await?
            .map(|(raw, record)| Read { raw, record }))
    }

    /// Record `new` as the Management Client if the row is still as `read`
    /// left it (`None`: still absent); `false` when another set got there
    /// first.
    pub async fn set_management_client(
        &self,
        read: Option<&Read<ManagementClientRecord>>,
        new: &ManagementClientRecord,
    ) -> Result<bool, HcpError> {
        match read {
            Some(read) => {
                replace_if_unchanged(
                    &self.settings,
                    MANAGEMENT_CLIENT_KEY.to_owned(),
                    read.raw.clone(),
                    new,
                )
                .await
            }
            None => Ok(self
                .settings
                .insert_if_absent(MANAGEMENT_CLIENT_KEY.to_owned(), new)
                .await?),
        }
    }
}

/// The rows whose key alone named an id now name it in the value too; rows
/// written before still read (`vta_keyspaces::layouts`: a store hiding its
/// keys cannot give an id back from the key).
#[cfg(test)]
mod value_named_ids {
    use super::*;
    use crate::tests::Harness;

    fn hold_key(thread: &str) -> HoldKey {
        HoldKey {
            thread_id: thread.to_owned(),
            issuer: Vid::new("did:example:agent"),
        }
    }

    #[tokio::test]
    async fn a_new_erased_marker_names_its_entry_in_the_value() {
        let h = Harness::new();
        let id = EntryId::new("urn:uuid:00000000-0000-4000-8000-0000000000e1");
        h.stores
            .erase_restored(std::slice::from_ref(&id))
            .await
            .unwrap();
        let raw = h.stores.entries.get_raw(erased_key(&id)).await.unwrap();
        let row: ErasedRow = serde_json::from_slice(&raw.unwrap()).unwrap();
        assert_eq!(row.id, id);
        assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id]);
    }

    #[tokio::test]
    async fn the_erased_markers_id_is_read_from_the_value_not_the_key() {
        let h = Harness::new();
        let id = EntryId::new("urn:uuid:00000000-0000-4000-8000-0000000000e2");
        // A key that says something else: the value is what is read.
        h.stores
            .entries
            .insert(format!("{ERASED_PREFIX}rekeyed"), &ErasedRow::now(&id))
            .await
            .unwrap();
        assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id]);
    }

    #[tokio::test]
    async fn an_erased_marker_from_before_the_value_named_its_entry_still_reads() {
        let h = Harness::new();
        let id = EntryId::new("urn:uuid:00000000-0000-4000-8000-0000000000e3");
        // The old format: a bare timestamp, the id only in the key.
        h.stores
            .entries
            .insert(erased_key(&id), &crate::clock::rfc3339(crate::clock::now()))
            .await
            .unwrap();
        assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id.clone()]);
        assert!(h.stores.is_erased(&id).await.unwrap());
        // A restore's pass keeps the old marker as it is and still erases.
        assert_eq!(
            h.stores
                .erase_restored(std::slice::from_ref(&id))
                .await
                .unwrap(),
            0
        );
        assert_eq!(h.stores.erased_ids().await.unwrap(), vec![id]);
    }

    #[tokio::test]
    async fn a_new_consent_row_names_its_digest_in_the_value() {
        let h = Harness::new();
        let key = hold_key("t-consent-new");
        h.stores.put_consent_hold("d-new", &key).await.unwrap();
        let raw = h.stores.holds.get_raw(consent_key("d-new")).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw.unwrap()).unwrap();
        assert_eq!(v["digest"], "d-new");
        // Still a HoldKey to a reader that knows nothing of the digest.
        let bare: HoldKey = serde_json::from_value(v).unwrap();
        assert_eq!(bare, key);
        assert_eq!(
            h.stores.consent_hold("d-new").await.unwrap(),
            Some(key.clone())
        );
        assert_eq!(
            h.stores.consent_holds().await.unwrap(),
            vec![("d-new".to_owned(), key)]
        );
    }

    #[tokio::test]
    async fn the_consent_rows_digest_is_read_from_the_value_not_the_key() {
        let h = Harness::new();
        let key = hold_key("t-consent-value");
        let row = ConsentRow {
            key: key.clone(),
            digest: Some("d-value".into()),
        };
        h.stores
            .holds
            .insert("consent:rekeyed", &row)
            .await
            .unwrap();
        assert_eq!(
            h.stores.consent_holds().await.unwrap(),
            vec![("d-value".to_owned(), key)]
        );
    }

    #[tokio::test]
    async fn a_consent_row_from_before_the_value_named_its_digest_still_reads() {
        let h = Harness::new();
        let key = hold_key("t-consent-old");
        // The old format: a bare HoldKey, the digest only in the key.
        h.stores
            .holds
            .insert(consent_key("d-old"), &key)
            .await
            .unwrap();
        assert_eq!(
            h.stores.consent_hold("d-old").await.unwrap(),
            Some(key.clone())
        );
        assert_eq!(
            h.stores.consent_holds().await.unwrap(),
            vec![("d-old".to_owned(), key)]
        );
    }

    /// An `erased:` marker and an `issued:` renewal row as chrono's serde
    /// wrote them still read, and are written the same.
    #[tokio::test]
    async fn erased_and_renewal_rows_read_and_write_as_chrono_wrote_them() {
        let json = r#"{"id":"urn:uuid:e","at":"2026-12-16T09:30:15.123456789Z"}"#;
        let row: ErasedRow = serde_json::from_str(json).unwrap();
        assert_eq!(serde_json::to_string(&row).unwrap(), json);

        let h = Harness::new();
        let id = GrantId::new("urn:uuid:g");
        let chrono_written = "2026-12-16T09:30:15.500Z";
        h.stores
            .grants
            .insert(renewed_key(&id), &chrono_written)
            .await
            .unwrap();
        let at = h.stores.last_renewed(&id).await.unwrap().unwrap();
        assert_eq!(at, crate::clock::parse(chrono_written).unwrap());
        h.stores.record_renewal(&id, at).await.unwrap();
        let raw = h
            .stores
            .grants
            .get_raw(renewed_key(&id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(raw, format!("\"{chrono_written}\"").into_bytes());
        // A row that is not an instant is corrupt, never a renewal.
        h.stores
            .grants
            .insert(renewed_key(&id), &"yesterday")
            .await
            .unwrap();
        assert!(h.stores.last_renewed(&id).await.is_err());
    }
}
