//! [`HcpStores`]: the HCP keyspaces, and the reads and writes over them
//! (hcp.md §10).
//!
//! Every keyspace is opened by its `vta_keyspaces::HCP_*` const, never a
//! literal. Key formats are this module's, in one place:
//!
//! | Keyspace | Key | Value |
//! |---|---|---|
//! | `hcp_grants` | `grant:<grantId>` | [`GrantRecord`] |
//! | `hcp_grants` | `client:<vid>` | [`ClientRegistration`] |
//! | `hcp_tokens` | `token:<sha256 hex>` | [`TokenRecord`] |
//! | `hcp_tombstones` | `tomb:<grantId>` | [`Tombstone`] |
//! | `hcp_holds` | `hold:<threadId>\0<issuer>` | [`HoldRecord`] |
//! | `hcp_entries` | `entry:<entryId>` | [`EntryRecord`] |
//! | `hcp_notices` | `notice:<noticeId>` | [`NoticeRecord`] |
//! | `hcp_audit_index` | see [`crate::events`] | index rows |
//!
//! A tombstone is written with `insert_if_absent` and never removed: the first
//! revocation's time stands, and a repeat revoke finds it (`hcp/grants/revoke`,
//! "Repeated requests").

use vti_common::store::{KeyspaceHandle, Store};

use crate::ctx::Vid;
use crate::error::HcpError;
use crate::model::{
    ClientRegistration, EntryId, EntryRecord, GrantId, GrantRecord, HoldKey, HoldRecord, NoticeId,
    NoticeRecord, TokenRecord, Tombstone,
};
use crate::token::TokenHash;

/// The HCP keyspace handles.
#[derive(Clone)]
pub struct HcpStores {
    grants: KeyspaceHandle,
    tokens: KeyspaceHandle,
    tombstones: KeyspaceHandle,
    holds: KeyspaceHandle,
    entries: KeyspaceHandle,
    directives: KeyspaceHandle,
    notices: KeyspaceHandle,
    audit_index: KeyspaceHandle,
}

impl HcpStores {
    /// Open every HCP keyspace of `store` by its `vta_keyspaces` const.
    pub fn open(store: &Store) -> Result<Self, HcpError> {
        Ok(Self {
            grants: store.keyspace(vta_keyspaces::HCP_GRANTS)?,
            tokens: store.keyspace(vta_keyspaces::HCP_TOKENS)?,
            tombstones: store.keyspace(vta_keyspaces::HCP_TOMBSTONES)?,
            holds: store.keyspace(vta_keyspaces::HCP_HOLDS)?,
            entries: store.keyspace(vta_keyspaces::HCP_ENTRIES)?,
            directives: store.keyspace(vta_keyspaces::HCP_DIRECTIVES)?,
            notices: store.keyspace(vta_keyspaces::HCP_NOTICES)?,
            audit_index: store.keyspace(vta_keyspaces::HCP_AUDIT_INDEX)?,
        })
    }

    /// `hcp_directives` (V1; nothing writes it in V0).
    #[must_use]
    pub fn directives(&self) -> &KeyspaceHandle {
        &self.directives
    }

    /// `hcp_audit_index`, for [`crate::events`].
    #[must_use]
    pub fn audit_index(&self) -> &KeyspaceHandle {
        &self.audit_index
    }

    // ---- grants and registrations (`hcp_grants`) --------------------------

    /// A grant.
    pub async fn grant(&self, id: &GrantId) -> Result<Option<GrantRecord>, HcpError> {
        let _ = (&self.grants, id);
        todo!("A2 phase 2")
    }

    /// Store a newly issued grant; `false` if the id is taken.
    pub async fn insert_grant(&self, rec: &GrantRecord) -> Result<bool, HcpError> {
        let _ = rec;
        todo!("A2 phase 2")
    }

    /// Every grant, newest first (for the summary and the audit read).
    pub async fn grants(&self) -> Result<Vec<GrantRecord>, HcpError> {
        todo!("A2 phase 2")
    }

    /// A client's registration.
    pub async fn client(&self, client: &Vid) -> Result<Option<ClientRegistration>, HcpError> {
        let _ = client;
        todo!("A2 phase 2")
    }

    /// Record a client's registration; the first one stands.
    pub async fn register_client(&self, reg: &ClientRegistration) -> Result<bool, HcpError> {
        let _ = reg;
        todo!("A2 phase 2")
    }

    // ---- tokens (`hcp_tokens`) ---------------------------------------------

    /// The token row for a presented token's hash.
    pub async fn token(&self, hash: &TokenHash) -> Result<Option<TokenRecord>, HcpError> {
        let _ = (&self.tokens, hash);
        todo!("A2 phase 2")
    }

    /// Store a freshly minted token's hash.
    pub async fn insert_token(&self, hash: &TokenHash, rec: &TokenRecord) -> Result<(), HcpError> {
        let _ = (hash, rec);
        todo!("A2 phase 2")
    }

    // ---- tombstones (`hcp_tombstones`) -------------------------------------

    /// The grant's tombstone, if revoked.
    pub async fn tombstone(&self, id: &GrantId) -> Result<Option<Tombstone>, HcpError> {
        let _ = (&self.tombstones, id);
        todo!("A2 phase 2")
    }

    /// Tombstone a grant. `false` when it was already revoked (the first
    /// tombstone stands).
    pub async fn insert_tombstone(&self, tomb: &Tombstone) -> Result<bool, HcpError> {
        let _ = tomb;
        todo!("A2 phase 2")
    }

    // ---- holds (`hcp_holds`) ----------------------------------------------

    /// A hold.
    pub async fn hold(&self, key: &HoldKey) -> Result<Option<HoldRecord>, HcpError> {
        let _ = (&self.holds, key);
        todo!("A2 phase 2")
    }

    /// Store or replace a hold.
    pub async fn put_hold(&self, rec: &HoldRecord) -> Result<(), HcpError> {
        let _ = rec;
        todo!("A2 phase 2")
    }

    /// Every hold on `thread_id`, whatever its issuer (a document on a held
    /// thread from another issuer is refused, rule 3).
    pub async fn holds_on_thread(&self, thread_id: &str) -> Result<Vec<HoldRecord>, HcpError> {
        let _ = thread_id;
        todo!("A2 phase 2")
    }

    // ---- entries (`hcp_entries`) ------------------------------------------

    /// An entry.
    pub async fn entry(&self, id: &EntryId) -> Result<Option<EntryRecord>, HcpError> {
        let _ = (&self.entries, id);
        todo!("A2 phase 2")
    }

    /// Store a new entry; `false` if the id is taken.
    pub async fn insert_entry(&self, rec: &EntryRecord) -> Result<bool, HcpError> {
        let _ = rec;
        todo!("A2 phase 2")
    }

    /// Every entry.
    pub async fn entries(&self) -> Result<Vec<EntryRecord>, HcpError> {
        todo!("A2 phase 2")
    }

    // ---- notices (`hcp_notices`) ------------------------------------------

    /// A notice.
    pub async fn notice(&self, id: &NoticeId) -> Result<Option<NoticeRecord>, HcpError> {
        let _ = (&self.notices, id);
        todo!("A2 phase 2")
    }

    /// Store or replace a notice.
    pub async fn put_notice(&self, rec: &NoticeRecord) -> Result<(), HcpError> {
        let _ = rec;
        todo!("A2 phase 2")
    }

    /// Every notice sent for `grant`, oldest first.
    pub async fn notices_for(&self, grant: &GrantId) -> Result<Vec<NoticeRecord>, HcpError> {
        let _ = grant;
        todo!("A2 phase 2")
    }
}
