//! Keeping grants across a restart (design note §3.5).
//!
//! A [`GrantStore`] keeps one [`GrantRecord`] per handle through `vta-sdk`'s
//! sealed-record API ([`RecordStore`]), which knows nothing of HCP: the backend
//! choice, the seal key on the plaintext file backend, the nonce and the
//! binding of a record to its key are all that API's.
//!
//! - **Surviving a restart** means a temporary grant is used again after the
//!   restart until it expires. Then the person connects again.
//! - A **persistent** grant's record holds no token: the client's key renews
//!   it ([`HcpClient::restore_grants`](crate::HcpClient::restore_grants) does,
//!   and a renewal refused for good ends the handle).
//! - The record is written before a grant is reported as granted. After a
//!   restart each grant is read at the VTA (`hcp/grants/read-own`) before it is
//!   served from; a revocation that arrived meanwhile ends the handle, and so
//!   does a record that cannot be read.

use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_sdk::session::{RecordError, RecordStore};
use zeroize::Zeroizing;

/// What is kept for one grant handle. Its `Debug` never prints the token.
#[derive(PartialEq)]
#[non_exhaustive]
pub struct GrantRecord {
    /// The handle.
    pub handle: String,
    /// The VTA that granted it.
    pub vta_did: String,
    /// The thread the request was made on.
    pub thread_id: String,
    /// The grant's id.
    pub grant_id: String,
    /// The grant as the VTA answered it, without its token.
    pub grant: Value,
    /// Whether the VTA has answered under this record since it was written:
    /// false as written at the grant, true once a restart has read it back.
    pub confirmed: bool,
    /// The person elected persistence.
    pub persistent: bool,
    /// The token. `None` for a persistent grant: the client's key renews it.
    pub token: Option<String>,
    /// When the token runs out (RFC 3339).
    pub token_expires_at: String,
}

impl std::fmt::Debug for GrantRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantRecord")
            .field("handle", &self.handle)
            .field("vta_did", &self.vta_did)
            .field("thread_id", &self.thread_id)
            .field("grant_id", &self.grant_id)
            .field("confirmed", &self.confirmed)
            .field("persistent", &self.persistent)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("token_expires_at", &self.token_expires_at)
            .finish_non_exhaustive()
    }
}

impl GrantRecord {
    fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, GrantStoreError> {
        let value = json!({
            "v": 1,
            "handle": self.handle,
            "vtaDid": self.vta_did,
            "threadId": self.thread_id,
            "grantId": self.grant_id,
            "grant": self.grant,
            "confirmed": self.confirmed,
            "persistent": self.persistent,
            "token": self.token,
            "tokenExpiresAt": self.token_expires_at,
        });
        serde_json::to_vec(&value)
            .map(Zeroizing::new)
            .map_err(|e| GrantStoreError::Unreadable(e.to_string()))
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, GrantStoreError> {
        let bad = |what: &str| GrantStoreError::Unreadable(what.to_string());
        let v: Value = serde_json::from_slice(bytes).map_err(|_| bad("not JSON"))?;
        if v.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(bad("an unknown version"));
        }
        let text = |name: &str| {
            v.get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| bad(&format!("no `{name}`")))
        };
        let flag = |name: &str| {
            v.get(name)
                .and_then(Value::as_bool)
                .ok_or_else(|| bad(&format!("no `{name}`")))
        };
        let persistent = flag("persistent")?;
        let token = match v.get("token") {
            Some(Value::String(t)) => Some(t.clone()),
            Some(Value::Null) | None => None,
            _ => return Err(bad("an unreadable `token`")),
        };
        // A temporary grant is nothing without its token.
        if token.is_none() && !persistent {
            return Err(bad("a temporary grant with no token"));
        }
        Ok(Self {
            handle: text("handle")?,
            vta_did: text("vtaDid")?,
            thread_id: text("threadId")?,
            grant_id: text("grantId")?,
            grant: v.get("grant").cloned().ok_or_else(|| bad("no `grant`"))?,
            confirmed: flag("confirmed")?,
            persistent,
            token,
            token_expires_at: text("tokenExpiresAt")?,
        })
    }
}

/// Why a grant record was not kept, or could not be read.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GrantStoreError {
    /// The store would hold the record in the clear and has no seal key:
    /// nothing was written, and after a restart the person connects again.
    #[error("{0}")]
    NotKept(RecordError),
    /// A record is there but cannot be read.
    #[error("a grant record cannot be read: {0}")]
    Unreadable(String),
}

/// Where a client keeps its grants: a [`RecordStore`] and the VTA the grants
/// are from. One store may serve several VTAs; each client sees its own.
#[derive(Clone)]
pub struct GrantStore {
    records: Arc<RecordStore>,
    vta_did: String,
    /// Serializes the read-modify-write of the index.
    index_lock: Arc<Mutex<()>>,
}

impl std::fmt::Debug for GrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantStore")
            .field("vta_did", &self.vta_did)
            .field("records", &self.records)
            .finish()
    }
}

impl GrantStore {
    /// A store of the grants from `vta_did` in `records`.
    pub fn new(records: Arc<RecordStore>, vta_did: impl Into<String>) -> Self {
        Self {
            records,
            vta_did: vta_did.into(),
            index_lock: Arc::default(),
        }
    }

    /// Whether a record can be written now (a secret store, or a seal key).
    pub fn can_keep(&self) -> bool {
        self.records.can_keep()
    }

    fn record_key(&self, handle: &str) -> String {
        format!("hcp-grant:{}:{handle}", self.vta_did)
    }

    fn index_key(&self) -> String {
        format!("hcp-grants:{}", self.vta_did)
    }

    fn handles(&self) -> Result<Vec<String>, GrantStoreError> {
        let Some(bytes) = self
            .records
            .get(&self.index_key())
            .map_err(|e| GrantStoreError::Unreadable(e.to_string()))?
        else {
            return Ok(Vec::new());
        };
        serde_json::from_slice::<Vec<String>>(&bytes)
            .map_err(|_| GrantStoreError::Unreadable("the index".into()))
    }

    fn write_handles(&self, handles: &[String]) -> Result<(), GrantStoreError> {
        let bytes =
            serde_json::to_vec(handles).map_err(|e| GrantStoreError::Unreadable(e.to_string()))?;
        self.records
            .put(&self.index_key(), &bytes)
            .map_err(GrantStoreError::NotKept)
    }

    /// Write `record`, replacing the one for its handle. The record goes in
    /// first and the index second, so a crash between them leaves a record no
    /// restart finds (and so never serves), not an index entry with no record.
    pub fn put(&self, record: &GrantRecord) -> Result<(), GrantStoreError> {
        let _guard = self.index_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.records
            .put(&self.record_key(&record.handle), &record.to_bytes()?)
            .map_err(GrantStoreError::NotKept)?;
        let mut handles = self.handles().unwrap_or_default();
        if !handles.contains(&record.handle) {
            handles.push(record.handle.clone());
            self.write_handles(&handles)?;
        }
        Ok(())
    }

    /// Forget the record for `handle`.
    pub fn remove(&self, handle: &str) {
        let _guard = self.index_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(mut handles) = self.handles()
            && handles.contains(&handle.to_string())
        {
            handles.retain(|h| h != handle);
            let _ = self.write_handles(&handles);
        }
        self.records.remove(&self.record_key(handle));
    }

    /// Every handle with a record, and the record or why it cannot be read.
    /// An index that cannot be read is no handles at all.
    pub fn load_all(&self) -> Vec<(String, Result<GrantRecord, GrantStoreError>)> {
        let handles = match self.handles() {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!(error = %e, "hcp client: the grant index cannot be read");
                return Vec::new();
            }
        };
        handles
            .into_iter()
            .map(|handle| {
                let record = match self.records.get(&self.record_key(&handle)) {
                    Ok(Some(bytes)) => GrantRecord::from_bytes(&bytes).and_then(|r| {
                        // A record belongs to the handle and VTA it is under.
                        if r.handle == handle && r.vta_did == self.vta_did {
                            Ok(r)
                        } else {
                            Err(GrantStoreError::Unreadable("it names another grant".into()))
                        }
                    }),
                    Ok(None) => Err(GrantStoreError::Unreadable("it is missing".into())),
                    Err(e) => Err(GrantStoreError::Unreadable(e.to_string())),
                };
                (handle, record)
            })
            .collect()
    }
}
