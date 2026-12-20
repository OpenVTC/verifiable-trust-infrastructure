//! The provider's stored state (plan §1.3).
//!
//! One embedded fjall store (`vti_common::store`, the store the VTA and VTC use)
//! under `<data_dir>/store`. Keyspaces are named as `const`s here and opened
//! through [`ProviderStore`]; the row types are the table of §1.3.
//!
//! # What is kept, and for how long
//!
//! | keyspace | key | lifetime |
//! |---|---|---|
//! | [`OOB_RECORDS`] | `auth/oob` request id | the library's |
//! | [`OOB_ACCEPTED_IDS`] | document id | the library's |
//! | [`AUTHZ_REQUESTS`] | 128-bit id (the cookie) | claim + decision windows + 60 s |
//! | [`OOB_BINDINGS`] | `auth/oob` request id | as `AUTHZ_REQUESTS` |
//! | [`CODES`] | SHA-256 of the code | 60 s (a used code is kept, so reuse is detected) |
//! | [`SESSIONS`] | SHA-256 of the session cookie value | until its end |
//! | [`ACCESS_TOKENS`] | SHA-256 of the token | 600 s |
//! | [`REFRESH_TOKENS`] | SHA-256 of the token | at most 8 h, at most `not_after` |
//!
//! **No token, code or secret is stored in clear**: a row is keyed by
//! [`digest_key`] of the value the client holds. Everything here is ephemeral:
//! nothing needs a backup. The secret store (the subject secret above all) and
//! the allow list (a file) are what must be backed up. The sweeper that removes
//! expired rows every 60 s arrives with the endpoints (task 1d).

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vti_common::config::StoreConfig;
use vti_common::store::{KeyspaceHandle, Store};

/// `vti-oob-server`'s request records.
pub const OOB_RECORDS: &str = "oob_records";
/// The accepted-document-id record of `vti-oob-server`.
pub const OOB_ACCEPTED_IDS: &str = "oob_accepted_ids";
/// An authorization request waiting for, or holding, a wallet's approval.
pub const AUTHZ_REQUESTS: &str = "authz_requests";
/// The binding of an `auth/oob` request to the authorization request (and so
/// the browser) that started it (note §3.2 rule 3).
pub const OOB_BINDINGS: &str = "oob_bindings";
/// Authorization codes, by digest.
pub const CODES: &str = "codes";
/// Provider sessions, by the digest of their cookie value.
pub const SESSIONS: &str = "sessions";
/// Access tokens, by digest.
pub const ACCESS_TOKENS: &str = "access_tokens";
/// Refresh tokens, by digest.
pub const REFRESH_TOKENS: &str = "refresh_tokens";

/// Every keyspace the provider opens.
pub const ALL: &[&str] = &[
    OOB_RECORDS,
    OOB_ACCEPTED_IDS,
    AUTHZ_REQUESTS,
    OOB_BINDINGS,
    CODES,
    SESSIONS,
    ACCESS_TOKENS,
    REFRESH_TOKENS,
];

/// The key of a row for a secret value the client holds: the lowercase hex of
/// its SHA-256. The value itself is never stored.
pub fn digest_key(value: &str) -> Vec<u8> {
    hex::encode(Sha256::digest(value.as_bytes())).into_bytes()
}

/// An authorization request (`authz_requests`).
///
/// Holds what the app asked for and, once a wallet approves, who approved. The
/// PKCE challenge and `state` are not secrets, but the record is still not
/// printed by `Debug`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzRequest {
    /// The registered client.
    pub client_id: String,
    /// The redirect URI, already matched exactly against the client's list.
    pub redirect_uri: String,
    /// The app's `state`, returned verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// The app's `nonce`, echoed in the ID token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The PKCE challenge (S256 only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge: Option<String>,
    /// `max_age`, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u64>,
    /// The DID a wallet approved, once one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_did: Option<String>,
    /// The latest moment the approval can be used, in Unix seconds.
    pub not_after: u64,
    /// When the person authenticated, in Unix seconds, once they have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
}

impl std::fmt::Debug for AuthzRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthzRequest")
            .field("client_id", &self.client_id)
            .field("approved", &self.approved_did.is_some())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// An authorization code (`codes`). A used code is kept, not deleted, so a
/// second use is detected and revokes what the first issued.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeRecord {
    /// The authorization request the code was issued for.
    pub authz_request_id: String,
    /// When it was issued, in Unix seconds.
    pub issued_at: u64,
    /// Whether it has been exchanged.
    #[serde(default)]
    pub used: bool,
}

/// A provider session (`sessions`; note §3.7).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionRecord {
    /// The signed-in DID.
    pub did: String,
    /// The clients the person has confirmed in this session.
    #[serde(default)]
    pub confirmed_client_ids: Vec<String>,
    /// When the person authenticated, in Unix seconds.
    pub auth_time: u64,
    /// The end of the session, in Unix seconds: at most `auth_time` +
    /// `session_max_secs`, and at most the wallet approval's `not_after`.
    pub ends_at: u64,
}

/// An access token (`access_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessTokenRecord {
    /// The session digest key it was issued under.
    pub session_id: String,
    /// The client it was issued to.
    pub client_id: String,
    /// Expiry, in Unix seconds.
    pub expires_at: u64,
}

/// A refresh token (`refresh_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshTokenRecord {
    /// The session digest key it was issued under.
    pub session_id: String,
    /// The client it was issued to.
    pub client_id: String,
    /// The rotation family: reuse of a spent member revokes the family.
    pub family_id: String,
    /// Expiry, in Unix seconds.
    pub expires_at: u64,
}

/// The provider's keyspaces.
#[derive(Clone)]
pub struct ProviderStore {
    oob_records: KeyspaceHandle,
    oob_accepted_ids: KeyspaceHandle,
    authz_requests: KeyspaceHandle,
    oob_bindings: KeyspaceHandle,
    codes: KeyspaceHandle,
    sessions: KeyspaceHandle,
    access_tokens: KeyspaceHandle,
    refresh_tokens: KeyspaceHandle,
}

impl ProviderStore {
    /// Open (or create) the store under `<data_dir>/store`.
    pub fn open(data_dir: &Path) -> anyhow::Result<Self> {
        let store = Store::open(&StoreConfig {
            data_dir: data_dir.join("store"),
        })
        .map_err(|e| anyhow::anyhow!("open the provider store: {e}"))?;
        Self::from_store(&store)
    }

    /// The keyspaces of an already-open store.
    pub fn from_store(store: &Store) -> anyhow::Result<Self> {
        let ks = |name: &str| {
            store
                .keyspace(name)
                .map_err(|e| anyhow::anyhow!("open keyspace {name}: {e}"))
        };
        Ok(Self {
            oob_records: ks(OOB_RECORDS)?,
            oob_accepted_ids: ks(OOB_ACCEPTED_IDS)?,
            authz_requests: ks(AUTHZ_REQUESTS)?,
            oob_bindings: ks(OOB_BINDINGS)?,
            codes: ks(CODES)?,
            sessions: ks(SESSIONS)?,
            access_tokens: ks(ACCESS_TOKENS)?,
            refresh_tokens: ks(REFRESH_TOKENS)?,
        })
    }

    /// `vti-oob-server`'s request records.
    pub fn oob_records(&self) -> &KeyspaceHandle {
        &self.oob_records
    }
    /// The accepted-document-id record.
    pub fn oob_accepted_ids(&self) -> &KeyspaceHandle {
        &self.oob_accepted_ids
    }
    /// Authorization requests.
    pub fn authz_requests(&self) -> &KeyspaceHandle {
        &self.authz_requests
    }
    /// Request-to-authorization bindings.
    pub fn oob_bindings(&self) -> &KeyspaceHandle {
        &self.oob_bindings
    }
    /// Authorization codes.
    pub fn codes(&self) -> &KeyspaceHandle {
        &self.codes
    }
    /// Provider sessions.
    pub fn sessions(&self) -> &KeyspaceHandle {
        &self.sessions
    }
    /// Access tokens.
    pub fn access_tokens(&self) -> &KeyspaceHandle {
        &self.access_tokens
    }
    /// Refresh tokens.
    pub fn refresh_tokens(&self) -> &KeyspaceHandle {
        &self.refresh_tokens
    }
}

#[cfg(test)]
mod tests;
