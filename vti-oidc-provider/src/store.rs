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
//! | [`AUTHZ_REQUESTS`] | 128-bit id (the cookie); `<id>:bind`, `<id>:approval` | claim + decision windows + 60 s |
//! | [`OOB_BINDINGS`] | `auth/oob` request id | as `AUTHZ_REQUESTS` |
//! | [`CODES`] | SHA-256 of the code | 60 s (a used code is kept, so reuse is detected) |
//! | [`SESSIONS`] | SHA-256 of the session cookie value | until its end |
//! | [`ACCESS_TOKENS`] | SHA-256 of the token | 600 s |
//! | [`REFRESH_TOKENS`] | SHA-256 of the token | at most 8 h, at most `not_after` |
//! | [`VTC_SUBJECTS`] | `c:<continuity id>`, `d:<did>` | **durable** (VTC admission only) |
//! | [`LOGOUT_SESSIONS`] | `<sid>:<client id>` | the client's `backchannel_logout_session_secs` after its last ID token |
//!
//! **No token, code or secret is stored in clear**: a row is keyed by
//! [`digest_key`] of the value the client holds. Everything here is ephemeral
//! except [`VTC_SUBJECTS`], which ties a member's `sub` to their continuity and
//! is backed up with the secret store. The secret store (the subject secret
//! above all) and the allow list (a file) must be backed up too. The sweeper that removes
//! expired rows every 60 s arrives with the endpoints (task 1d).

use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vti_common::config::StoreConfig;
use vti_common::error::AppError;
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
/// What each client with a back-channel logout URI was given, per provider
/// session (plan step 5; `crate::logout`).
pub const LOGOUT_SESSIONS: &str = "logout_sessions";

/// The continuity ledger of VTC admission (`vtc::continuity`, note §5). The
/// only durable keyspace: lose it and members who rotated get a new `sub`.
pub const VTC_SUBJECTS: &str = "vtc_subjects";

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
    VTC_SUBJECTS,
    LOGOUT_SESSIONS,
];

/// The key of a row for a secret value the client holds: the lowercase hex of
/// its SHA-256. The value itself is never stored.
pub fn digest_key(value: &str) -> Vec<u8> {
    hex::encode(Sha256::digest(value.as_bytes())).into_bytes()
}

/// An authorization request (`authz_requests`, key: its id).
///
/// What the app asked for. Who approved, and which `auth/oob` request is bound
/// to it, are rows of their own under the same keyspace ([`AuthzBinding`] at
/// `<id>:bind`, [`AuthzApproval`] at `<id>:approval`): each is written with
/// `insert_if_absent`, which is the first-and-only compare-and-set that note
/// §3.2 rules 3 and 5 ask for (the store has no in-place compare-and-set, and
/// two rows give the same guarantee, atomically). The PKCE challenge and
/// `state` are not secrets, but the record is still not printed by `Debug`.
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
    /// When the request, its cookie and its rows stop being live, in Unix
    /// seconds: `CLAIM_WINDOW_SECS + DECISION_WINDOW_SECS` plus a 60 s margin
    /// after it was made (note §3.2 rule 2).
    pub expires_at: u64,
}

impl std::fmt::Debug for AuthzRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthzRequest")
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// The `auth/oob` request bound to an authorization request (`<id>:bind`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzBinding {
    /// The `auth/oob` request id.
    pub request_id: String,
}

/// What a wallet (or a live session) approved for an authorization request
/// (`<id>:approval`). Written once: a second approval cannot replace it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzApproval {
    /// The DID that signed in.
    pub did: String,
    /// The latest moment the approval can be used, in Unix seconds (the
    /// grant's `sessionEndsAt`).
    pub not_after: u64,
    /// When the person authenticated, in Unix seconds.
    pub auth_time: u64,
    /// The provider session this sign-in belongs to (`sid`, back-channel
    /// logout). Empty on a row written before step 5: no `sid` is issued for it.
    #[serde(default)]
    pub sid: String,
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
    /// The session id given to clients as `sid` (not the cookie's value, which
    /// is a secret). Empty on a row written before step 5.
    #[serde(default)]
    pub sid: String,
}

/// An access token (`access_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessTokenRecord {
    /// The authorization request (the grant) it was issued under.
    pub session_id: String,
    /// The client it was issued to.
    pub client_id: String,
    /// Expiry, in Unix seconds.
    pub expires_at: u64,
    /// The family it belongs to: every token that descends from one code.
    pub family_id: String,
    /// The signed-in DID, asked about again at every use.
    pub did: String,
    /// When the person authenticated, in Unix seconds.
    pub auth_time: u64,
    /// The latest moment the grant can be used (the wallet approval's `not_after`).
    pub not_after: u64,
}

/// A refresh token (`refresh_tokens`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshTokenRecord {
    /// The authorization request (the grant) it was issued under.
    pub session_id: String,
    /// The client it was issued to.
    pub client_id: String,
    /// The rotation family: reuse of a spent member revokes the family.
    pub family_id: String,
    /// Expiry, in Unix seconds: the family's, never extended by a rotation.
    pub expires_at: u64,
    /// The signed-in DID, asked about again at every use.
    pub did: String,
    /// When the person authenticated, in Unix seconds (kept by every refresh).
    pub auth_time: u64,
    /// The latest moment the grant can be used.
    pub not_after: u64,
    /// The provider session's `sid` (kept by every refresh).
    #[serde(default)]
    pub sid: String,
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
    vtc_subjects: KeyspaceHandle,
    logout_sessions: KeyspaceHandle,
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
            vtc_subjects: ks(VTC_SUBJECTS)?,
            logout_sessions: ks(LOGOUT_SESSIONS)?,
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
    /// The VTC continuity ledger.
    pub fn vtc_subjects(&self) -> &KeyspaceHandle {
        &self.vtc_subjects
    }
    /// What each client with a logout URI was given (plan step 5).
    pub fn logout_sessions(&self) -> &KeyspaceHandle {
        &self.logout_sessions
    }
}

/// The key of an authorization request's binding row.
fn bind_key(authz_id: &str) -> String {
    format!("{authz_id}:bind")
}

/// The key of an authorization request's approval row.
fn approval_key(authz_id: &str) -> String {
    format!("{authz_id}:approval")
}

/// Whether `value` has the shape of an authorization request id (128 random
/// bits as unpadded base64url). A cookie is attacker-controlled, so it is
/// checked before it names a row.
pub fn is_authz_id(value: &str) -> bool {
    value.len() == 22
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl ProviderStore {
    /// Store a new authorization request under `id`.
    pub async fn put_authz(&self, id: &str, request: &AuthzRequest) -> Result<(), AppError> {
        self.authz_requests.insert(id, request).await
    }

    /// The authorization request `id`, if it exists and is still live at `now`.
    pub async fn live_authz(&self, id: &str, now: u64) -> Result<Option<AuthzRequest>, AppError> {
        if !is_authz_id(id) {
            return Ok(None);
        }
        let row: Option<AuthzRequest> = self.authz_requests.get(id).await?;
        Ok(row.filter(|r| now < r.expires_at))
    }

    /// The `auth/oob` request bound to `authz_id`, if any.
    pub async fn authz_binding(&self, authz_id: &str) -> Result<Option<String>, AppError> {
        let row: Option<AuthzBinding> = self.authz_requests.get(bind_key(authz_id)).await?;
        Ok(row.map(|b| b.request_id))
    }

    /// Bind `request_id` to `authz_id` only if none is bound yet. `true` for
    /// exactly one of any number of racing callers.
    pub async fn bind_authz(&self, authz_id: &str, request_id: &str) -> Result<bool, AppError> {
        self.authz_requests
            .insert_if_absent(
                bind_key(authz_id),
                &AuthzBinding {
                    request_id: request_id.to_string(),
                },
            )
            .await
    }

    /// The approval recorded for `authz_id`, if any.
    pub async fn authz_approval(&self, authz_id: &str) -> Result<Option<AuthzApproval>, AppError> {
        self.authz_requests.get(approval_key(authz_id)).await
    }

    /// Record `approval` for `authz_id` only if none is recorded. `true` for
    /// exactly one of any number of racing callers.
    pub async fn approve_authz(
        &self,
        authz_id: &str,
        approval: &AuthzApproval,
    ) -> Result<bool, AppError> {
        self.authz_requests
            .insert_if_absent(approval_key(authz_id), approval)
            .await
    }

    /// Write `oob_bindings[request_id] = authz_id` only if none is set.
    pub async fn bind_oob_request(
        &self,
        request_id: &str,
        authz_id: &str,
    ) -> Result<bool, AppError> {
        self.oob_bindings
            .insert_raw_if_absent(request_id, authz_id.as_bytes().to_vec())
            .await
    }

    /// The authorization request id `request_id` was bound to.
    pub async fn oob_request_binding(&self, request_id: &str) -> Result<Option<String>, AppError> {
        Ok(self
            .oob_bindings
            .get_raw(request_id)
            .await?
            .and_then(|b| String::from_utf8(b).ok()))
    }

    /// Store a session under the digest of its cookie value.
    pub async fn put_session(
        &self,
        cookie_value: &str,
        session: &SessionRecord,
    ) -> Result<(), AppError> {
        self.sessions
            .insert(digest_key(cookie_value), session)
            .await
    }

    /// The session a cookie value names, if the row exists and has not ended.
    pub async fn live_session(
        &self,
        cookie_value: &str,
        now: u64,
    ) -> Result<Option<SessionRecord>, AppError> {
        let row: Option<SessionRecord> = self.sessions.get(digest_key(cookie_value)).await?;
        Ok(row.filter(|s| now < s.ends_at))
    }

    /// Delete the session a cookie value names.
    pub async fn delete_session(&self, cookie_value: &str) -> Result<(), AppError> {
        self.sessions.remove(digest_key(cookie_value)).await
    }
}

#[cfg(test)]
mod tests;
