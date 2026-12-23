//! The rows the endpoints keep beside task 1a's types: the `id_token_hint` of
//! an authorization request, the one-shot markers that make a claim exactly
//! once (a code's use, a refresh token's use, an authorization's resume), the
//! revoked-family marker, and the sweeper.
//!
//! **Claims are one-shot writes.** The store has no in-place compare-and-set on
//! one key (assumption A13), so each claim is `insert_if_absent` of a marker row
//! beside the record: exactly one of any number of racing callers wins.
//!
//! **A family** is every token that descends from one authorization code: its
//! access token, its refresh token and each refresh token's successors. Reusing
//! a spent code or refresh token revokes the family (RFC 6749 §4.1.2, RFC 9700
//! §2.2.2): the marker `fam:<id>` is written first, then every row of the family
//! is deleted, and a writer that has just inserted a token checks the marker
//! afterwards, so no ordering leaves a live token behind.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vti_common::error::AppError;

use crate::config::{MAX_CODE_TTL_SECS, MAX_REFRESH_SECS};
use crate::store::{
    AccessTokenRecord, AuthzApproval, AuthzRequest, CodeRecord, ProviderStore, RefreshTokenRecord,
    SessionRecord, is_authz_id,
};

/// A one-shot marker row. `until` is when the sweeper may drop it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Marker {
    /// Unix seconds.
    pub until: u64,
    /// When the marker was written (a refresh claim: tells a concurrent loser
    /// from a later replay).
    #[serde(default)]
    pub at: u64,
}

/// A refresh token presented again within this many seconds of its use is
/// treated as the loser of a race, not as a replay: it is refused but does not
/// revoke the family (the winner's tokens stand).
pub const REFRESH_RACE_GRACE_SECS: u64 = 2;

/// The `id_token_hint` of an authorization request, reduced to what is
/// compared: the registered client its own `aud` names and its `sub`
/// (`<authz id>:hint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HintRecord {
    /// The client the hint was issued to.
    pub client_id: String,
    /// The hint's `sub`, pairwise for that client's sector.
    pub sub: String,
}

/// The lowercase hex SHA-256 of a secret value: the name of its row.
pub fn digest_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

fn sub_key(id: &str, suffix: &str) -> String {
    format!("{id}:{suffix}")
}

impl ProviderStore {
    /// The authorization request `id`, live or not (a code may be redeemed up
    /// to its lifetime after the request's own window ended).
    pub async fn authz(&self, id: &str) -> Result<Option<AuthzRequest>, AppError> {
        if !is_authz_id(id) {
            return Ok(None);
        }
        self.authz_requests().get(id).await
    }

    /// Remove an authorization request and every row that hangs off it.
    pub async fn delete_authz(&self, id: &str) -> Result<(), AppError> {
        if !is_authz_id(id) {
            return Ok(());
        }
        for suffix in ["bind", "approval", "hint", "resumed"] {
            self.authz_requests().remove(sub_key(id, suffix)).await?;
        }
        self.authz_requests().remove(id).await
    }

    /// Record an `id_token_hint` against the authorization request `id`.
    pub async fn put_hint(&self, id: &str, hint: &HintRecord) -> Result<(), AppError> {
        self.authz_requests()
            .insert(sub_key(id, "hint"), hint)
            .await
    }

    /// The `id_token_hint` of the authorization request `id`.
    pub async fn hint(&self, id: &str) -> Result<Option<HintRecord>, AppError> {
        self.authz_requests().get(sub_key(id, "hint")).await
    }

    /// Spend the right to resume (mint a code for, or end) authorization `id`.
    /// `true` for exactly one caller.
    pub async fn claim_resume(&self, id: &str, until: u64) -> Result<bool, AppError> {
        self.authz_requests()
            .insert_if_absent(sub_key(id, "resumed"), &Marker { until, at: 0 })
            .await
    }

    /// Store a code (by digest).
    pub async fn put_code(&self, code: &str, record: &CodeRecord) -> Result<(), AppError> {
        self.codes().insert(digest_hex(code), record).await
    }

    /// The record of a presented code.
    pub async fn code(&self, code: &str) -> Result<Option<CodeRecord>, AppError> {
        self.codes().get(digest_hex(code)).await
    }

    /// Mark a code used. `true` for exactly one caller; `false` means the code
    /// was used before (reuse).
    pub async fn claim_code(&self, code: &str, until: u64) -> Result<bool, AppError> {
        self.codes()
            .insert_if_absent(sub_key(&digest_hex(code), "used"), &Marker { until, at: 0 })
            .await
    }

    /// Store an access token (by digest).
    pub async fn put_access(
        &self,
        token: &str,
        record: &AccessTokenRecord,
    ) -> Result<(), AppError> {
        self.access_tokens().insert(digest_hex(token), record).await
    }

    /// The record of a presented access token.
    pub async fn access(&self, token: &str) -> Result<Option<AccessTokenRecord>, AppError> {
        self.access_tokens().get(digest_hex(token)).await
    }

    /// Store a refresh token (by digest).
    pub async fn put_refresh(
        &self,
        token: &str,
        record: &RefreshTokenRecord,
    ) -> Result<(), AppError> {
        self.refresh_tokens()
            .insert(digest_hex(token), record)
            .await
    }

    /// The record of a presented refresh token.
    pub async fn refresh(&self, token: &str) -> Result<Option<RefreshTokenRecord>, AppError> {
        self.refresh_tokens().get(digest_hex(token)).await
    }

    /// Spend a refresh token. `true` for exactly one caller; `false` means it
    /// was spent before (reuse, or a concurrent use that lost).
    pub async fn claim_refresh(&self, token: &str, until: u64, now: u64) -> Result<bool, AppError> {
        self.refresh_tokens()
            .insert_if_absent(
                sub_key(&digest_hex(token), "spent"),
                &Marker { until, at: now },
            )
            .await
    }

    /// When a refresh token was spent.
    pub async fn refresh_spent_at(&self, token: &str) -> Result<Option<u64>, AppError> {
        Ok(self
            .refresh_tokens()
            .get::<Marker>(sub_key(&digest_hex(token), "spent"))
            .await?
            .map(|m| m.at))
    }

    /// Whether a family has been revoked.
    pub async fn family_revoked(&self, family_id: &str) -> Result<bool, AppError> {
        Ok(self
            .refresh_tokens()
            .get::<Marker>(format!("fam:{family_id}"))
            .await?
            .is_some())
    }

    /// Revoke a family: write its marker first, then delete every access and
    /// refresh token that belongs to it.
    pub async fn revoke_family(&self, family_id: &str, now: u64) -> Result<(), AppError> {
        self.refresh_tokens()
            .insert(
                format!("fam:{family_id}"),
                &Marker {
                    until: now + MAX_REFRESH_SECS + MAX_CODE_TTL_SECS,
                    at: now,
                },
            )
            .await?;
        for (key, value) in self
            .access_tokens()
            .prefix_iter_raw(Vec::<u8>::new())
            .await?
        {
            if serde_json::from_slice::<AccessTokenRecord>(&value)
                .is_ok_and(|r| r.family_id == family_id)
            {
                self.access_tokens().remove(key).await?;
            }
        }
        for (key, value) in self
            .refresh_tokens()
            .prefix_iter_raw(Vec::<u8>::new())
            .await?
        {
            if serde_json::from_slice::<RefreshTokenRecord>(&value)
                .is_ok_and(|r| r.family_id == family_id)
            {
                self.refresh_tokens().remove(key).await?;
            }
        }
        Ok(())
    }

    /// The approval recorded for `id`, as the session path records it: the
    /// session's person, `auth_time` and end.
    pub async fn approve_from_session(
        &self,
        id: &str,
        session: &SessionRecord,
    ) -> Result<bool, AppError> {
        self.approve_authz(
            id,
            &AuthzApproval {
                did: session.did.clone(),
                not_after: session.ends_at,
                auth_time: session.auth_time,
                sid: session.sid.clone(),
            },
        )
        .await
    }
}

fn key_text(key: &[u8]) -> String {
    String::from_utf8_lossy(key).into_owned()
}

/// The first of the expiry fields a row carries.
fn expiry_of(value: &serde_json::Value) -> Option<u64> {
    ["expires_at", "ends_at", "until"]
        .iter()
        .find_map(|f| value.get(f).and_then(serde_json::Value::as_u64))
}

/// Remove every row that can no longer be used: expired codes (and their use
/// markers), sessions, tokens and markers, authorization requests past the last
/// moment a code issued for them can be redeemed, and bindings whose
/// authorization request is gone. Returns how many rows were removed.
pub async fn sweep(store: &ProviderStore, now: u64) -> Result<usize, AppError> {
    let mut removed = 0;
    // Codes: the record has `issued_at`; its use marker has `until`.
    for (key, value) in store.codes().prefix_iter_raw(Vec::<u8>::new()).await? {
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&value) else {
            continue;
        };
        let end = v
            .get("issued_at")
            .and_then(serde_json::Value::as_u64)
            .map(|t| t + MAX_CODE_TTL_SECS)
            .or_else(|| expiry_of(&v));
        if end.is_some_and(|end| end <= now) {
            store.codes().remove(key).await?;
            removed += 1;
        }
    }
    for ks in [
        store.sessions(),
        store.access_tokens(),
        store.refresh_tokens(),
    ] {
        for (key, value) in ks.prefix_iter_raw(Vec::<u8>::new()).await? {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(&value) else {
                continue;
            };
            if expiry_of(&v).is_some_and(|end| end <= now) {
                ks.remove(key).await?;
                removed += 1;
            }
        }
    }
    // Authorization requests: the main row only decides; its sub-rows go with it.
    for (key, value) in store
        .authz_requests()
        .prefix_iter_raw(Vec::<u8>::new())
        .await?
    {
        let id = key_text(&key);
        if !is_authz_id(&id) {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&value) else {
            continue;
        };
        if expiry_of(&v).is_some_and(|end| end + MAX_CODE_TTL_SECS <= now) {
            store.delete_authz(&id).await?;
            removed += 1;
        }
    }
    for (key, value) in store
        .oob_bindings()
        .prefix_iter_raw(Vec::<u8>::new())
        .await?
    {
        let authz_id = key_text(&value);
        if store.authz(&authz_id).await?.is_none() {
            store.oob_bindings().remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

impl ProviderStore {
    /// Whether a code has been used.
    pub async fn code_used(&self, code: &str) -> Result<bool, AppError> {
        Ok(self
            .codes()
            .get::<Marker>(sub_key(&digest_hex(code), "used"))
            .await?
            .is_some())
    }
}
