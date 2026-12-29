//! Persistence: account records in `external_accounts`, wrapped secrets in
//! `external_secrets`.
//!
//! Keys:
//! - `acct:<context>:<accountId>` — the [`AccountRecord`].
//! - `retired:<context>:<accountId>` — a deleted id. Never reused: a
//!   provider-side trust policy or an audit row may still name it.
//! - (`external_secrets`) `secret:external:<context>:<accountId>` — the secret,
//!   AES-256-GCM under the seed-derived KEK `vta_keys::imported` uses, bound to
//!   its account by the AAD.
//!
//! Writes go through [`write_lock`], one process-wide lock, so a
//! read-modify-write of an account cannot interleave with another. Management
//! traffic is rare and human-paced; the simplicity is worth more than the
//! concurrency.

use std::sync::LazyLock;

use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

use vta_keys::engine::KeyEngine;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::model::AccountRecord;

static WRITE_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// Serialise account writes. Hold it across the read and the write of one
/// read-modify-write, and release it before anything slow (a provider call).
pub async fn write_lock() -> MutexGuard<'static, ()> {
    WRITE_LOCK.lock().await
}

fn account_key(context: &str, id: &str) -> String {
    format!("acct:{context}:{id}")
}

fn retired_key(context: &str, id: &str) -> String {
    format!("retired:{context}:{id}")
}

/// The key-id the imported-secret wrapper binds into its AAD.
fn secret_key_id(context: &str, id: &str) -> String {
    format!("external:{context}:{id}")
}

const SECRET_KEY_TYPE: &str = "external-secret";

/// One account.
pub async fn get(
    accounts: &KeyspaceHandle,
    context: &str,
    id: &str,
) -> Result<Option<AccountRecord>, AppError> {
    accounts.get(account_key(context, id)).await
}

/// Every account in `context`, ordered by id.
pub async fn list(
    accounts: &KeyspaceHandle,
    context: &str,
) -> Result<Vec<AccountRecord>, AppError> {
    let rows = accounts.prefix_iter_raw(format!("acct:{context}:")).await?;
    let mut out = Vec::with_capacity(rows.len());
    for (_, v) in rows {
        let rec: AccountRecord = serde_json::from_slice(&v)
            .map_err(|e| AppError::Internal(format!("corrupt external account record: {e}")))?;
        out.push(rec);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// Whether `id` was deleted in `context`, and so may never be used again.
pub async fn is_retired(
    accounts: &KeyspaceHandle,
    context: &str,
    id: &str,
) -> Result<bool, AppError> {
    Ok(accounts.get_raw(retired_key(context, id)).await?.is_some())
}

/// Store a new account; `false` when the id is taken (live or retired).
pub async fn insert_new(accounts: &KeyspaceHandle, rec: &AccountRecord) -> Result<bool, AppError> {
    if is_retired(accounts, &rec.context, &rec.id).await? {
        return Ok(false);
    }
    accounts
        .insert_if_absent(account_key(&rec.context, &rec.id), rec)
        .await
}

/// Overwrite an existing account. Call under [`write_lock`].
pub async fn put(accounts: &KeyspaceHandle, rec: &AccountRecord) -> Result<(), AppError> {
    accounts
        .insert(account_key(&rec.context, &rec.id), rec)
        .await
}

/// Delete an account for good: its record and secret go, its id is retired.
pub async fn delete(
    accounts: &KeyspaceHandle,
    secrets: &KeyspaceHandle,
    context: &str,
    id: &str,
) -> Result<(), AppError> {
    accounts
        .insert_raw(
            retired_key(context, id),
            vta_sdk::tt_time::now_rfc3339_offset().into_bytes(),
        )
        .await?;
    vta_keys::imported::delete_secret(secrets, &secret_key_id(context, id)).await?;
    accounts.remove(account_key(context, id)).await
}

/// Delete every account in `context`, the way [`delete`] deletes one — record
/// and secret gone, id retired — returning how many went. For a context
/// deletion: takes [`write_lock`] itself.
///
/// Live accounts go whatever their state: the context that owned them no
/// longer exists, so there is nobody left to archive one first. The
/// `retired:<context>:` tombstones stay, including the ones this writes.
/// They hold no data and resurrect nothing; what they do is keep a context
/// created again under the same id from reusing an account id that a
/// provider-side trust policy or an audit row may still name — the reason
/// they exist at all. A secret with no account row left (a crash between the
/// two removals) goes too.
pub async fn purge_context(
    accounts: &KeyspaceHandle,
    secrets: &KeyspaceHandle,
    context: &str,
) -> Result<usize, AppError> {
    let _guard = write_lock().await;
    let mut removed = 0;
    // By key rather than through `list`, which refuses a record it cannot
    // read: one unreadable row must not stop the rest of a deletion.
    let prefix = account_key(context, "");
    for key in accounts.prefix_keys(prefix.clone()).await? {
        let Some(id) = std::str::from_utf8(&key)
            .ok()
            .and_then(|k| k.strip_prefix(&prefix))
        else {
            continue;
        };
        delete(accounts, secrets, context, id).await?;
        removed += 1;
    }
    for key in secrets
        .prefix_keys(format!("secret:{}", secret_key_id(context, "")))
        .await?
    {
        secrets.remove(key).await?;
    }
    Ok(removed)
}

/// After a restore, which carries account records but not their secrets: an
/// account whose record names a secret that is no longer stored forgets it and
/// waits for setup again, so no read shows a fingerprint of a secret the VTA
/// does not hold. Returns how many accounts changed. Idempotent; takes
/// [`write_lock`] itself.
///
/// A record that cannot be read is skipped, not refused: a restore applies at
/// boot, and one bad row must not stop every boot after it.
pub async fn forget_secrets_after_restore(
    accounts: &KeyspaceHandle,
    secrets: &KeyspaceHandle,
) -> Result<usize, AppError> {
    let _guard = write_lock().await;
    let mut changed = 0;
    for (_, v) in accounts.prefix_iter_raw("acct:").await? {
        let Ok(mut rec) = serde_json::from_slice::<AccountRecord>(&v) else {
            continue;
        };
        if rec.secret.is_none() {
            continue;
        }
        let row = format!("secret:{}", secret_key_id(&rec.context, &rec.id));
        if secrets.get_raw(row).await?.is_some() {
            continue;
        }
        rec.secret = None;
        rec.provider_setup_required = true;
        rec.updated_at = affinidi_time::now();
        put(accounts, &rec).await?;
        changed += 1;
    }
    Ok(changed)
}

/// Wrap and store an account's secret under the active seed generation.
/// Returns the generation, which the record keeps so the secret opens under the
/// generation that sealed it after a seed rotation.
pub async fn store_secret(
    secrets: &KeyspaceHandle,
    keys: &KeyspaceHandle,
    engine: &KeyEngine,
    context: &str,
    id: &str,
    secret: &[u8],
) -> Result<u32, AppError> {
    let seed_id = engine.active_seed_id(keys).await?;
    engine
        .store_imported_secret_under(
            secrets,
            keys,
            seed_id,
            &secret_key_id(context, id),
            SECRET_KEY_TYPE,
            secret,
        )
        .await?;
    Ok(seed_id)
}

/// Unwrap an account's secret for one use. `None` when none is stored — after
/// a restore, which does not carry secrets.
pub async fn load_secret(
    secrets: &KeyspaceHandle,
    keys: &KeyspaceHandle,
    engine: &KeyEngine,
    context: &str,
    id: &str,
    seed_id: u32,
) -> Result<Option<Zeroizing<String>>, AppError> {
    let key_id = secret_key_id(context, id);
    if secrets.get_raw(format!("secret:{key_id}")).await?.is_none() {
        return Ok(None);
    }
    let bytes = engine
        .imported_secret_under(secrets, keys, seed_id, &key_id, SECRET_KEY_TYPE)
        .await?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| AppError::Internal("stored external secret is not UTF-8".into()))?;
    Ok(Some(Zeroizing::new(text.to_string())))
}
