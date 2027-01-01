//! Encrypted full-state backup / restore (P3.9).
//!
//! The VTC holds a community's irreplaceable social state — members,
//! ACL, endorsements, relationships, policies, audit, and the bitstring
//! status lists whose loss bricks every issued VMC's `credentialStatus`.
//! This module exports that state (plus the signing key bundle) into a
//! single password-encrypted artifact and restores it.
//!
//! Design note: `docs/05-design-notes/vtc-backup-restore.md`. Crypto is
//! the VTA's verbatim — Argon2id + AES-256-GCM. The keyspace census
//! (`keyspaces::BACKED_UP` ∪ `EXCLUDED_FROM_BACKUP` == `ALL`) guarantees
//! no keyspace is silently omitted.

pub(crate) mod config_copy;
/// The operations its Trust Tasks run, over their generated payloads (#2574).
pub(crate) mod ops;
use crate::clock;
use std::collections::BTreeMap;
use std::time::SystemTime;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use argon2::Argon2;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use rand::Rng;
use serde::{Deserialize, Serialize};

use vti_common::error::AppError;

use crate::error::TaskError;

/// `vtc/backup/export:passwordTooShort`.
pub const EXPORT_ERR_PASSWORD_TOO_SHORT: &str =
    vti_specs::vtc::backup::export::v0_1::error_codes::PASSWORD_TOO_SHORT.code;
/// `vtc/backup/import:decryptionFailed`.
pub const IMPORT_ERR_DECRYPTION_FAILED: &str =
    vti_specs::vtc::backup::import::v0_1::error_codes::DECRYPTION_FAILED.code;
use vti_common::store::KeyspaceHandle;

use crate::config::{MessagingConfig, SecretVar};
use crate::elections::Elections;
use crate::elections::gate::Restore;
use crate::keys::seed_store::{SecretStore, secret_is_in_config};
use crate::server::AppState;
use crate::store::{Store, keyspaces};

// ── Crypto parameters (VTA-identical) ───────────────────────────────────
const VERSION: u32 = 1;
const FORMAT: &str = "vtc-backup-v1";
const ARGON2_M_COST: u32 = 65536; // 64 MiB
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 4;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;

// Import-side Argon2 bounds — clamp untrusted envelopes so a malicious
// `m_cost` can't drive a memory bomb on decrypt.
const MIN_M_COST: u32 = 8 * 1024; // 8 MiB
const MAX_M_COST: u32 = 1 << 20; // 1 GiB
const MIN_T_COST: u32 = 1;
const MAX_T_COST: u32 = 10;
const MIN_P_COST: u32 = 1;
const MAX_P_COST: u32 = 16;

/// Sentinel key, written into the `config` keyspace (excluded from
/// backup, so it survives the import-time clear) before the destructive
/// replay and removed only on success. Boot refuses to start while it's
/// present — see [`import_in_progress`] — **regardless of its age**.
///
/// The value is an RFC 3339 timestamp (when the in-flight import stamped
/// it), kept only so a refusal message or a recovery command can say
/// *when* the interrupted import started — it carries no expiry. The
/// sentinel means the backed-up keyspaces are in an indeterminate,
/// partially-cleared-and-replayed state (a half-written ACL or member
/// set is not "probably fine after a while"): only an explicit operator
/// decision can safely clear it. See [`discard_interrupted_import`] (`vtc
/// admin discard-interrupted-import`), the one thing that clears this
/// outside of [`import_backup`] completing.
const IMPORT_IN_PROGRESS_KEY: &[u8] = b"backup:import_in_progress";

// ── Wire types ──────────────────────────────────────────────────────────

/// Outer envelope: unencrypted metadata + the encrypted payload. Crypto
/// fields mirror the VTA's `vta-backup-v1`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = VtcBackupEnvelope)]
#[serde(rename_all = "camelCase")]
pub struct BackupEnvelope {
    pub version: u32,
    pub format: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: SystemTime,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_did: Option<String>,
    pub source_version: String,
    pub kdf: KdfParams,
    pub encryption: EncryptionParams,
    pub includes_audit: bool,
    /// base64url(AES-256-GCM(JSON([`BackupPayload`]))).
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = VtcBackupKdfParams)]
#[serde(rename_all = "camelCase")]
pub struct KdfParams {
    pub algorithm: String, // "argon2id"
    pub salt: String,      // base64url, 32 bytes
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = VtcBackupEncryptionParams)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionParams {
    pub algorithm: String, // "aes-256-gcm"
    pub nonce: String,     // base64url, 12 bytes
}

/// Inner (encrypted) payload. A config snapshot, the signing key bundle,
/// and a faithful raw dump of every backed-up keyspace.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupPayload {
    pub config: BackupConfig,
    /// Hex of the raw secret-store bytes (the encoded `VtcKeyBundle`).
    /// `None` only if the source had no bundle stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_bundle_hex: Option<String>,
    pub keyspaces: Vec<KeyspaceDump>,
}

/// Written by hand so the signing key bundle never reaches a log: a derived `Debug` would print it.
impl std::fmt::Debug for BackupPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupPayload")
            .field("config", &self.config)
            .field(
                "key_bundle_hex",
                &self.key_bundle_hex.as_ref().map(|_| "<redacted>"),
            )
            .field("keyspaces", &self.keyspaces)
            .finish()
    }
}

/// One backed-up keyspace's full contents. Both key and value are
/// base64url-encoded so binary keys/values round-trip losslessly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyspaceDump {
    pub name: String,
    pub rows: Vec<(String, String)>,
}

/// The slice of config that travels with a backup so a restore onto a
/// fresh install reconstitutes the VTC's identity. The secrets *backend*
/// is deliberately not carried — the target's own backend is used.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct BackupConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vtc_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vtc_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vta_did: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub messaging: Option<MessagingConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwt_signing_key: Option<String>,
}

/// Written by hand so the JWT signing key never reaches a log: a derived `Debug` would print it.
impl std::fmt::Debug for BackupConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupConfig")
            .field("vtc_did", &self.vtc_did)
            .field("vtc_name", &self.vtc_name)
            .field("vta_did", &self.vta_did)
            .field("public_url", &self.public_url)
            .field("messaging", &self.messaging)
            .field(
                "jwt_signing_key",
                &self.jwt_signing_key.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Result of an import (or, with `confirm = false`, a preview).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
#[schema(as = VtcBackupImportResult)]
#[serde(rename_all = "camelCase")]
pub struct ImportResult {
    pub status: String, // "imported" | "preview"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_did: Option<String>,
    /// Per-keyspace row counts the import wrote (or would write).
    pub counts: BTreeMap<String, usize>,
    pub message: String,
}

// ── Export ──────────────────────────────────────────────────────────────

/// Export every backed-up keyspace + the signing key bundle into an
/// encrypted [`BackupEnvelope`]. The `secret_store` (the configured
/// backend, constructed by the route from config) supplies the signing
/// key bundle. Caller must be super-admin (gated at the route).
pub async fn export_backup(
    state: &AppState,
    secret_store: &dyn SecretStore,
    password: &str,
    include_audit: bool,
) -> Result<BackupEnvelope, TaskError> {
    // `vtc/backup/export:passwordTooShort`. The minimum is the workspace's
    // `MIN_BACKUP_PASSWORD_LEN` (15), stricter than the 12 the specification
    // names; a stricter floor is not lowered to match (#1600).
    vta_sdk::protocols::backup_management::validate_backup_password(password)
        .map_err(|e| TaskError::declared(EXPORT_ERR_PASSWORD_TOO_SHORT, AppError::Validation(e)))?;

    // Signing key bundle (hex of the raw stored bytes — backend-agnostic
    // round-trip).
    let key_bundle_hex = secret_store.get().await?.map(hex::encode);

    // Config snapshot.
    let config = {
        let cfg = state.config.read().await;
        BackupConfig {
            vtc_did: cfg.vtc_did.clone(),
            vtc_name: cfg.vtc_name.clone(),
            vta_did: cfg.vta_did.clone(),
            public_url: cfg.public_url.clone(),
            messaging: cfg.messaging.clone(),
            jwt_signing_key: cfg.auth.jwt_signing_key.clone(),
        }
    };

    // Keyspace census. `audit` rows are skipped unless requested; the
    // keyspace still appears (empty) so the dump shape is stable.
    //
    // `audit_checkpoint` is gated on the *same* flag, and must stay that way.
    // The two only mean anything together: checkpoints restored without their
    // log attest to entries that aren't there (reads as total truncation), and
    // a log restored without its checkpoints is shorter than every signed
    // checkpoint claims (also reads as truncation). Either half alone turns a
    // legitimate restore into the exact finding #708 exists to raise.
    let mut keyspace_dumps = Vec::with_capacity(keyspaces::BACKED_UP.len());
    for name in keyspaces::BACKED_UP {
        if (*name == keyspaces::AUDIT || *name == keyspaces::AUDIT_CHECKPOINT) && !include_audit {
            keyspace_dumps.push(KeyspaceDump {
                name: (*name).to_string(),
                rows: Vec::new(),
            });
            continue;
        }
        let ks = backed_up_handle(state, name).ok_or_else(|| {
            AppError::Internal(format!("backup: no AppState handle for keyspace '{name}'"))
        })?;
        let raw = ks.prefix_iter_raw(Vec::<u8>::new()).await?;
        let rows = raw
            .into_iter()
            .map(|(k, v)| (BASE64.encode(k), BASE64.encode(v)))
            .collect();
        keyspace_dumps.push(KeyspaceDump {
            name: (*name).to_string(),
            rows,
        });
    }

    let payload = BackupPayload {
        config,
        key_bundle_hex,
        keyspaces: keyspace_dumps,
    };
    Ok(encrypt_payload(&payload, password, include_audit, state).await?)
}

// ── Import ──────────────────────────────────────────────────────────────

/// Decrypt + apply a backup. With `confirm = false` this is a no-op
/// **preview** returning the row counts; with `confirm = true` it clears
/// the backed-up keyspaces and replays the backup. Identity-guarded on
/// `vtc_did`. Caller must be super-admin (gated at the route).
pub async fn import_backup(
    state: &AppState,
    secret_store: &dyn SecretStore,
    envelope: &BackupEnvelope,
    password: &str,
    confirm: bool,
) -> Result<ImportResult, TaskError> {
    import_backup_for(state, secret_store, envelope, password, confirm, None).await
}

/// Who imports a backup into a community that keeps a record of it.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ImportedBy<'a> {
    /// The administrator who signed the request, by DID.
    Administrator(&'a str),
    /// Whoever ran `vtc admin import-backup` on the host, where nobody signs.
    Operator,
}

impl ImportedBy<'_> {
    /// Who the audit log names.
    fn audited_as(&self) -> &str {
        match self {
            Self::Administrator(did) => did,
            Self::Operator => "system:offline-backup-import",
        }
    }
}

/// [`import_backup`], recorded as `by`'s before the import counts as complete:
/// audited, and an operator's also raised for the restored community's
/// administrators to acknowledge (VTI-VTC-023).
pub(crate) async fn import_backup_for(
    state: &AppState,
    secret_store: &dyn SecretStore,
    envelope: &BackupEnvelope,
    password: &str,
    confirm: bool,
    by: Option<ImportedBy<'_>>,
) -> Result<ImportResult, TaskError> {
    // One restore at a time: a second would clear what the first replays, and take down the
    // sentinel the first still needs.
    let _restoring = if confirm {
        Some(state.elections.lock_restore().ok_or_else(|| {
            AppError::Conflict(
                "a backup is already being imported; nothing was changed by this request. Wait \
                 for that import to end"
                    .into(),
            )
        })?)
    } else {
        None
    };
    let done = import(state, secret_store, envelope, password, confirm, by).await;
    if confirm && done.is_err() {
        config_copy::remove_if_untouched(&state.config.read().await.config_path);
    }
    match done {
        Err(TaskError::App(e)) if import_in_progress(&state.config_ks).await? => {
            tracing::error!(error = %e, security_alert = true, "{UNFINISHED_IMPORT}");
            Err(TaskError::App(AppError::Conflict(UNFINISHED_IMPORT.into())))
        }
        done => done,
    }
}

/// What an operator is told of an import that failed after it began to replace the community's
/// state. What failed is in the service's log, as for any internal error.
const UNFINISHED_IMPORT: &str = "the import did not finish, so this community's state is partly restored. No ticket is issued \
     and no election is changed until an import completes. The service logged what failed; fix \
     that. Then, on the community's host, stop the service, run `vtc admin import-backup <FILE>` \
     with the same backup, as the user the service runs as and with the service's `--config`, and start the service again (see \"Interrupted imports\" in \
     docs/03-vtc/backup-restore.md)";

/// A backup that opened under its password and may be restored here.
struct Checked {
    payload: BackupPayload,
    counts: BTreeMap<String, usize>,
    acl_rows: Vec<(
        Vec<u8>,
        crate::acl::VtcAclEntry,
        crate::acl::migrate::Migrated,
    )>,
    regrant: String,
}

/// Every check an import makes before it changes anything. `running_did` is the DID this VTC is
/// configured with.
fn check(
    running_did: Option<&str>,
    envelope: &BackupEnvelope,
    password: &str,
) -> Result<Checked, TaskError> {
    // `vtc/backup/import:decryptionFailed` — the GCM tag did not verify, so
    // the password is wrong or the ciphertext was altered. The envelope's
    // shape checks (format, KDF bounds, encodings) stay undeclared 400s.
    let payload = decrypt_backup(envelope, password).map_err(|e| match e {
        e @ AppError::Authentication(_) => TaskError::declared(IMPORT_ERR_DECRYPTION_FAILED, e),
        e => TaskError::App(e),
    })?;

    // Identity guard before any mutation.
    check_vtc_did_compatibility(running_did, payload.config.vtc_did.as_deref())?;

    let counts: BTreeMap<String, usize> = payload
        .keyspaces
        .iter()
        .map(|d| (d.name.clone(), d.rows.len()))
        .collect();

    // ACL rows written before role-based administration are mapped onto it
    // here (`vtc-admin-roles.md` §9) — decided before anything is written, so
    // a row that cannot be mapped refuses the import rather than half-applying
    // it, and the preview reports the same re-grants the import will.
    let acl_rows = migrate_acl_rows(&payload)?;
    let regrant = regrant_note(&acl_rows);
    Ok(Checked {
        payload,
        counts,
        acl_rows,
        regrant,
    })
}

fn preview_of(
    payload: &BackupPayload,
    counts: BTreeMap<String, usize>,
    regrant: &str,
) -> ImportResult {
    ImportResult {
        status: "preview".into(),
        source_did: payload.config.vtc_did.clone(),
        counts,
        message: format!(
            "Preview only — pass confirm=true to apply. This will overwrite all community \
             state.{regrant}"
        ),
    }
}

/// The preview of [`import_backup`] without a running service: what `vtc admin import-backup`
/// shows before it asks. Nothing is read from the store or written.
///
/// # Errors
/// What an import would be refused for: the password, the file, or another community's DID.
pub fn preview_backup(
    running_did: Option<&str>,
    envelope: &BackupEnvelope,
    password: &str,
) -> Result<ImportResult, TaskError> {
    let c = check(running_did, envelope, password)?;
    Ok(preview_of(&c.payload, c.counts, &c.regrant))
}

async fn import(
    state: &AppState,
    secret_store: &dyn SecretStore,
    envelope: &BackupEnvelope,
    password: &str,
    confirm: bool,
    by: Option<ImportedBy<'_>>,
) -> Result<ImportResult, TaskError> {
    let (running, secrets) = {
        let config = state.config.read().await;
        (config.vtc_did.clone(), config.secrets.clone())
    };
    let Checked {
        payload,
        counts,
        acl_rows,
        regrant,
    } = check(running.as_deref(), envelope, password)?;
    check_key_bundle_lasts(
        &secrets,
        SecretVar::KeyBundle.value().as_deref(),
        payload.key_bundle_hex.as_deref(),
    )?;

    if !confirm {
        return Ok(preview_of(&payload, counts, &regrant));
    }

    // Before anything changes: a write of the configuration file that is cut short would take
    // the operator's own settings with it.
    let config_changes =
        keep_config(state, &payload.config, payload.key_bundle_hex.as_deref()).await?;

    let other_keys = holds_other_keys(secret_store, payload.key_bundle_hex.as_deref()).await;
    let interrupted_before = import_in_progress(&state.config_ks).await?;

    // Crash-safety: stamp the sentinel (in the excluded `config`
    // keyspace, so it survives the clear) + flush before mutating. The
    // value is *when*, not just *that* — purely informational (a refusal
    // message or `discard-interrupted-import` names it); it carries no
    // expiry, see [`IMPORT_IN_PROGRESS_KEY`]. While it stands no ticket is
    // issued: one under way is waited for, and is cleared with the rest.
    let stamp = clock::rfc3339_offset(SystemTime::now());
    // Nothing acts on an election from here until an import completes (VTI-VOT-022, VTI-VOT-066):
    // what is under way is waited for and nothing new starts. An import that fails from here on, or
    // is abandoned, leaves it so.
    let restore = state.elections.restore().await;
    if let Err(e) = mark_import(&state.config_ks, &stamp).await {
        // Nothing was replaced. Only an import that began before this one still has to complete.
        if !interrupted_before
            && state
                .config_ks
                .remove(IMPORT_IN_PROGRESS_KEY.to_vec())
                .await
                .is_ok()
        {
            restore.nothing_replaced();
        }
        return Err(e.into());
    }

    // Clear every backed-up keyspace, then replay. The key assurance floors in
    // `community` are never cleared (L-E): a floor only goes up, and a backup
    // taken before a raise would otherwise bring the lower level back — or, if
    // the import dies after the clear, none at all. Each restored floor row is
    // merged with the one kept, the higher winning. Nor are the suspensions in
    // the access list: the action list that holds them is not replaced either.
    for name in keyspaces::BACKED_UP {
        let ks = backed_up_handle(state, name).ok_or_else(|| {
            AppError::Internal(format!("backup: no AppState handle for keyspace '{name}'"))
        })?;
        clear_backed_up(name, ks).await?;
    }
    for dump in &payload.keyspaces {
        // Ignore a keyspace the dump names but we don't back up (forward
        // compat with a future BACKED_UP addition).
        let Some(ks) = backed_up_handle(state, &dump.name) else {
            continue;
        };
        for (k_b64, v_b64) in &dump.rows {
            let key = BASE64
                .decode(k_b64)
                .map_err(|e| AppError::Validation(format!("backup: bad row key b64: {e}")))?;
            let val = BASE64
                .decode(v_b64)
                .map_err(|e| AppError::Validation(format!("backup: bad row value b64: {e}")))?;
            // A key assurance floor is merged, never overwritten (L-E).
            if dump.name == keyspaces::COMMUNITY
                && key.starts_with(crate::credentials::issuer::FLOOR_PREFIX.as_bytes())
            {
                crate::credentials::issuer::merge_restored_floor(ks, &key, &val).await?;
                continue;
            }
            // What this node knows about the end of its DID was kept: the
            // backup's is older, and counts only where this node knows nothing.
            if dump.name == keyspaces::COMMUNITY
                && key.starts_with(crate::did_ended::PREFIX.as_bytes())
                && ks.get_raw(key.clone()).await?.is_some()
            {
                continue;
            }
            // A suspension belongs to the action list of the node that raised
            // it, which no backup carries. This node's were kept, so nobody
            // under one acts at any moment of the restore, however it ends;
            // the backup's have no action here to end them.
            if dump.name == keyspaces::ACL
                && key.starts_with(crate::acl::storage::SUSPENSION_PREFIX.as_bytes())
            {
                continue;
            }
            // An ACL row is written as migrated, never as it arrived.
            let val = match acl_rows.iter().find(|(k, _, _)| *k == key) {
                Some((_, entry, _)) => serde_json::to_vec(entry)
                    .map_err(|e| AppError::Internal(format!("backup: encode ACL row: {e}")))?,
                None => val,
            };
            ks.insert_raw(key, val).await?;
        }
        ks.persist().await?;
    }

    // A restored election issues no more tickets: those issued after the backup are not in it,
    // and their holders could take a second (VTI-VOT-022). At once after the replay, before
    // anything else that can fail, and durable before the sentinel goes.
    close_issuance_after_restore(state, &restore).await?;

    // Restore identity config + the signing key bundle. This process goes on signing with the keys
    // it started with.
    if other_keys {
        restore.other_keys();
    }
    apply_config(
        state,
        secret_store,
        &payload.config,
        payload.key_bundle_hex.as_deref(),
        config_changes,
    )
    .await?;

    // A restore never carries a sealed storage credential: every one held is destroyed,
    // and a restored `sealed` config reports `required` until an administrator sets it
    // again (`vtc/storage/credentials/set/0.3` item 7). Before the sentinel goes, so that an
    // import that dies here is not taken for complete, and before the reload, so no store is
    // built over a credential that was set for the community as it was.
    if let Some(sealed) = state.room_storage.sealed_credentials() {
        match sealed.clear().await {
            Ok(0) => {}
            Ok(n) => tracing::warn!(
                cleared = n,
                "backup import: sealed storage credentials destroyed; set each again"
            ),
            Err(e) => {
                return Err(TaskError::App(AppError::Internal(format!(
                    "backup import: the sealed storage credentials could not be destroyed: {e}"
                ))));
            }
        }
    }
    // Before the sentinel goes too: a completed import is always in the audit log.
    if let (Some(by), Some(writer)) = (by, state.audit_writer.as_ref()) {
        writer
            .write(
                by.audited_as(),
                None,
                vtc_audit::AuditEvent::BackupImported(vtc_audit::BackupData {
                    keyspace_count: counts.len() as u32,
                    vtc_did: payload.config.vtc_did.clone(),
                }),
            )
            .await?;
    }
    if let Some(ImportedBy::Operator) = by {
        raise_offline_import(state, &stamp, payload.config.vtc_did.clone().or(running)).await?;
    }

    // Done — clear the sentinel + flush. Only this import's own: another's says that its
    // replay has not ended.
    if import_in_progress_since(&state.config_ks).await?.as_deref() != Some(stamp.as_str()) {
        return Err(TaskError::App(AppError::Internal(
            "backup import: the import marker is not the one this import set".into(),
        )));
    }
    state
        .config_ks
        .remove(IMPORT_IN_PROGRESS_KEY.to_vec())
        .await?;
    state.config_ks.persist().await?;
    restore.completed();
    config_copy::remove(&state.config.read().await.config_path);

    // The restored configs, not the ones this process opened with.
    if let Err(e) = state.room_storage.reload_stores().await {
        tracing::warn!(error = %e, "backup import: storage configs not reloaded; the restart reloads them");
    }
    // A restored migration comes back paused: the bytes were never in the backup, so its
    // copy in flight is verified again when an administrator resumes it.
    crate::rooms::migration::pause_after_restore(state).await;

    // A backup taken before phase C3 carries its git rights in the old rights
    // store: move them onto the restored ACL entries now (`vtc-admin-roles.md`
    // §9). Boot runs the same migration, so a failure here is logged and
    // finished by the restart the import asks for.
    if let Err(e) = crate::acl::resource_grant::rebuild_holder_index(&state.acl_ks).await {
        tracing::warn!(error = %e, "backup import: the git grant-holder index could not be rebuilt; boot rebuilds it");
    }
    // The logo every page is answered from is held in memory; the restored
    // rows are what to serve now.
    state.community_logo.invalidate();
    // The audit index describes the log this process had; the next read
    // rebuilds it against the restored one.
    if let Err(e) = crate::audit_index::reset(&state.audit_index_ks).await {
        return Err(TaskError::App(AppError::Internal(format!(
            "backup import: the audit index could not be cleared: {e}"
        ))));
    }
    // The restored rows' secondary indexes: a backup taken before an index
    // existed carries none of its rows. Boot rebuilds both too.
    if let Err(e) = crate::acl::rebuild_authority_index(&state.acl_ks).await {
        tracing::warn!(error = %e, "backup import: the ACL authority index could not be rebuilt; boot rebuilds it");
    }
    if let Err(e) = crate::acl::departure::assign_entry_ids(&state.acl_ks).await {
        tracing::warn!(error = %e, "backup import: ACL entry ids could not be assigned; boot assigns them");
    }
    if let Err(e) = crate::relationships::storage::rebuild_hash_index(&state.relationships_ks).await
    {
        tracing::warn!(error = %e, "backup import: the relationship digest index could not be rebuilt; boot rebuilds it");
    }
    // A restored list carries the reservations pending when the backup was
    // taken. They are settled by the boot sweep, not here: issuance is live
    // during an import, and a sweep now could take a reservation made since
    // the replay for an abandoned one and revoke a new member's credential
    // (rev3398 should-fix 2). Until the restart those slots read not revoked.
    match crate::status_list::list_states(&state.status_lists_ks).await {
        Ok(lists) => {
            let pending: usize = lists.iter().map(|l| l.pending.len()).sum();
            if pending > 0 {
                tracing::warn!(
                    security_alert = true,
                    pending,
                    "backup import: the restored status lists hold reservations whose \
                     issuance was not settled when the backup was taken; restart the service \
                     to settle them"
                );
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "backup import: the restored status lists could not be read for pending \
             reservations; restart the service to settle any"
        ),
    }
    // A backup taken before #2382 holds its room rows in the earlier key layout. Boot
    // runs the same migration, so a failure here is logged and finished there.
    if let Err(e) = crate::rooms::migrate_room_keys(state, "backup import").await {
        tracing::warn!(error = %e, "backup import: room rows not yet moved to the current key layout; boot finishes it");
    }
    if let Err(e) = crate::git_ns::migrate::migrate_rights(state, "backup import").await {
        tracing::warn!(error = %e, "backup import: git-namespace rights not yet moved onto the ACL entries; boot finishes it");
    }

    Ok(ImportResult {
        status: "imported".into(),
        source_did: payload.config.vtc_did.clone(),
        counts,
        message: format!(
            "Import complete. Restart the daemon to serve the restored identity. \
             {ELECTIONS_AFTER_IMPORT}{regrant}"
        ),
    })
}

/// Set the sentinel, durably, before an import replaces anything.
async fn mark_import(config_ks: &KeyspaceHandle, stamp: &str) -> Result<(), AppError> {
    config_ks
        .insert_raw(IMPORT_IN_PROGRESS_KEY.to_vec(), stamp.as_bytes().to_vec())
        .await?;
    config_ks.persist().await
}

/// Whether the backup's key bundle is not the one `secret_store` holds. One that cannot be read
/// counts as another.
async fn holds_other_keys(secret_store: &dyn SecretStore, key_bundle_hex: Option<&str>) -> bool {
    let Some(restored) = key_bundle_hex else {
        return false;
    };
    match secret_store.get().await {
        Ok(Some(held)) => !restored.eq_ignore_ascii_case(&hex::encode(held)),
        _ => true,
    }
}

/// What a completed import leaves an administrator to do about elections.
const ELECTIONS_AFTER_IMPORT: &str = "Elections that could have issued tickets since the backup was taken issue no more. An \
     election created after it is not in it, but its ballot box still holds it: to take it back, \
     create it again from the same manifest and identifier. It then issues no ticket either, and \
     can be cancelled.";

/// Raise the import the operator ran on the host for every administrator of the
/// restored community to acknowledge (VTI-VTC-023): it replaced the whole access
/// list and nobody approved it there. `stamp` is this import's own, so each run
/// of the command raises one item.
///
/// The record names the community and no entry of the list (`offline-write/0.3`
/// Conformance item 3). Every administrator the restored list has is asked, so
/// none is recorded by name.
async fn raise_offline_import(
    state: &AppState,
    stamp: &str,
    community: Option<String>,
) -> Result<(), AppError> {
    let write = crate::admin_actions::OperatorWrite {
        marker: format!("import-backup:{stamp}"),
        command: "vtc admin import-backup".into(),
        action: "importBackup".into(),
        dids: community.into_iter().collect(),
        operator_host: gethostname::gethostname().to_string_lossy().into_owned(),
        invoked_at: SystemTime::now(),
        acknowledgers: None,
    };
    crate::admin_actions::raise_operator_item(state, &write).await?;
    Ok(())
}

/// Close ticket issuance on every restored election that could have issued a ticket since the
/// backup was taken, auditing each ([`crate::elections::Elections::close_issuance_after_restore`]).
async fn close_issuance_after_restore(
    state: &AppState,
    restore: &Restore<'_>,
) -> Result<(), AppError> {
    use vtc_audit::{AuditEvent, ElectionChangedData};
    let closed = Elections::close_issuance_after_restore(restore, SystemTime::now()).await?;
    for election_id in closed {
        tracing::warn!(
            election = %election_id,
            "backup import: ticket issuance closed for good; members who took no ticket before \
             the backup cannot take one — cancel the election and create it again to hold the vote"
        );
        let Some(writer) = state.audit_writer.as_ref() else {
            continue;
        };
        let event = AuditEvent::ElectionChanged(ElectionChangedData {
            election_id,
            change: "issuanceClosedByRestore".into(),
            manifest_digest: None,
            binding: None,
            action_id: None,
            ballot_box_answer: None,
            roll_member_of: None,
            reason: Some(
                "restored from a backup: tickets issued after it was taken are not in it".into(),
            ),
            head_tree_size: None,
            head_root_hash: None,
            result_digest: None,
            attestation_issuers: Vec::new(),
        });
        if let Err(e) = writer.write("system:backup-import", None, event).await {
            tracing::warn!(error = %e, "backup import: could not audit an election's issuance closing");
        }
    }
    Ok(())
}

/// Every `acl:` row of the backup's ACL keyspace, mapped onto the role-based
/// shape: `(raw key, entry, what it became)`.
fn migrate_acl_rows(
    payload: &BackupPayload,
) -> Result<
    Vec<(
        Vec<u8>,
        crate::acl::VtcAclEntry,
        crate::acl::migrate::Migrated,
    )>,
    AppError,
> {
    let mut out = Vec::new();
    for dump in payload
        .keyspaces
        .iter()
        .filter(|d| d.name == keyspaces::ACL)
    {
        for (k_b64, v_b64) in &dump.rows {
            let key = BASE64
                .decode(k_b64)
                .map_err(|e| AppError::Validation(format!("backup: bad row key b64: {e}")))?;
            if !key.starts_with(b"acl:") {
                continue;
            }
            let val = BASE64
                .decode(v_b64)
                .map_err(|e| AppError::Validation(format!("backup: bad row value b64: {e}")))?;
            let (entry, how) = crate::acl::migrate::migrate_row(&val)?;
            out.push((key, entry, how));
        }
    }
    Ok(out)
}

/// The import report's re-grant list: context-scoped admins that came across
/// with no administrative role (`vtc-admin-roles.md` §9).
fn regrant_note(
    rows: &[(
        Vec<u8>,
        crate::acl::VtcAclEntry,
        crate::acl::migrate::Migrated,
    )],
) -> String {
    let dids: Vec<String> = rows
        .iter()
        .filter(|(_, _, how)| matches!(how, crate::acl::migrate::Migrated::NeedsRegrant { .. }))
        .map(|(_, e, _)| vti_common::terminal::one_word(&e.did))
        .collect();
    if dids.is_empty() {
        String::new()
    } else {
        format!(
            " {} context-scoped administrator entr{} came across with no administrative role \
             and need re-granting with acl/update: {}",
            dids.len(),
            if dids.len() == 1 { "y" } else { "ies" },
            dids.join(", ")
        )
    }
}

/// True if a previous import was interrupted before it finished. Boot
/// consults this and refuses to start while it's set — **whatever its
/// age** — because the half-applied state (a partially cleared, partially
/// replayed keyspace set) is unsafe to serve. There is no TTL: a stale
/// marker does not mean the state became any safer to serve, only that
/// nobody has looked at it yet. Cleared by a successful re-import, or by
/// the deliberate [`discard_interrupted_import`] recovery path.
pub async fn import_in_progress(config_ks: &KeyspaceHandle) -> Result<bool, AppError> {
    Ok(import_in_progress_since(config_ks).await?.is_some())
}

/// When the interrupted import stamped the sentinel, as the raw RFC 3339
/// string it was written with (not reparsed — this is for a human to
/// read in a refusal message or a recovery command's confirmation
/// prompt, never for an age comparison). `None` if no import is in
/// progress.
pub async fn import_in_progress_since(
    config_ks: &KeyspaceHandle,
) -> Result<Option<String>, AppError> {
    let stamp = config_ks
        .prefix_iter_raw(IMPORT_IN_PROGRESS_KEY.to_vec())
        .await?
        .into_iter()
        .find(|(k, _)| k.as_slice() == IMPORT_IN_PROGRESS_KEY)
        .map(|(_, v)| v);
    Ok(stamp.map(|v| {
        String::from_utf8(v)
            .unwrap_or_else(|e| format!("<unreadable stamp: {} bytes>", e.into_bytes().len()))
    }))
}

/// Explicit operator recovery from an import a crash, a client disconnect,
/// or a `finalize-import` that never landed left interrupted: wipe every
/// backed-up keyspace back to empty and clear the sentinel. Fronted by
/// `vtc admin discard-interrupted-import` — never invoked automatically,
/// and never implied by the sentinel's age.
///
/// This is the "start over from empty" recovery, not a restore: it does
/// not re-apply the original backup. An operator who has it runs `vtc admin import-backup`
/// instead, which replaces the half-applied state with the backup's.
///
/// Returns the interrupted import's stamp (as read, unparsed) if a
/// sentinel was present and has now been cleared; `None` if there was
/// nothing to discard (left entirely untouched in that case).
pub async fn discard_interrupted_import(store: &Store) -> Result<Option<String>, AppError> {
    let config_ks = store.keyspace(keyspaces::CONFIG)?;
    let Some(since) = import_in_progress_since(&config_ks).await? else {
        return Ok(None);
    };

    for name in keyspaces::BACKED_UP {
        let ks = store.keyspace(name)?;
        clear_keyspace(&ks).await?;
    }

    config_ks.remove(IMPORT_IN_PROGRESS_KEY.to_vec()).await?;
    config_ks.persist().await?;
    Ok(Some(since))
}

/// Empty what an interrupted import left, before a service is brought up over it to import again
/// (`server::import_backup_offline`): half a community is nothing to open. The sentinel stays.
/// Returns whether there was one.
pub(crate) async fn clear_partly_restored(store: &Store) -> Result<bool, AppError> {
    if !import_in_progress(&store.keyspace(keyspaces::CONFIG)?).await? {
        return Ok(false);
    }
    for name in keyspaces::BACKED_UP {
        clear_backed_up(name, &store.keyspace(name)?).await?;
    }
    Ok(true)
}

/// Test-only: stamp the import-in-progress sentinel as if an import had
/// started `at`, without actually running one — so a test can simulate a
/// crash mid-import (stamped, never cleared) and exercise the boot
/// refusal / recovery path without a real one. Never compiled into a
/// production build.
#[cfg(feature = "test-support")]
pub async fn stamp_import_in_progress_for_test(
    config_ks: &KeyspaceHandle,
    at: SystemTime,
) -> Result<(), AppError> {
    config_ks
        .insert_raw(
            IMPORT_IN_PROGRESS_KEY.to_vec(),
            clock::rfc3339_offset(at).into_bytes(),
        )
        .await?;
    config_ks.persist().await?;
    Ok(())
}

/// `vtc_did` guard — a configured VTC refuses a backup from a different
/// identity; a fresh install accepts anything. Mirrors the VTA's
/// `check_vta_did_compatibility`.
fn check_vtc_did_compatibility(
    running_did: Option<&str>,
    backup_did: Option<&str>,
) -> Result<(), AppError> {
    let running = match running_did {
        Some(d) if !d.is_empty() => d,
        _ => return Ok(()), // fresh install accepts any backup
    };
    let backup = backup_did.unwrap_or("");
    if backup == running {
        return Ok(());
    }
    Err(AppError::Conflict(format!(
        "backup vtc_did mismatch: backup claims '{backup}' but this VTC is running as \
         '{running}'. Refusing to overwrite identity. If this is intentional (identity \
         migration), clear vtc_did from the running config first."
    )))
}

// ── Internals ───────────────────────────────────────────────────────────

/// Map a backed-up keyspace name to its `AppState` handle. Returns
/// `None` for names not in `BACKED_UP`.
fn backed_up_handle<'a>(state: &'a AppState, name: &str) -> Option<&'a KeyspaceHandle> {
    use keyspaces::*;
    Some(match name {
        x if x == ACL => &state.acl_ks,
        x if x == COMMUNITY => &state.community_ks,
        x if x == MEMBERS => &state.members_ks,
        x if x == JOIN_REQUESTS => &state.join_requests_ks,
        x if x == POLICIES => &state.policies_ks,
        x if x == ACTIVE_POLICIES => &state.active_policies_ks,
        x if x == STATUS_LISTS => &state.status_lists_ks,
        x if x == RELATIONSHIPS => &state.relationships_ks,
        x if x == RELATIONSHIPS_BY_DID => &state.relationships_by_did_ks,
        x if x == ENDORSEMENT_TYPES => &state.endorsement_types_ks,
        x if x == SCHEMAS => &state.schemas_ks,
        x if x == ENDORSEMENTS => &state.endorsements_ks,
        x if x == VETTING_REVOCATIONS => &state.vetting_revocations_ks,
        x if x == VETTER_PROFILES => &state.vetter_profiles_ks,
        x if x == VETTING_PCS_SPENT => &state.vetting_pcs_spent_ks,
        x if x == VETTING_PCS_ISSUE => &state.vetting_pcs_issue_ks,
        // A room's records are backed up like any other community state. On a
        // sealed tier they are ciphertext this service cannot read, and that is
        // no reason to skip them: the host is trusted for availability
        // (invariant I2), and losing the ciphertext loses the room just as
        // completely as losing plaintext would.
        x if x == ROOMS => &state.rooms_ks,
        x if x == ROOM_RECORDS => &state.room_records_ks,
        x if x == ROOM_EPOCH_LINKS => &state.room_epoch_links_ks,
        x if x == ROOM_REVOCATIONS => &state.room_revocations_ks,
        x if x == ROOM_BLOBS => state.room_files.index_keyspace(),
        x if x == STORAGE_CONFIGS => state.room_storage.keyspace(),
        x if x == COMMUNITY_ROOMS => state.community_rooms.keyspace(),
        x if x == DIRECTORY => state.directory.ks(),
        x if x == ELECTIONS => state.elections.ks(),
        x if x == crate::store::keyspaces::NOTIFICATIONS => &state.notifications_ks,
        x if x == crate::store::keyspaces::BOARDS => &state.boards_ks,
        x if x == crate::store::keyspaces::BADGES => &state.badges_ks,
        x if x == crate::store::keyspaces::EVENTS => &state.events_ks,
        x if x == crate::store::keyspaces::BADGE_IMAGES => &state.badge_images_ks,
        x if x == INVITATIONS => &state.invitations_ks,
        x if x == CONSUMED_INVITATIONS => &state.consumed_invitations_ks,
        x if x == AUDIT => &state.audit_ks,
        x if x == AUDIT_KEY => &state.audit_key_ks,
        x if x == AUDIT_CHECKPOINT => &state.audit_checkpoint_ks,
        // The git-namespace records are the source of truth for every right
        // this community has published about its repositories; the registry
        // and the forge are rebuilt from them.
        x if x == GIT_NS => &state.git_ns.ks,
        x if x == STEP_UP_APPROVERS => &state.step_up_approvers_ks,
        // The encrypted handle, like `audit_key`: export reads the plaintext
        // rows, and an import writes them back under the storage key the
        // restored key bundle reproduces.
        x if x == OID4VP_KEYS => &state.oid4vp_keys_ks,
        _ => return None,
    })
}

/// Clear keyspace `name` before a replay, keeping the key assurance floors, what
/// this node knows about the end of its DID and the suspensions its own action
/// list holds.
async fn clear_backed_up(name: &str, ks: &KeyspaceHandle) -> Result<(), AppError> {
    let keep: &[&[u8]] = if name == keyspaces::COMMUNITY {
        &[
            crate::credentials::issuer::FLOOR_PREFIX.as_bytes(),
            crate::did_ended::PREFIX.as_bytes(),
        ]
    } else if name == keyspaces::ACL {
        &[crate::acl::storage::SUSPENSION_PREFIX.as_bytes()]
    } else {
        &[]
    };
    clear_keyspace_keeping(ks, keep).await
}

/// Remove every row from a keyspace (whole-keyspace clear — VTC
/// keyspaces are single-purpose, unlike the VTA's prefix-shared ones).
async fn clear_keyspace(ks: &KeyspaceHandle) -> Result<(), AppError> {
    clear_keyspace_keeping(ks, &[]).await
}

/// [`clear_keyspace`], keeping every row whose key starts with one of `keep`.
async fn clear_keyspace_keeping(ks: &KeyspaceHandle, keep: &[&[u8]]) -> Result<(), AppError> {
    let keys: Vec<Vec<u8>> = ks
        .prefix_iter_raw(Vec::<u8>::new())
        .await?
        .into_iter()
        .map(|(k, _)| k)
        .filter(|k| !keep.iter().any(|prefix| k.starts_with(prefix)))
        .collect();
    for k in keys {
        ks.remove(k).await?;
    }
    Ok(())
}

/// Refuse a backup whose signing keys this service would not start with: they belong in
/// `config.toml`, and `variable`, the value of [`SecretVar::KeyBundle`], names others and overrides
/// the file at every start. Also refuses keys that do not decode.
fn check_key_bundle_lasts(
    secrets: &crate::config::SecretsConfig,
    variable: Option<&str>,
    key_bundle_hex: Option<&str>,
) -> Result<(), AppError> {
    let Some(bundle) = key_bundle_hex else {
        return Ok(());
    };
    let bundle = hex::decode(bundle)
        .map_err(|e| AppError::Validation(format!("backup: bad key_bundle hex: {e}")))?;
    let Some(variable) = variable.filter(|_| secret_is_in_config(secrets)) else {
        return Ok(());
    };
    if hex::decode(variable.trim()).is_ok_and(|named| named == bundle) {
        return Ok(());
    }
    Err(AppError::Conflict(format!(
        "this service takes its signing keys from the environment variable {name}, and the backup \
         holds others: the service would not use them. Nothing was changed. Move the variable's \
         value to `secret` under [secrets] in config.toml, unset the variable, restart the service \
         if it is running, and import again",
        name = SecretVar::KeyBundle.name()
    )))
}

/// Whether the import changes `config.toml`; if so, a copy of it is kept beside
/// it first ([`config_copy`]).
///
/// Against the file, not the running configuration, which an earlier attempt or
/// the environment may have changed.
///
/// # Errors
/// The file is damaged or cannot be read or copied. Nothing was changed.
async fn keep_config(
    state: &AppState,
    bc: &BackupConfig,
    key_bundle_hex: Option<&str>,
) -> Result<bool, AppError> {
    let (path, is_inline) = {
        let config = state.config.read().await;
        (
            config.config_path.clone(),
            secret_is_in_config(&config.secrets),
        )
    };
    let contents = match std::fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(e) => {
            return Err(AppError::Conflict(format!(
                "{} could not be read: {e}. Nothing was changed",
                path.display()
            )));
        }
    };
    config_copy::check(&path)?;
    // The parser's message quotes the file, which may hold a secret.
    let file: crate::config::AppConfig = toml::from_str(&contents).map_err(|_| {
        AppError::Conflict(format!(
            "{} does not parse. Nothing was changed; repair it and import again",
            path.display()
        ))
    })?;
    let mut restored = file.clone();
    restore_into(&mut restored, bc, key_bundle_hex.filter(|_| is_inline));
    let text = |config: &crate::config::AppConfig| {
        toml::to_string(config)
            .map_err(|e| AppError::Config(format!("failed to serialize config: {e}")))
    };
    if text(&file)? == text(&restored)? {
        return Ok(false);
    }
    config_copy::keep(&path, contents.as_bytes())?;
    Ok(true)
}

/// Set in `cfg` what a backup restores: its config snapshot and, for a
/// configuration that holds the key bundle inline, that.
fn restore_into(
    cfg: &mut crate::config::AppConfig,
    bc: &BackupConfig,
    inline_key_bundle: Option<&str>,
) {
    if let Some(hex) = inline_key_bundle {
        cfg.secrets.secret = Some(hex.to_owned());
    }
    if let Some(v) = &bc.vtc_did {
        cfg.vtc_did = Some(v.clone());
    }
    if let Some(v) = &bc.vtc_name {
        cfg.vtc_name = Some(v.clone());
    }
    if let Some(v) = &bc.vta_did {
        cfg.vta_did = Some(v.clone());
    }
    if let Some(v) = &bc.public_url {
        cfg.public_url = Some(v.clone());
    }
    if bc.messaging.is_some() {
        cfg.messaging = bc.messaging.clone();
    }
    if let Some(v) = &bc.jwt_signing_key {
        cfg.auth.jwt_signing_key = Some(v.clone());
    }
}

/// Apply the config snapshot + restore the signing key bundle, then
/// persist `config.toml` if it `changes`.
async fn apply_config(
    state: &AppState,
    secret_store: &dyn SecretStore,
    bc: &BackupConfig,
    key_bundle_hex: Option<&str>,
    changes: bool,
) -> Result<(), AppError> {
    // Restore the bundle first. The config-secret backend is read-only
    // at runtime (its bytes live inline in config.toml), so for it we
    // write the hex into the config; every other backend takes a `set`.
    let is_inline = secret_is_in_config(&state.config.read().await.secrets);
    if let Some(hex_s) = key_bundle_hex {
        let bundle_bytes = hex::decode(hex_s)
            .map_err(|e| AppError::Validation(format!("backup: bad key_bundle hex: {e}")))?;
        if !is_inline {
            secret_store
                .set(&bundle_bytes)
                .await
                .map_err(|e| AppError::SecretStore(format!("backup: restore key bundle: {e}")))?;
        }
    }

    let mut cfg = state.config.write().await;
    restore_into(&mut cfg, bc, key_bundle_hex.filter(|_| is_inline));
    if changes {
        cfg.save()?;
        config_copy::config_written(&cfg.config_path).map_err(AppError::Io)?;
    }
    Ok(())
}

fn encrypt_payload_inner(
    payload: &BackupPayload,
    password: &str,
    include_audit: bool,
    source_did: Option<String>,
) -> Result<BackupEnvelope, AppError> {
    let plaintext = serde_json::to_vec(payload)
        .map_err(|e| AppError::Internal(format!("backup serialize: {e}")))?;

    let mut salt = [0u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let key = derive_key(password, &salt, ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Internal(format!("backup aes key: {e}")))?;
    let ciphertext = cipher
        .encrypt((&nonce_bytes).into(), plaintext.as_ref())
        .map_err(|e| AppError::Internal(format!("backup encrypt: {e}")))?;

    Ok(BackupEnvelope {
        version: VERSION,
        format: FORMAT.into(),
        created_at: SystemTime::now(),
        source_did,
        source_version: env!("CARGO_PKG_VERSION").into(),
        kdf: KdfParams {
            algorithm: "argon2id".into(),
            salt: BASE64.encode(salt),
            m_cost: ARGON2_M_COST,
            t_cost: ARGON2_T_COST,
            p_cost: ARGON2_P_COST,
        },
        encryption: EncryptionParams {
            algorithm: "aes-256-gcm".into(),
            nonce: BASE64.encode(nonce_bytes),
        },
        includes_audit: include_audit,
        ciphertext: BASE64.encode(&ciphertext),
    })
}

async fn encrypt_payload(
    payload: &BackupPayload,
    password: &str,
    include_audit: bool,
    state: &AppState,
) -> Result<BackupEnvelope, AppError> {
    let source_did = state.config.read().await.vtc_did.clone();
    encrypt_payload_inner(payload, password, include_audit, source_did)
}

/// Decrypt + validate a backup envelope. Wrong password / tamper →
/// `Authentication` (the GCM tag failed).
pub fn decrypt_backup(
    envelope: &BackupEnvelope,
    password: &str,
) -> Result<BackupPayload, AppError> {
    if envelope.version != VERSION || envelope.format != FORMAT {
        return Err(AppError::Validation(format!(
            "unsupported backup format: {} v{}",
            envelope.format, envelope.version
        )));
    }
    if envelope.kdf.algorithm != "argon2id" {
        return Err(AppError::Validation(format!(
            "unsupported KDF '{}' (only argon2id)",
            envelope.kdf.algorithm
        )));
    }
    if !(MIN_M_COST..=MAX_M_COST).contains(&envelope.kdf.m_cost) {
        return Err(AppError::Validation(format!(
            "argon2 m_cost {} out of bounds [{MIN_M_COST}, {MAX_M_COST}]",
            envelope.kdf.m_cost
        )));
    }
    if !(MIN_T_COST..=MAX_T_COST).contains(&envelope.kdf.t_cost) {
        return Err(AppError::Validation("argon2 t_cost out of bounds".into()));
    }
    if !(MIN_P_COST..=MAX_P_COST).contains(&envelope.kdf.p_cost) {
        return Err(AppError::Validation("argon2 p_cost out of bounds".into()));
    }
    if envelope.encryption.algorithm != "aes-256-gcm" {
        return Err(AppError::Validation(format!(
            "unsupported cipher '{}' (only aes-256-gcm)",
            envelope.encryption.algorithm
        )));
    }

    let salt = BASE64
        .decode(&envelope.kdf.salt)
        .map_err(|e| AppError::Validation(format!("invalid salt: {e}")))?;
    if salt.len() != SALT_LEN {
        return Err(AppError::Validation(format!(
            "invalid salt length {} (expected {SALT_LEN})",
            salt.len()
        )));
    }
    let nonce_bytes = BASE64
        .decode(&envelope.encryption.nonce)
        .map_err(|e| AppError::Validation(format!("invalid nonce: {e}")))?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(AppError::Validation(format!(
            "invalid nonce length {} (expected {NONCE_LEN})",
            nonce_bytes.len()
        )));
    }
    let ciphertext = BASE64
        .decode(&envelope.ciphertext)
        .map_err(|e| AppError::Validation(format!("invalid ciphertext: {e}")))?;

    let key = derive_key(
        password,
        &salt,
        envelope.kdf.m_cost,
        envelope.kdf.t_cost,
        envelope.kdf.p_cost,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| AppError::Internal(format!("backup aes key: {e}")))?;
    // `try_from`, not the deprecated `from_slice`, which panicked on a wrong
    // length. The check at the top of this function already rejects that, so
    // this cannot fail — the point is that it can no longer panic if that
    // check is ever moved or removed.
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| AppError::Validation(format!("nonce must be {NONCE_LEN} bytes")))?;
    let plaintext = cipher
        .decrypt(&nonce, ciphertext.as_ref())
        .map_err(|_| AppError::Authentication("incorrect backup password".into()))?;

    serde_json::from_slice(&plaintext)
        .map_err(|e| AppError::Internal(format!("backup payload corrupt: {e}")))
}

fn derive_key(
    password: &str,
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], AppError> {
    let argon2 = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(m_cost, t_cost, p_cost, Some(32))
            .map_err(|e| AppError::Validation(format!("argon2 params: {e}")))?,
    );
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| AppError::Internal(format!("argon2 hash: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `BACKED_UP` and `backed_up_handle` are two lists of the same thing, and nothing in
    /// the type system makes them agree — the match ends in `_ => return None`, so a
    /// keyspace added to one and not the other fails at *backup time* with
    /// "no AppState handle for keyspace", which is a runtime error on the one operation an
    /// operator runs when something has already gone wrong.
    ///
    /// That is exactly how `rooms` and `room_records` broke every backup test: added to the
    /// partition, absent from the map, and no compile error anywhere. This pins the two
    /// together the way the partition census pins the partition.
    #[tokio::test]
    async fn every_backed_up_keyspace_has_a_handle() {
        let tv = crate::test_support::build_test_vtc().await;
        let missing: Vec<&str> = keyspaces::BACKED_UP
            .iter()
            .filter(|name| backed_up_handle(&tv.state, name).is_none())
            .copied()
            .collect();
        assert!(
            missing.is_empty(),
            "these keyspaces are in BACKED_UP but `backed_up_handle` does not map them, so \
             every export would fail at runtime: {missing:?}"
        );
    }

    /// The other direction: a handle for a keyspace nothing backs up is dead code that
    /// reads as coverage.
    #[tokio::test]
    async fn no_handle_maps_a_keyspace_that_is_not_backed_up() {
        let tv = crate::test_support::build_test_vtc().await;
        let stray: Vec<&str> = keyspaces::EXCLUDED_FROM_BACKUP
            .iter()
            .filter(|name| backed_up_handle(&tv.state, name).is_some())
            .copied()
            .collect();
        assert!(
            stray.is_empty(),
            "`backed_up_handle` maps keyspaces excluded from backup: {stray:?}"
        );
    }

    fn sample_payload() -> BackupPayload {
        BackupPayload {
            config: BackupConfig {
                vtc_did: Some("did:webvh:vtc.example.com:abc".into()),
                vtc_name: Some("Acme".into()),
                vta_did: Some("did:webvh:vta.example.com:xyz".into()),
                public_url: Some("https://vtc.example.com".into()),
                messaging: None,
                jwt_signing_key: Some("sign-key".into()),
            },
            key_bundle_hex: Some(hex::encode(b"bundle-bytes")),
            keyspaces: vec![
                KeyspaceDump {
                    name: keyspaces::ACL.into(),
                    rows: vec![(
                        BASE64.encode("acl:did:key:z6Mk"),
                        BASE64.encode(r#"{"r":1}"#),
                    )],
                },
                KeyspaceDump {
                    name: keyspaces::STATUS_LISTS.into(),
                    // a binary-ish value to prove base64 round-trips it
                    rows: vec![(BASE64.encode("sl:0"), BASE64.encode([0u8, 159, 146, 150]))],
                },
            ],
        }
    }

    fn enc(p: &BackupPayload, pw: &str) -> BackupEnvelope {
        encrypt_payload_inner(p, pw, false, p.config.vtc_did.clone()).unwrap()
    }

    #[test]
    fn roundtrip() {
        let p = sample_payload();
        let env = enc(&p, "correct-horse-battery");
        assert_eq!(env.version, 1);
        assert_eq!(env.format, "vtc-backup-v1");
        assert_eq!(env.kdf.algorithm, "argon2id");
        assert_eq!(env.encryption.algorithm, "aes-256-gcm");

        let back = decrypt_backup(&env, "correct-horse-battery").unwrap();
        assert_eq!(back.config.vtc_did, p.config.vtc_did);
        assert_eq!(back.key_bundle_hex, p.key_bundle_hex);
        assert_eq!(back.keyspaces.len(), 2);
        assert_eq!(
            back.keyspaces[1].rows[0].1,
            BASE64.encode([0u8, 159, 146, 150])
        );
    }

    #[test]
    fn wrong_password_fails() {
        let env = enc(&sample_payload(), "the-right-password");
        let err = decrypt_backup(&env, "the-wrong-password").unwrap_err();
        assert!(format!("{err}").contains("incorrect backup password"));
    }

    #[test]
    fn tampered_ciphertext_detected() {
        let mut env = enc(&sample_payload(), "twelve-char-pw!!");
        let mut ct = BASE64.decode(&env.ciphertext).unwrap();
        *ct.last_mut().unwrap() ^= 0xFF;
        env.ciphertext = BASE64.encode(&ct);
        assert!(decrypt_backup(&env, "twelve-char-pw!!").is_err());
    }

    #[test]
    fn rejects_bad_format_and_param_bounds() {
        let good = enc(&sample_payload(), "twelve-char-pw!!");

        let mut bad = good.clone();
        bad.format = "vta-backup-v1".into();
        assert!(decrypt_backup(&bad, "twelve-char-pw!!").is_err());

        let mut bad = good.clone();
        bad.kdf.m_cost = MAX_M_COST + 1;
        assert!(decrypt_backup(&bad, "twelve-char-pw!!").is_err());

        let mut bad = good.clone();
        bad.kdf.algorithm = "scrypt".into();
        assert!(decrypt_backup(&bad, "twelve-char-pw!!").is_err());

        let mut bad = good;
        bad.kdf.salt = BASE64.encode([0u8; 8]); // wrong length
        assert!(decrypt_backup(&bad, "twelve-char-pw!!").is_err());
    }

    #[test]
    fn an_entry_to_grant_again_is_named_in_one_word() {
        use crate::acl::{AdminAuthority, VtcAclEntry, VtcRole, migrate::Migrated};
        let entry = VtcAclEntry::new(
            "did:key:z6MkA\u{1b}[2J, did:key:z6MkB",
            VtcRole::Member,
            AdminAuthority::none(),
            "test",
        );
        let how = Migrated::NeedsRegrant { contexts: vec![] };
        let said = regrant_note(&[(vec![], entry, how)]);
        assert!(
            said.ends_with("acl/update: did:key:z6MkA\\u{1b}[2J,\\u{20}did:key:z6MkB"),
            "{said}"
        );
    }

    #[test]
    fn did_guard_fresh_install_accepts_any() {
        check_vtc_did_compatibility(None, Some("did:key:z6MkAny")).unwrap();
        check_vtc_did_compatibility(Some(""), Some("did:key:z6MkAny")).unwrap();
        check_vtc_did_compatibility(None, None).unwrap();
    }

    #[test]
    fn did_guard_matching_accepted() {
        check_vtc_did_compatibility(Some("did:key:z6MkSame"), Some("did:key:z6MkSame")).unwrap();
    }

    /// The variable overrides the file at the next start, so keys restored into the file would not
    /// be used. A backend that keeps its keys elsewhere does not read the variable.
    #[test]
    fn keys_the_environment_would_override_are_refused() {
        use crate::config::{SecretBackend, SecretsConfig};
        let in_config = SecretsConfig {
            secret: Some("aa".into()),
            ..Default::default()
        };
        assert!(check_key_bundle_lasts(&in_config, None, Some("bb")).is_ok());
        assert!(check_key_bundle_lasts(&in_config, Some("bb"), None).is_ok());
        assert!(check_key_bundle_lasts(&in_config, Some("BB\n"), Some("bb")).is_ok());
        for named in ["aa", "not hex"] {
            let refused = check_key_bundle_lasts(&in_config, Some(named), Some("bb")).unwrap_err();
            let said = refused.to_string();
            assert!(said.contains("VTC_SECRETS_SECRET"), "{said}");
            assert!(!said.contains("not hex"), "the value is a secret: {said}");
        }
        let elsewhere = SecretsConfig {
            backend: Some(SecretBackend::Keyring),
            ..in_config.clone()
        };
        assert!(check_key_bundle_lasts(&elsewhere, Some("aa"), Some("bb")).is_ok());
        assert!(check_key_bundle_lasts(&elsewhere, None, Some("not hex")).is_err());
    }

    #[test]
    fn did_guard_mismatch_rejected() {
        let err =
            check_vtc_did_compatibility(Some("did:key:z6MkRunning"), Some("did:key:z6MkForeign"))
                .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("vtc_did mismatch"), "{msg}");
        assert!(
            msg.contains("z6MkForeign") && msg.contains("z6MkRunning"),
            "{msg}"
        );
    }
}
