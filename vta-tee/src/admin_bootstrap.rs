//! First TEE boot: prepare for the first administrator's claim.
//!
//! No entry is written here. The first administrator is enrolled only by the
//! Mode B claim (`POST /bootstrap/request`) of the configured claim identifier
//! — `tee.bootstrap_claim_did`, or `[tee.kms] admin_did` (VTI-ACL-059) — which
//! writes it as a bootstrap entry with a claim deadline that the client then
//! rotates onto a key it mints (VTI-CLT-014, VTI-CLT-025). The first
//! successful claim closes the carve-out.
//!
//! Before, a configured `admin_did` was written at boot as a standing
//! super-admin entry. That is a grant of standing by configuration, which
//! VTI-ACL-001 forbids and VTI-ACL-059 replaces with the claim: the DID is now
//! the claim identifier, and a node that already enrolled it keeps its entry
//! and its closed carve-out.
//!
//! Legacy behavior pre-Phase-3 was to auto-generate a random admin
//! credential on first boot and store it under `tee:admin_credential` for
//! retrieval via `GET /attestation/admin-credential`. That endpoint is
//! gone; startup migrates any stored row out of the store.

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use vta_config::AppConfig;
use vta_support::contexts;
use vti_common::error::AppError;
use vti_common::store::{KeyspaceHandle, Store};

/// Sentinel indicating the TEE first-boot carve-out has been closed. Written
/// either by `maybe_bootstrap_admin` (when an operator DID is configured) or
/// by `POST /bootstrap/request` after a successful Mode B swap. When present,
/// any subsequent Mode B attempt is rejected.
pub const BOOTSTRAP_CARVEOUT_CLOSED_KEY: &str = "tee:bootstrap-carveout-closed";

/// Legacy store key for the pre-Phase-3 auto-generated admin credential.
/// No longer written; cleaned up on first startup after the upgrade.
pub const LEGACY_ADMIN_CREDENTIAL_KEY: &str = "tee:admin_credential";

/// A boot-time audit event queued for the server to record (VTI-AUD-001).
///
/// An earlier build's [`maybe_bootstrap_admin`] ran before the audit sink
/// existed, so it queued its event under [`BOOT_AUDIT_PENDING_KEY`]; the server
/// records any such event once its sink is up and only then removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBootAudit {
    /// The audit action.
    pub action: String,
    /// Who the event is attributed to.
    pub actor: String,
    /// The resource acted on.
    pub resource: String,
    /// `success` or `denied`.
    pub outcome: String,
    /// What happened, for the operator.
    pub detail: String,
}

/// Where [`PendingBootAudit`] is queued, in the keys keyspace.
pub const BOOT_AUDIT_PENDING_KEY: &str = "tee:boot-audit-pending";

/// Audit action for the first administrator an earlier build enrolled from
/// `[tee.kms] admin_did`, and for its refusal. No longer queued; kept so an
/// event an earlier build queued is still recorded under its own name.
pub const CONFIG_ADMIN_AUDIT_ACTION: &str = "bootstrap.config_admin";

/// The queued boot audit event, if any. The caller records it and then calls
/// [`clear_pending_boot_audit`]. A row that does not decode is returned as a
/// `denied` event naming the problem, so it is still recorded, not dropped.
pub async fn pending_boot_audit(
    keys_ks: &KeyspaceHandle,
) -> Result<Option<PendingBootAudit>, AppError> {
    let Some(raw) = keys_ks.get_raw(BOOT_AUDIT_PENDING_KEY).await? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&raw).unwrap_or_else(|e| {
        PendingBootAudit {
            action: CONFIG_ADMIN_AUDIT_ACTION.into(),
            actor: "vta".into(),
            resource: "bootstrap".into(),
            outcome: "denied".into(),
            detail: format!("queued boot audit event did not decode: {e}"),
        }
    })))
}

/// Remove the queued boot audit event once it has been recorded.
pub async fn clear_pending_boot_audit(keys_ks: &KeyspaceHandle) -> Result<(), AppError> {
    keys_ks.remove(BOOT_AUDIT_PENDING_KEY).await
}

/// Prepare the first boot for the first administrator's claim.
///
/// - Retires the legacy pre-Phase-3 admin credential row, if present.
/// - If the carve-out is closed, does nothing.
/// - Otherwise creates the admin context and leaves the carve-out open for the
///   configured claim identifier's Mode B claim (VTI-ACL-059). Writes no ACL
///   entry.
///
/// Returns `Ok(())` on success or if nothing is needed.
pub async fn maybe_bootstrap_admin(
    config: &AppConfig,
    store: &Store,
    storage_encryption_key: Option<[u8; 32]>,
) -> Result<(), AppError> {
    // Guard: no KMS config means no TEE bootstrap
    let kms_config = match &config.tee.kms {
        Some(kms) => kms,
        None => return Ok(()),
    };

    // Open keyspaces
    let apply_enc = |ks: KeyspaceHandle| -> KeyspaceHandle {
        if let Some(key) = storage_encryption_key {
            ks.with_encryption(key)
        } else {
            ks
        }
    };
    let keys_ks = apply_enc(store.keyspace(vta_keyspaces::KEYS)?);
    let contexts_ks = apply_enc(store.keyspace(vta_keyspaces::CONTEXTS)?);

    // One-time migration: if the legacy pre-Phase-3 credential row is still in
    // the store, the old endpoint retrieving it is gone. Move any operator
    // copies they already have, then retire the row so the carve-out reflects
    // real state.
    if keys_ks
        .get_raw(LEGACY_ADMIN_CREDENTIAL_KEY)
        .await?
        .is_some()
    {
        info!("migrating legacy tee:admin_credential row — carve-out now closed");
        keys_ks.remove(LEGACY_ADMIN_CREDENTIAL_KEY).await?;
        // Old row might also be mirrored in the bootstrap keyspace.
        if let Ok(bootstrap_ks) = store.keyspace(vta_keyspaces::BOOTSTRAP) {
            let _ = bootstrap_ks.remove(LEGACY_ADMIN_CREDENTIAL_KEY).await;
        }
        keys_ks
            .insert_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY, b"legacy-migrated".to_vec())
            .await?;
        store.persist().await?;
        return Ok(());
    }

    // Carve-out already closed by a prior boot (operator DID path) or a
    // prior Mode B swap.
    if keys_ks
        .get_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY)
        .await?
        .is_some()
    {
        info!("tee first-boot carve-out already closed — skipping");
        return Ok(());
    }

    let context_id = &kms_config.admin_context_id;

    // Create admin context if it doesn't exist
    let _ctx = match contexts::get_context(&contexts_ks, context_id).await? {
        Some(ctx) => ctx,
        None => contexts::create_context(&contexts_ks, context_id, "Default Admin Context")
            .await
            .map_err(|e| AppError::Internal(format!("failed to create admin context: {e}")))?,
    };

    // VTI-ACL-059: the configured claim identifier is honoured by the Mode B
    // claim, never written here. Leave the carve-out open for it.
    match config.tee.configured_claim_did() {
        Some(did) => info!(
            claim_did = %did,
            context_id,
            "first-boot carve-out open for the configured claim identifier — claim it with \
             `pnm bootstrap connect --claim-did {did}` (VTI-ACL-059)"
        ),
        None => warn!(
            context_id,
            "no claim identifier configured (tee.bootstrap_claim_did or tee.kms.admin_did) — \
             no first-boot administrator claim will be accepted"
        ),
    }
    store.persist().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::acl::{AclEntry, Role, get_acl_entry, store_acl_entry};

    const ADMIN: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn config() -> AppConfig {
        serde_json::from_value(serde_json::json!({
            "tee": { "kms": {
                "region": "eu-west-1",
                "key_arn": "arn:aws:kms:eu-west-1:000000000000:key/test",
                "admin_did": ADMIN,
            }}
        }))
        .expect("test config")
    }

    fn store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        (store, dir)
    }

    /// VTI-ACL-059, VTI-ACL-001: a configured `admin_did` is a claim
    /// identifier, not a grant. First boot writes no entry for it, queues no
    /// enrolment, and leaves the carve-out open for its claim.
    #[tokio::test]
    async fn vti_acl_059_config_admin_did_is_not_enrolled_at_boot() {
        let (store, _dir) = store();
        maybe_bootstrap_admin(&config(), &store, None)
            .await
            .unwrap();

        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        assert!(get_acl_entry(&acl, ADMIN).await.unwrap().is_none());
        let keys = store.keyspace(vta_keyspaces::KEYS).unwrap();
        assert!(pending_boot_audit(&keys).await.unwrap().is_none());
        assert!(
            keys.get_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY)
                .await
                .unwrap()
                .is_none(),
            "the carve-out stays open for the claim"
        );
        assert_eq!(config().tee.configured_claim_did(), Some(ADMIN));
    }

    /// A node an earlier build enrolled from `admin_did` keeps its entry and
    /// its closed carve-out: nothing here undoes it.
    #[tokio::test]
    async fn an_earlier_config_enrolment_is_left_alone() {
        let (store, _dir) = store();
        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        let keys = store.keyspace(vta_keyspaces::KEYS).unwrap();
        store_acl_entry(&acl, &AclEntry::new(ADMIN, Role::Admin, "tee:bootstrap"))
            .await
            .unwrap();
        keys.insert_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY, ADMIN.as_bytes().to_vec())
            .await
            .unwrap();

        maybe_bootstrap_admin(&config(), &store, None)
            .await
            .unwrap();

        assert!(get_acl_entry(&acl, ADMIN).await.unwrap().is_some());
        assert!(
            keys.get_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY)
                .await
                .unwrap()
                .is_some()
        );
    }
}
