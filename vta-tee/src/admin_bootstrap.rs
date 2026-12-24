//! Auto-bootstrap a super-admin credential on first TEE boot.
//!
//! Two paths:
//!
//! 1. **`admin_did` configured** — create the ACL entry for the operator's
//!    known DID and close the first-boot carve-out. The operator keeps the
//!    corresponding private key off-enclave.
//! 2. **No `admin_did` configured** — leave the first-boot carve-out OPEN.
//!    The operator completes the swap via the sealed-bootstrap flow
//!    (`POST /bootstrap/request` with attestation, Phase 3). The first
//!    successful swap closes the carve-out.
//!
//! Legacy behavior pre-Phase-3 was to auto-generate a random admin
//! credential on first boot and store it under `tee:admin_credential` for
//! retrieval via `GET /attestation/admin-credential`. That endpoint is
//! gone; startup migrates any stored row out of the store.

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use vta_config::AppConfig;
use vta_support::contexts;
use vti_common::acl::{AclEntry, Role, any_administrator_entry, store_acl_entry};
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
/// [`maybe_bootstrap_admin`] runs before the audit sink exists, so it queues
/// its event under [`BOOT_AUDIT_PENDING_KEY`] in the same store write as the
/// change it records; the server records it once its sink is up and only then
/// removes it, so a crash between the two leaves it queued, not lost.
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

/// Audit action for the first administrator enrolled from `[tee.kms]
/// admin_did`, and for its refusal.
pub const CONFIG_ADMIN_AUDIT_ACTION: &str = "bootstrap.config_admin";

async fn queue_boot_audit(
    keys_ks: &KeyspaceHandle,
    event: &PendingBootAudit,
) -> Result<(), AppError> {
    let bytes = serde_json::to_vec(event)
        .map_err(|e| AppError::Internal(format!("failed to encode boot audit event: {e}")))?;
    keys_ks.insert_raw(BOOT_AUDIT_PENDING_KEY, bytes).await
}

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

/// Bootstrap a super-admin credential on first boot.
///
/// - If an admin credential already exists in the store, this is a no-op.
/// - Otherwise: creates the admin context, generates a `did:key`, creates
///   an ACL entry, encodes a `CredentialBundle`, and writes it to both
///   the encrypted keys keyspace and the unencrypted bootstrap keyspace.
///
/// Returns `Ok(())` on success or if bootstrap is not needed.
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
    let acl_ks = apply_enc(store.keyspace(vta_keyspaces::ACL)?);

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

    // Use the operator-provided admin DID if configured, otherwise generate one
    if let Some(ref admin_did) = kms_config.admin_did {
        // VTI-ACL-059 item 3: a first administrator from configuration is
        // written only while the node has no administrator at all, whoever
        // wrote it. The sentinel above is not enough on its own: a host that
        // deletes it must not get the configured DID re-enrolled over an
        // administrator the node already has.
        if any_administrator_entry(&acl_ks).await? {
            warn!(
                security_alert = true,
                did = %admin_did,
                "config admin_did not enrolled: the node already has an administrator \
                 entry but no carve-out sentinel (VTI-ACL-059 item 3)"
            );
            queue_boot_audit(
                &keys_ks,
                &PendingBootAudit {
                    action: CONFIG_ADMIN_AUDIT_ACTION.into(),
                    actor: admin_did.clone(),
                    resource: admin_did.clone(),
                    outcome: "denied".into(),
                    detail: "config admin_did not enrolled: an administrator entry already \
                             exists (VTI-ACL-059 item 3)"
                        .into(),
                },
            )
            .await?;
            store.persist().await?;
            return Ok(());
        }

        // Operator-provided DID — just create the ACL entry. Carve-out is
        // closed immediately because the admin identity is already known.
        info!(did = %admin_did, context_id, "bootstrapping super-admin from config admin_did");

        let entry = AclEntry::new(admin_did.clone(), Role::Admin, "tee:bootstrap")
            .with_label(Some("TEE bootstrap admin".to_string()));
        store_acl_entry(&acl_ks, &entry).await?;

        keys_ks
            .insert_raw(BOOTSTRAP_CARVEOUT_CLOSED_KEY, admin_did.as_bytes().to_vec())
            .await?;

        // VTI-AUD-001: the entry is recorded in the audit trail. The audit
        // sink does not exist yet at this point of boot, so the event is
        // queued in the same store write and recorded by the server once its
        // sink is up ([`take_pending_boot_audit`]).
        queue_boot_audit(
            &keys_ks,
            &PendingBootAudit {
                action: CONFIG_ADMIN_AUDIT_ACTION.into(),
                actor: admin_did.clone(),
                resource: admin_did.clone(),
                outcome: "success".into(),
                detail: format!(
                    "first administrator {admin_did} enrolled from the attested configuration \
                     ([tee.kms] admin_did)"
                ),
            },
        )
        .await?;

        store.persist().await?;

        info!(
            did = %admin_did,
            context_id,
            "super-admin ACL created — connect using the private key for this DID"
        );
    } else {
        // No admin_did configured — leave the first-boot carve-out OPEN.
        // The holder of `tee.bootstrap_claim_did` completes the swap with
        // `pnm bootstrap connect --claim-did <did>`, which triggers the Mode B
        // attestation branch and closes the carve-out.
        info!(
            context_id,
            "no admin_did configured — first-boot carve-out remains open for \
             sealed-bootstrap Mode B"
        );
        store.persist().await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::acl::get_acl_entry;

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

    /// VTI-AUD-001: the config enrolment is queued for the audit trail.
    #[tokio::test]
    async fn config_admin_enrolment_is_queued_for_audit() {
        let (store, _dir) = store();
        maybe_bootstrap_admin(&config(), &store, None)
            .await
            .unwrap();

        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        assert!(get_acl_entry(&acl, ADMIN).await.unwrap().is_some());
        let keys = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let event = pending_boot_audit(&keys).await.unwrap().expect("queued");
        assert_eq!(event.action, CONFIG_ADMIN_AUDIT_ACTION);
        assert_eq!(event.outcome, "success");
        assert_eq!(event.resource, ADMIN);
        clear_pending_boot_audit(&keys).await.unwrap();
        assert!(pending_boot_audit(&keys).await.unwrap().is_none());
    }

    /// VTI-ACL-059 item 3: with the sentinel gone, a node that already has an
    /// administrator does not get the configured DID enrolled again, and the
    /// refusal is queued for the audit trail.
    #[tokio::test]
    async fn vti_acl_059_config_admin_is_not_enrolled_once_an_administrator_exists() {
        let (store, _dir) = store();
        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        let other = "did:key:z6MkOtherAdministrator";
        store_acl_entry(&acl, &AclEntry::new(other, Role::Admin, "offline"))
            .await
            .unwrap();

        maybe_bootstrap_admin(&config(), &store, None)
            .await
            .unwrap();

        assert!(get_acl_entry(&acl, ADMIN).await.unwrap().is_none());
        let keys = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let event = pending_boot_audit(&keys).await.unwrap().expect("queued");
        assert_eq!(event.outcome, "denied");
    }
}
