//! Encrypted backup / restore (P3.9), as the Trust Task handlers perform it.
//!
//! There is no REST route: a community backup moves only as the
//! `vtc/backup/export` and `backup/*` Trust Tasks over TSP or DIDComm, per the
//! backup Channel requirement (trustoverip/dtgwg-trust-tasks-tf#646).
//! [`export_inner`] and [`import_inner`] are what those handlers call. The
//! heavy lifting — keyspace census, crypto, identity guard, crash-safe replay
//! — lives in [`crate::backup`].

use serde::Serialize;

use crate::backup::{self, BackupEnvelope, ImportResult};
use crate::error::TaskError;
use crate::keys::seed_store::create_secret_store;
use crate::server::AppState;
use crate::store::keyspaces;
use vtc_audit::{AuditEvent, BackupData};
use vti_common::error::AppError;

/// `{ envelope: … }` — the shape `vtc/backup/export/0.1` publishes.
///
/// The handler returned the bare `BackupEnvelope` until #1059's witness put it
/// beside its own schema. The inner object always conformed member for member;
/// only the wrapper was missing.
#[derive(Debug, Serialize, utoipa::ToSchema)]
#[schema(as = BackupExportResponse)]
pub struct ExportResponse {
    pub envelope: BackupEnvelope,
}

/// The export behind the signed `vtc/backup/export/0.1` document
/// (`trust_tasks::handle_backup_export`) and the chunked `backup/*` export.
/// `actor_did` is the super-admin the spine authenticated, and it is what the
/// audit row names.
pub(crate) async fn export_inner(
    state: &AppState,
    actor_did: &str,
    password: &str,
    include_audit: bool,
) -> Result<ExportResponse, TaskError> {
    // A backup carries the community's keys, and an unrecorded copy of them is
    // not permitted: with no audit trail to write to, the export is refused
    // before anything is serialized, and the row is written before the
    // envelope is returned. A failed write refuses the export.
    let Some(writer) = state.audit_writer.as_ref() else {
        return Err(TaskError::App(AppError::Internal(
            "the backup was not exported: this VTC has no audit trail to record it in, and an \
             unrecorded export is not permitted"
                .into(),
        )));
    };
    let restores = restores_before_export(state).await?;
    let store = create_secret_store(&*state.config.read().await)?;
    let envelope = backup::export_backup(state, store.as_ref(), password, include_audit).await?;
    refuse_if_restored_since(state, restores)?;
    writer
        .write(
            actor_did,
            None,
            AuditEvent::BackupExported(BackupData {
                keyspace_count: keyspaces::BACKED_UP.len() as u32,
                vtc_did: envelope.source_did.clone(),
            }),
        )
        .await?;
    Ok(ExportResponse { envelope })
}

/// How many restores have begun, refusing while one runs or after one that did not finish: what
/// is stored then is part of the old community and part of the restored one, and a backup of it
/// would restore as neither.
async fn restores_before_export(state: &AppState) -> Result<u64, AppError> {
    // Counted before the look: a restore is seen here as unfinished, or by
    // `refuse_if_restored_since` as begun later. Nothing is held, so an export neither waits for a
    // restore nor holds one up.
    let restores = state.elections.restores();
    if state.elections.restore_unfinished() || backup::import_in_progress(&state.config_ks).await? {
        return Err(AppError::Conflict(
            "this community is being restored from a backup, so its state is not whole and no \
             backup was exported. Export again once the import has completed. If it does not \
             end, it has to be completed on the community's host with `vtc admin import-backup`"
                .into(),
        ));
    }
    Ok(restores)
}

/// Refuse an export that a restore began under: it may have read rows from before and after.
fn refuse_if_restored_since(state: &AppState, restores: u64) -> Result<(), AppError> {
    if state.elections.restores() == restores {
        return Ok(());
    }
    Err(AppError::Conflict(
        "a backup was imported while this one was being taken, so nothing was exported; export \
         again once the import has completed"
            .into(),
    ))
}

/// The import behind the chunked `backup/finalize-import/0.1`, with the
/// envelope assembled from `put-chunk`s (`trust_tasks::backup_tasks`).
/// `by` is the super-administrator the spine authenticated, or the operator on
/// the host (`server::import_backup_offline`).
pub(crate) async fn import_inner(
    state: &AppState,
    by: backup::ImportedBy<'_>,
    envelope: &BackupEnvelope,
    password: &str,
    confirm: bool,
) -> Result<ImportResult, TaskError> {
    let store = create_secret_store(&*state.config.read().await)?;
    backup::import_backup_for(state, store.as_ref(), envelope, password, confirm, Some(by)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TEST_VTC_DID, TestVtc};

    /// An export that a restore began under is refused, whether or not that restore has ended.
    #[tokio::test]
    async fn a_restore_that_begins_during_an_export_refuses_it() {
        let vtc = TestVtc::builder().build().await;
        let before = restores_before_export(&vtc.state).await.unwrap();
        refuse_if_restored_since(&vtc.state, before).unwrap();
        let restore = vtc.state.elections.restore().await;
        let refused = restores_before_export(&vtc.state).await.unwrap_err();
        assert!(matches!(refused, AppError::Conflict(_)), "{refused}");
        // One with other keys is whole once it completed, though elections wait for the restart.
        restore.other_keys();
        restore.completed();
        drop(restore);
        assert!(vtc.state.elections.restore_pending());
        let refused = refuse_if_restored_since(&vtc.state, before).unwrap_err();
        assert!(matches!(refused, AppError::Conflict(_)), "{refused}");
        // The next export starts afresh.
        let before = restores_before_export(&vtc.state).await.unwrap();
        refuse_if_restored_since(&vtc.state, before).unwrap();
    }

    /// What an import on the host that failed leaves refused, one that completes opens again, and
    /// only that one is raised for the administrators (VTI-VOT-022, VTI-VTC-023).
    #[tokio::test]
    async fn a_failed_host_import_refuses_exports_and_elections_until_one_completes() {
        const PASSWORD: &str = "a-long-enough-backup-password";
        const ADMIN: &str = "did:key:zAdmin";
        let vtc = TestVtc::builder()
            .vtc_did(TEST_VTC_DID)
            .with_audit(true)
            .build()
            .await;
        let state = &vtc.state;
        {
            let mut config = state.config.write().await;
            config.secrets.backend = Some(crate::config::SecretBackend::Plaintext);
            let store = create_secret_store(&config).unwrap();
            store.set(b"signing-bundle").await.unwrap();
            // Its folder does not exist, which nothing finds out before the write.
            config.config_path = vtc.data_dir().join("missing/config.toml");
        }
        let exported = || export_inner(state, ADMIN, PASSWORD, false);
        let backup = exported().await.unwrap().envelope;
        let import = || {
            let by = backup::ImportedBy::Operator;
            import_inner(state, by, &backup, PASSWORD, true)
        };
        let raised = || async {
            let items = crate::admin_actions::all(state).await.unwrap();
            let host = items
                .iter()
                .filter(|i| i.payload["command"] == "importBackup");
            host.count()
        };

        import().await.unwrap_err();
        let refused = exported().await.unwrap_err().to_string();
        assert!(
            refused.contains("being restored from a backup"),
            "{refused}"
        );
        assert!(state.elections.acting().is_err());
        assert_eq!(raised().await, 0);

        state.config.write().await.config_path = vtc.data_dir().join("config.toml");
        import().await.unwrap();
        exported().await.unwrap();
        assert!(state.elections.acting().is_ok());
        assert_eq!(raised().await, 1);
    }
}
