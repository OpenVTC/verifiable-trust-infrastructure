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
    // A restore counts itself and records that it runs under this guard, so it is seen here
    // either as running or, by `refuse_if_restored_since`, as begun later.
    let _held = state.elections.hold_issuance().await;
    if backup::import_in_progress(&state.config_ks).await? {
        return Err(AppError::Conflict(
            "this community is being restored from a backup, so its state is not whole and no \
             backup was exported. Export again once the import has completed. If it does not \
             end, it has to be completed on the community's host with `vtc admin import-backup`"
                .into(),
        ));
    }
    Ok(state.elections.restores())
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
/// `actor_did` is the super-administrator the spine authenticated; the audit
/// row names it.
pub(crate) async fn import_inner(
    state: &AppState,
    actor_did: &str,
    envelope: &BackupEnvelope,
    password: &str,
    confirm: bool,
) -> Result<ImportResult, TaskError> {
    let store = create_secret_store(&*state.config.read().await)?;
    backup::import_backup_for(
        state,
        store.as_ref(),
        envelope,
        password,
        confirm,
        Some(actor_did),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestVtc;

    /// An export that a restore began under is refused, whether or not that restore has ended.
    #[tokio::test]
    async fn a_restore_that_begins_during_an_export_refuses_it() {
        let vtc = TestVtc::builder().build().await;
        let before = restores_before_export(&vtc.state).await.unwrap();
        refuse_if_restored_since(&vtc.state, before).unwrap();
        drop(vtc.state.elections.restore_begins().await);
        let refused = refuse_if_restored_since(&vtc.state, before).unwrap_err();
        assert!(matches!(refused, AppError::Conflict(_)), "{refused}");
        // The next export starts afresh.
        let before = restores_before_export(&vtc.state).await.unwrap();
        refuse_if_restored_since(&vtc.state, before).unwrap();
    }
}
