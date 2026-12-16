//! Signed audit checkpoints, wired to this VTA's own key.
//!
//! The mechanism is `vta_audit::checkpoint`; this module gives it the key and
//! the cadence. A checkpoint is signed with the VTA's resident **authentication**
//! key — the one every reply is already signed with ([`super::super::trust_tasks`]'s
//! `sign_response`) — so an auditor holding the VTA's DID document can check it
//! with no shared secret. Every HCP event is a row of the log it covers, so the
//! HCP audit log is held at HCP 8.7's `signed-checkpoints` level.
//!
//! Nothing is signed while the VTA has no resident signing key (before setup):
//! the emitter waits, and a verify reports what it finds against no key.

use std::collections::BTreeMap;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use tracing::{info, warn};
use vta_sdk::protocols::audit_management::verify::CheckpointReport;

use std::sync::Arc;

use affinidi_tdk::secrets_resolver::ThreadedSecretsResolver;
use vti_common::store::KeyspaceHandle;

use crate::server::AppState;

/// What checkpointing may reach (§5.8.3 of the post-quantum design): the audit log, its
/// checkpoints, the resident key it signs with and the configured cadence. Not the rest of the
/// configuration (which holds the session key) and no other subsystem's records.
pub struct CheckpointDeps {
    audit_ks: KeyspaceHandle,
    audit_checkpoint_ks: KeyspaceHandle,
    secrets_resolver: Option<Arc<ThreadedSecretsResolver>>,
    /// The live own key ids, read at each checkpoint: a switch to changed ids
    /// (`own_identity::switch_own_keys`) reaches the next one.
    own_keys: crate::operations::own_identity::LiveOwnKeys,
    interval_secs: u64,
}

impl CheckpointDeps {
    /// Checkpointing's share of the service's state, with the cadence read now.
    pub async fn of(state: &AppState) -> Self {
        Self {
            audit_ks: state.audit_ks.clone(),
            audit_checkpoint_ks: state.audit_checkpoint_ks.clone(),
            secrets_resolver: state.secrets_resolver.clone(),
            own_keys: state.own_keys.clone(),
            interval_secs: state.config.read().await.audit.checkpoint_interval_secs,
        }
    }
}

/// The resident authentication key and its verification method, if this VTA
/// has one.
/// None while the key is refused (#3284 sixth review, S8): a checkpoint
/// signed by a retired key would verify against nothing current, and a
/// retired key signs nothing; the interval's checkpoint is skipped.
async fn signer(deps: &CheckpointDeps) -> Option<(SigningKey, String)> {
    let vm = deps.own_keys.signing_vm_id()?;
    let resolver = deps.secrets_resolver.as_ref()?;
    let secret = match crate::operations::own_identity::own_secret(&**resolver, &vm).await {
        Ok(held) => held?,
        Err(refused) => {
            warn!(vm = %vm, "audit checkpoint skipped: {refused}");
            return None;
        }
    };
    let bytes: [u8; 32] = secret.get_private_bytes().try_into().ok()?;
    Some((SigningKey::from_bytes(&bytes), vm))
}

/// Emit a checkpoint every `[audit] checkpoint_interval_secs` until the task
/// is dropped. Returns at once when checkpoints are disabled (`0`).
pub async fn checkpoint_loop(deps: CheckpointDeps) {
    let secs = deps.interval_secs;
    if secs == 0 {
        warn!(
            "audit checkpoints are DISABLED ([audit] checkpoint_interval_secs = 0): the audit \
             log is hash-chained only, so a store-level adversary can shorten or rewrite it \
             undetectably"
        );
        return;
    }
    let interval = Duration::from_secs(secs.max(60));
    info!(
        interval_secs = interval.as_secs(),
        "audit checkpoints enabled"
    );
    loop {
        tokio::time::sleep(interval).await;
        emit(&deps).await;
    }
}

/// Emit one checkpoint signed by the resident authentication key, read
/// under the live ids now; `false` when there is none, or it was retired.
pub(crate) async fn emit(deps: &CheckpointDeps) -> bool {
    let Some((key, vm)) = signer(deps).await else {
        return false;
    };
    // A switch to changed ids between the read and the signature retires the
    // key read (VTI-KEY-125): checked again at the moment it signs, and the
    // checkpoint is skipped rather than signed by a retired key.
    if crate::operations::own_identity::own_signing_key_retired(&vm, &key) {
        warn!(vm = %vm, "audit checkpoint skipped: its key was retired by a switch");
        return false;
    }
    vta_audit::checkpoint::emit_and_log(&deps.audit_ks, &deps.audit_checkpoint_ks, &key, &vm).await;
    true
}

/// Verify the checkpoints and measure the live log against the newest, for
/// `audit/verify`. Never fails: every problem is a status.
pub async fn report(deps: &CheckpointDeps) -> CheckpointReport {
    if deps.interval_secs == 0 {
        return CheckpointReport::with_status("disabled");
    }
    let mut keys = BTreeMap::new();
    if let Some((key, vm)) = signer(deps).await {
        keys.insert(vm, key.verifying_key().to_bytes().to_vec());
    }
    let found =
        vta_audit::checkpoint::verify(&deps.audit_ks, &deps.audit_checkpoint_ks, &keys).await;
    let mut report = CheckpointReport::with_status(found.status);
    report.detail = found.detail;
    report.verified_checkpoints = found.verified_checkpoints;
    report.attested_entries = found.attested_entries;
    report.unattested_entries = found.unattested_entries;
    report.newest_checkpoint_at = found
        .newest_checkpoint_at
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
    report
}
