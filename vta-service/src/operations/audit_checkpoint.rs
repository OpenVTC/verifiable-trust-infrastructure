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

use crate::server::AppState;

/// The resident authentication key and its verification method, if this VTA
/// has one.
async fn signer(state: &AppState) -> Option<(SigningKey, String)> {
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    let vm = state.signing_vm_id.clone()?;
    let secret = state.secrets_resolver.as_ref()?.get_secret(&vm).await?;
    let bytes: [u8; 32] = secret.get_private_bytes().try_into().ok()?;
    Some((SigningKey::from_bytes(&bytes), vm))
}

/// Emit a checkpoint every `[audit] checkpoint_interval_secs` until the task
/// is dropped. Returns at once when checkpoints are disabled (`0`).
pub async fn checkpoint_loop(state: AppState) {
    let secs = state.config.read().await.audit.checkpoint_interval_secs;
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
        let Some((key, vm)) = signer(&state).await else {
            continue;
        };
        vta_audit::checkpoint::emit_and_log(&state.audit_ks, &state.audit_checkpoint_ks, &key, &vm)
            .await;
    }
}

/// Verify the checkpoints and measure the live log against the newest, for
/// `audit/verify`. Never fails: every problem is a status.
pub async fn report(state: &AppState) -> CheckpointReport {
    if state.config.read().await.audit.checkpoint_interval_secs == 0 {
        return CheckpointReport::with_status("disabled");
    }
    let mut keys = BTreeMap::new();
    if let Some((key, vm)) = signer(state).await {
        keys.insert(vm, key.verifying_key().to_bytes().to_vec());
    }
    let found =
        vta_audit::checkpoint::verify(&state.audit_ks, &state.audit_checkpoint_ks, &keys).await;
    let mut report = CheckpointReport::with_status(found.status);
    report.detail = found.detail;
    report.verified_checkpoints = found.verified_checkpoints;
    report.attested_entries = found.attested_entries;
    report.unattested_entries = found.unattested_entries;
    report.newest_checkpoint_at = found.newest_checkpoint_at.map(|t| t.to_rfc3339());
    report
}
