//! `RegistryHealth` — live reachability state for the trust
//! registry. Spec §8.1 + Phase 3 M3.2.
//!
//! The state flips between `Active` and `Degraded` as the
//! `health()` probe succeeds or fails. The `Arc<RwLock<...>>`
//! is shared on `AppState` so:
//!
//! - the boot-time probe sets the initial value,
//! - the periodic probe task updates it,
//! - the community-profile + diagnostics handlers read it,
//! - the syncer task reads it to gate dispatches (open
//!   breaker → enqueue + retry).
//!
//! Every flip emits a `RegistryStatusChanged` audit envelope.
//! The flip helper takes the audit writer + actor DID so the
//! emission stays adjacent to the state mutation.

use std::sync::Arc;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{info, warn};
use vtc_audit::{AuditEvent, AuditWriter, RegistryStatusChangedData};

/// Wire-form reachability state. Mirrors what `GET
/// /v1/community/profile` surfaces in `registryStatus`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
#[derive(utoipa::ToSchema)]
pub enum HealthStatus {
    /// Last probe succeeded — the registry is reachable.
    Active,
    /// Last probe failed, the daemon hasn't probed yet, or
    /// the daemon is configured without a registry URL. The
    /// syncer keeps queuing jobs; sync-failure rates surface
    /// in diagnostics.
    #[default]
    Degraded,
}

impl HealthStatus {
    /// Wire-form string. Matches what
    /// `serde_json::to_value(self)` produces; surfaced here so
    /// the audit envelope's `from`/`to` fields don't need to
    /// round-trip through serde.
    pub fn as_str(self) -> &'static str {
        match self {
            HealthStatus::Active => "active",
            HealthStatus::Degraded => "degraded",
        }
    }
}

/// Cheap-to-clone handle wrapping the live registry health
/// state + the last-success / last-failure timestamps.
/// `diagnostics` reads all three.
#[derive(Debug, Clone, Default)]
pub struct RegistryHealth {
    inner: Arc<RwLock<RegistryHealthInner>>,
}

#[derive(Debug, Default)]
struct RegistryHealthInner {
    status: HealthStatus,
    last_success_at: Option<SystemTime>,
    last_failure_at: Option<SystemTime>,
    last_error: Option<String>,
}

impl RegistryHealth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Read the current status. Cheap — single read-lock
    /// acquisition.
    pub async fn status(&self) -> HealthStatus {
        self.inner.read().await.status
    }

    /// Snapshot every field for the `/v1/health/diagnostics`
    /// endpoint (M3.8).
    pub async fn snapshot(&self) -> RegistryHealthSnapshot {
        let s = self.inner.read().await;
        RegistryHealthSnapshot {
            status: s.status,
            last_success_at: s.last_success_at,
            last_failure_at: s.last_failure_at,
            last_error: s.last_error.clone(),
        }
    }

    /// Record a successful probe + flip to `Active` if the
    /// previous state was `Degraded`. Emits a
    /// `RegistryStatusChanged` audit envelope on flip.
    pub async fn record_success(&self, audit_writer: Option<&AuditWriter>, actor_did: &str) {
        let mut guard = self.inner.write().await;
        let prior = guard.status;
        guard.status = HealthStatus::Active;
        guard.last_success_at = Some(vti_rooms::clock::now());
        guard.last_error = None;
        drop(guard);

        if prior != HealthStatus::Active {
            info!("trust-registry health probe recovered — flipping to active");
            emit_changed(audit_writer, actor_did, prior, HealthStatus::Active, None).await;
        }
    }

    /// Record a failed probe + flip to `Degraded` if the
    /// previous state was `Active`. Emits a
    /// `RegistryStatusChanged` audit envelope on flip.
    pub async fn record_failure(
        &self,
        error: impl Into<String>,
        audit_writer: Option<&AuditWriter>,
        actor_did: &str,
    ) {
        let error = error.into();
        let mut guard = self.inner.write().await;
        let prior = guard.status;
        guard.status = HealthStatus::Degraded;
        guard.last_failure_at = Some(vti_rooms::clock::now());
        guard.last_error = Some(error.clone());
        drop(guard);

        if prior != HealthStatus::Degraded {
            // "the registry", not "the health probe": the probe is no longer
            // the only caller. The syncer records a failed dispatch here too,
            // and naming the probe sent an operator reading the log to look at
            // a probe that had in fact just succeeded — while the error beside
            // it named `record/put`, a task the probe never sends. A message
            // that contradicts its own fields costs more than it explains.
            warn!(error = %error, "trust-registry call failed — flipping to degraded");
            emit_changed(
                audit_writer,
                actor_did,
                prior,
                HealthStatus::Degraded,
                Some(error),
            )
            .await;
        }
    }
}

/// Snapshot of every health-tracked field. Returned by
/// [`RegistryHealth::snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryHealthSnapshot {
    pub status: HealthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub last_success_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub last_failure_at: Option<SystemTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Liveness signal for the `MembershipSyncer` task, distinct from
/// [`RegistryHealth`] (which tracks the *registry's* reachability, not
/// the *syncer task's*). The supervisor that owns the syncer loop
/// updates it; `/v1/health/diagnostics` reads it so a syncer that
/// panicked — and the queue silently stopped draining — is visible to
/// operators instead of a queue that just stops moving. Cheap to clone;
/// lock-free.
#[derive(Debug, Clone, Default)]
pub struct SyncerHealth {
    inner: Arc<SyncerHealthInner>,
}

#[derive(Debug, Default)]
struct SyncerHealthInner {
    /// The syncer was spawned at all (a registry is configured).
    enabled: std::sync::atomic::AtomicBool,
    /// The syncer loop is currently running (false once it returns or
    /// while it's being restarted after a panic).
    running: std::sync::atomic::AtomicBool,
    /// Number of panic-triggered restarts the supervisor has performed.
    restarts: std::sync::atomic::AtomicU64,
}

impl SyncerHealth {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set_enabled(&self) {
        self.inner
            .enabled
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn mark_running(&self) {
        self.inner
            .running
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn mark_stopped(&self) {
        self.inner
            .running
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn record_restart(&self) {
        self.inner
            .restarts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> SyncerHealthSnapshot {
        use std::sync::atomic::Ordering::Relaxed;
        SyncerHealthSnapshot {
            enabled: self.inner.enabled.load(Relaxed),
            running: self.inner.running.load(Relaxed),
            restarts: self.inner.restarts.load(Relaxed),
        }
    }
}

/// Snapshot of [`SyncerHealth`] for the diagnostics endpoint.
#[derive(Debug, Clone, Copy)]
pub struct SyncerHealthSnapshot {
    pub enabled: bool,
    pub running: bool,
    pub restarts: u64,
}

async fn emit_changed(
    audit_writer: Option<&AuditWriter>,
    actor_did: &str,
    from: HealthStatus,
    to: HealthStatus,
    reason: Option<String>,
) {
    let Some(writer) = audit_writer else {
        return;
    };
    let payload = AuditEvent::RegistryStatusChanged(RegistryStatusChangedData {
        from: from.as_str().to_string(),
        to: to.as_str().to_string(),
        reason,
    });
    if let Err(e) = writer.write(actor_did, None, payload).await {
        warn!(error = %e, "failed to emit RegistryStatusChanged");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn default_status_is_degraded() {
        let h = RegistryHealth::new();
        assert_eq!(h.status().await, HealthStatus::Degraded);
    }

    #[test]
    fn syncer_health_tracks_enabled_running_restarts() {
        let h = SyncerHealth::new();
        let s = h.snapshot();
        assert!(!s.enabled && !s.running && s.restarts == 0);

        h.set_enabled();
        h.mark_running();
        let s = h.snapshot();
        assert!(s.enabled && s.running && s.restarts == 0);

        // A panic-restart: stopped, counter bumped, then running again.
        h.mark_stopped();
        h.record_restart();
        let s = h.snapshot();
        assert!(s.enabled && !s.running && s.restarts == 1);

        h.mark_running();
        assert!(h.snapshot().running);
    }

    #[tokio::test]
    async fn record_success_flips_to_active() {
        let h = RegistryHealth::new();
        h.record_success(None, "did:key:zVtc").await;
        let snap = h.snapshot().await;
        assert_eq!(snap.status, HealthStatus::Active);
        assert!(snap.last_success_at.is_some());
        assert!(snap.last_error.is_none());
    }

    #[tokio::test]
    async fn record_failure_flips_to_degraded() {
        let h = RegistryHealth::new();
        h.record_success(None, "did:key:zVtc").await;
        h.record_failure("connection refused", None, "did:key:zVtc")
            .await;
        let snap = h.snapshot().await;
        assert_eq!(snap.status, HealthStatus::Degraded);
        assert!(snap.last_failure_at.is_some());
        assert_eq!(snap.last_error.as_deref(), Some("connection refused"));
    }

    #[tokio::test]
    async fn consecutive_successes_dont_re_emit() {
        // We can't observe the audit emission from here without
        // a writer, but the smoke test confirms repeat calls
        // don't panic + the state stays Active.
        let h = RegistryHealth::new();
        h.record_success(None, "did:key:zVtc").await;
        h.record_success(None, "did:key:zVtc").await;
        h.record_success(None, "did:key:zVtc").await;
        assert_eq!(h.status().await, HealthStatus::Active);
    }

    #[test]
    fn health_status_wire_form() {
        assert_eq!(HealthStatus::Active.as_str(), "active");
        assert_eq!(HealthStatus::Degraded.as_str(), "degraded");
        let v = serde_json::to_value(HealthStatus::Active).unwrap();
        assert_eq!(v, serde_json::json!("active"));
    }
}

#[cfg(test)]
mod chrono_fixtures {
    use super::*;

    /// Reads `json` as chrono wrote it and writes it back: it must come out unchanged.
    fn round_trips<T: serde::Serialize + serde::de::DeserializeOwned>(json: &str) {
        let parsed: T = serde_json::from_str(json).expect(json);
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }

    #[test]
    fn a_stored_health_snapshot_written_by_chrono_round_trips() {
        round_trips::<RegistryHealthSnapshot>(
            r#"{"status":"active","lastSuccessAt":"2026-03-04T05:06:07.250Z","lastFailureAt":"2026-03-04T05:00:00Z","lastError":"timeout"}"#,
        );
        round_trips::<RegistryHealthSnapshot>(r#"{"status":"active"}"#);
    }
}
