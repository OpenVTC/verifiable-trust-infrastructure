//! Kubernetes-style liveness and readiness probes, `GET /livez` and
//! `GET /readyz`, shared by the VTA and the VTC.
//!
//! The two answer different questions, and the difference is what an
//! orchestrator does with a failure:
//!
//! - **`/livez`** — is the process alive? `503` only once the store has
//!   been **poisoned**: fjall refuses every write after a failed flush,
//!   journal write or background worker until the database is reopened, and
//!   says "it's best to let the application crash and try to recover"
//!   (`fjall::Error::Poisoned`). A restart is that reopen. Nothing else fails
//!   liveness — not other storage trouble (a missing data directory, a slow
//!   disk) and not an unreachable mediator — because a restart cures neither
//!   and would throw away the state that might.
//! - **`/readyz`** — can this instance take traffic right now? `503` while it
//!   cannot (the store is gone or failing), so a load balancer stops routing
//!   to it until it can.
//!
//! A poisoned store fails both probes: readiness drains the instance at
//! once, and liveness gets it restarted. Before liveness checked for it, a
//! VTA sat poisoned, unready and refusing every write, for 100 minutes until
//! an operator restarted it (VTA Farm, 6 Dec 2026).
//!
//! Readiness covers what every request needs: the store. It deliberately
//! does not cover the mediator. Messaging has its own reconnect supervisor,
//! and a REST caller is served without it, so draining the instance would
//! turn a degraded transport into an outage.
//!
//! Both routes are unauthenticated, so neither body says more than `/health`
//! already does: a status word, and for readiness which check failed. Never
//! the cause, which can name paths and hosts. That goes to the log.
//!
//! Probes come every few seconds and from anyone who can reach the port, so
//! [`ReadinessProbe`] runs the store check at most once per
//! [`PROBE_CACHE`] and answers every caller in between from that result.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use tokio::sync::Mutex;
use tracing::{error, warn};

use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// How long one store check answers for. Bounds the store work an
/// unauthenticated caller can cause to one check per this interval.
pub const PROBE_CACHE: Duration = Duration::from_secs(1);

/// Longest a store check may take before it counts as a failure. A stalled
/// disk or proxy then gets the instance drained, rather than holding the
/// probe open past the orchestrator's own timeout (Kubernetes defaults to 1s).
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(800);

/// `/livez` body: `ok`, or `storePoisoned` with `503`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LiveResponse {
    status: &'static str,
}

impl LiveResponse {
    const OK: Self = Self { status: "ok" };
    const STORE_POISONED: Self = Self {
        status: "storePoisoned",
    };

    pub fn is_live(&self) -> bool {
        *self == Self::OK
    }
}

impl IntoResponse for LiveResponse {
    fn into_response(self) -> Response {
        let code = if self.is_live() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// `GET /livez` for a service with no store: always `200 {"status":"ok"}`
/// while the server answers. A service with a store answers
/// [`ReadinessProbe::liveness`] instead, so a poisoned store gets it
/// restarted.
pub async fn livez() -> Json<LiveResponse> {
    Json(LiveResponse::OK)
}

/// Whether a store error is one only reopening the database cures.
fn needs_restart(e: &AppError) -> bool {
    matches!(e, AppError::Store(fjall::Error::Poisoned))
}

/// One readiness check's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckState {
    Ok,
    Unavailable,
}

/// `/readyz` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReadyResponse {
    /// `ready` or `notReady`.
    pub status: &'static str,
    pub storage: CheckState,
}

impl ReadyResponse {
    pub fn is_ready(&self) -> bool {
        self.storage == CheckState::Ok
    }
}

impl IntoResponse for ReadyResponse {
    fn into_response(self) -> Response {
        let code = if self.is_ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// Runs the store check behind `GET /readyz` and `GET /livez`, at most once
/// per [`PROBE_CACHE`]. Cheap to clone; clones share the cache.
#[derive(Clone)]
pub struct ReadinessProbe {
    storage: KeyspaceHandle,
    last: Arc<Mutex<Option<(Instant, ReadyResponse)>>>,
    /// Set once a check finds the store poisoned, and never cleared: fjall
    /// keeps a poisoned database poisoned until it is reopened, which only a
    /// new process does. Not a latched status in the R6.2 sense — the
    /// condition it reports cannot go false in this process.
    poisoned: Arc<AtomicBool>,
}

impl ReadinessProbe {
    /// A probe over the store `storage` was opened from. Any keyspace will
    /// do: every check is store-wide.
    pub fn new(storage: KeyspaceHandle) -> Self {
        Self {
            storage,
            last: Arc::new(Mutex::new(None)),
            poisoned: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The current liveness, for `GET /livez`: `storePoisoned` (`503`) once
    /// the store has been found poisoned, else `ok`. Runs the same cached
    /// store check as [`Self::check`], so an orchestrator that probes only
    /// liveness still learns of it. A check that fails any other way, or
    /// times out, leaves the process live.
    pub async fn liveness(&self) -> LiveResponse {
        self.check().await;
        if self.poisoned.load(Ordering::Acquire) {
            LiveResponse::STORE_POISONED
        } else {
            LiveResponse::OK
        }
    }

    /// The current readiness. Concurrent callers wait on one check rather
    /// than each running their own.
    pub async fn check(&self) -> ReadyResponse {
        let mut last = self.last.lock().await;
        if let Some((at, answer)) = *last
            && at.elapsed() < PROBE_CACHE
        {
            return answer;
        }
        let storage = match tokio::time::timeout(PROBE_TIMEOUT, self.storage.probe()).await {
            Ok(Ok(())) => CheckState::Ok,
            Ok(Err(e)) => {
                warn!(error = %e, "readiness: store check failed");
                if needs_restart(&e) && !self.poisoned.swap(true, Ordering::AcqRel) {
                    error!(
                        error = %e,
                        "store is poisoned and refuses every write until it is reopened; \
                         /livez now answers 503 so the orchestrator restarts this process"
                    );
                }
                CheckState::Unavailable
            }
            Err(_) => {
                warn!(
                    timeout_ms = PROBE_TIMEOUT.as_millis() as u64,
                    "readiness: store check timed out"
                );
                CheckState::Unavailable
            }
        };
        let answer = ReadyResponse {
            status: if storage == CheckState::Ok {
                "ready"
            } else {
                "notReady"
            },
            storage,
        };
        *last = Some((Instant::now(), answer));
        answer
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn store_in(dir: &std::path::Path) -> Store {
        Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .expect("open store")
    }

    #[tokio::test]
    async fn livez_is_ok() {
        assert_eq!(livez().await.0.status, "ok");
    }

    #[tokio::test]
    async fn liveness_is_ok_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        let answer = probe.liveness().await;
        assert!(answer.is_live());
        assert_eq!(answer.into_response().status(), StatusCode::OK);
    }

    /// A missing data directory fails readiness but not liveness: a restart
    /// cannot bring the volume back.
    #[tokio::test]
    async fn liveness_survives_a_missing_data_directory() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        std::fs::remove_dir_all(&data).unwrap();
        assert!(!probe.check().await.is_ready());
        assert!(probe.liveness().await.is_live());
    }

    /// The case liveness exists for: fjall poisons the database when a flush
    /// fails, and from then on refuses every write until it is reopened.
    /// Here the flush fails because the tables' directory is gone; on the
    /// Farm it was a disk I/O error.
    #[tokio::test]
    async fn liveness_fails_once_the_store_is_poisoned() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let tuning = crate::config::FjallTuning {
            write_buffer: Some(1024 * 1024),
            ..Default::default()
        };
        let store = Store::open_with(
            &StoreConfig {
                data_dir: data.clone(),
            },
            &tuning,
        )
        .expect("open store");
        let ks = store.keyspace("probe").unwrap();
        let probe = ReadinessProbe::new(ks.clone());
        assert!(probe.liveness().await.is_live());

        std::fs::remove_dir_all(&data).unwrap();
        // Past the write-buffer limit, so the flusher seals and fjall's
        // flush worker fails writing a table into the missing directory.
        let value = vec![7u8; 1024];
        for n in 0..2_048u32 {
            if ks
                .insert_raw(n.to_be_bytes().to_vec(), value.clone())
                .await
                .is_err()
            {
                break;
            }
        }

        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            tokio::time::sleep(PROBE_CACHE).await;
            let answer = probe.liveness().await;
            if !answer.is_live() {
                assert_eq!(answer.status, "storePoisoned");
                assert_eq!(
                    answer.into_response().status(),
                    StatusCode::SERVICE_UNAVAILABLE
                );
                assert!(!probe.check().await.is_ready());
                return;
            }
            assert!(Instant::now() < deadline, "the store never poisoned");
        }
    }

    #[test]
    fn only_a_poisoned_store_needs_a_restart() {
        assert!(needs_restart(&AppError::Store(fjall::Error::Poisoned)));
        assert!(!needs_restart(&AppError::Internal(
            "store directory data no longer holds the database".into()
        )));
    }

    #[tokio::test]
    async fn readyz_is_ready_over_a_working_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = store_in(dir.path());
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        let answer = probe.check().await;
        assert!(answer.is_ready());
        assert_eq!(answer.status, "ready");
        let resp = answer.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    /// The case the probe exists for: the volume under an open database goes
    /// away (a detached PVC, a deleted data directory). The open database
    /// would go on answering from memory; readiness must not.
    #[tokio::test]
    async fn readyz_is_not_ready_once_the_data_directory_is_gone() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        assert!(probe.check().await.is_ready());

        std::fs::remove_dir_all(&data).unwrap();
        tokio::time::sleep(PROBE_CACHE).await;

        let answer = probe.check().await;
        assert!(!answer.is_ready());
        assert_eq!(answer.status, "notReady");
        assert_eq!(answer.storage, CheckState::Unavailable);
        assert_eq!(
            answer.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn readyz_answers_from_cache_within_the_window() {
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let store = store_in(&data);
        let probe = ReadinessProbe::new(store.keyspace("probe").unwrap());
        assert!(probe.check().await.is_ready());
        std::fs::remove_dir_all(&data).unwrap();
        // Still inside the window: the cached answer stands.
        assert!(probe.check().await.is_ready());
    }

    #[test]
    fn ready_body_is_camel_case() {
        let body = serde_json::to_value(ReadyResponse {
            status: "notReady",
            storage: CheckState::Unavailable,
        })
        .unwrap();
        assert_eq!(
            body,
            serde_json::json!({"status": "notReady", "storage": "unavailable"})
        );
    }
}
