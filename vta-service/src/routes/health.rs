use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use vti_common::health::{CheckState, LiveResponse, ReadyResponse};

use crate::server::AppState;
use serde::Serialize;

/// Minimal health response for load balancers and monitoring.
/// Returned by the unauthenticated `GET /health` endpoint.
/// Does NOT expose deployment details.
///
/// The richer report is two Trust Tasks, not a route: `vta/health/details/0.1`
/// (the public flags, the same for every caller) and `vta/restore/status/0.1`
/// (version and restore record, administrators only). See
/// `trust_tasks::health`.
#[derive(Serialize)]
pub struct HealthResponse {
    status: &'static str,
}

/// Minimal health check — no authentication required.
/// Returns only `{"status": "ok"}` to avoid leaking deployment details.
pub async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// `/readyz` body: the shared store check, and whether this VTA holds the
/// keys its own document lists.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VtaReadyResponse {
    /// `ready` or `notReady`.
    status: &'static str,
    storage: CheckState,
    /// `unavailable` while a switch to its changed own key ids is owed
    /// (`own_key_switch::switch_owed`): it then holds none of the keys the
    /// document does not list, and may hold none at all.
    own_keys: CheckState,
}

impl VtaReadyResponse {
    fn of(store: ReadyResponse, switch_owed: bool) -> Self {
        let own_keys = if switch_owed {
            CheckState::Unavailable
        } else {
            CheckState::Ok
        };
        let ready = store.is_ready() && !switch_owed;
        Self {
            status: if ready { "ready" } else { "notReady" },
            storage: store.storage,
            own_keys,
        }
    }

    fn is_ready(&self) -> bool {
        self.storage == CheckState::Ok && self.own_keys == CheckState::Ok
    }
}

impl IntoResponse for VtaReadyResponse {
    fn into_response(self) -> Response {
        let code = if self.is_ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, Json(self)).into_response()
    }
}

/// `GET /readyz` — `200` while this VTA can serve requests; `503` while its
/// store is unavailable, or while a switch to its changed own key ids is owed
/// (#3340 review, L1), or while a raise of its own identity is in flight
/// (`did_webvh::own_raise`, VTI-KEY-147). Read live each time, so it turns
/// back to `200` once a retry switches or the raise settles (R6.2: no latched
/// status). See `vti_common::health` for the
/// store check and why the mediator connection is not one of them.
pub async fn readyz(State(state): State<AppState>) -> VtaReadyResponse {
    VtaReadyResponse::of(
        state.readiness.check().await,
        crate::operations::own_key_switch::any_switch_owed()
            || crate::operations::own_identity::any_own_raise_in_flight(),
    )
}

/// `GET /livez` — `200` while this VTA is alive, `503` once its store is
/// poisoned and only a restart can reopen it. See `vti_common::health`.
pub async fn livez(State(state): State<AppState>) -> LiveResponse {
    state.readiness.liveness().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn answer(store: CheckState, switch_owed: bool) -> (StatusCode, serde_json::Value) {
        let store = ReadyResponse {
            status: if store == CheckState::Ok {
                "ready"
            } else {
                "notReady"
            },
            storage: store,
        };
        let response = VtaReadyResponse::of(store, switch_owed).into_response();
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// #3340 review, L1: an owed own-key switch makes the VTA not ready, and
    /// it is ready again once the switch is no longer owed — read each time,
    /// never latched (R6.2).
    #[tokio::test]
    async fn an_owed_own_key_switch_is_not_ready_and_clears() {
        assert_eq!(
            answer(CheckState::Ok, true).await,
            (
                StatusCode::SERVICE_UNAVAILABLE,
                serde_json::json!({"status": "notReady", "storage": "ok", "ownKeys": "unavailable"})
            )
        );
        assert_eq!(
            answer(CheckState::Ok, false).await,
            (
                StatusCode::OK,
                serde_json::json!({"status": "ready", "storage": "ok", "ownKeys": "ok"})
            )
        );
        assert_eq!(
            answer(CheckState::Unavailable, false).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
}
