//! `GET /livez` and `GET /readyz` (plan task 4a), per
//! `docs/04-reference/health-probes.md`.
//!
//! The store check and its rules are `vti_common::health`'s, as the VTA and VTC
//! use them: `/livez` fails only once the store is poisoned (a restart is the
//! cure); `/readyz` fails while the store is unusable. The provider adds two
//! checks of its own to readiness, each a thing every sign-in needs:
//!
//! - **signer**: the ID-token signers were built from the stored keys at start;
//! - **allow list**: the allow file reads and parses (a missing file is an
//!   empty list, which is a valid closed provider; a file that does not parse
//!   refuses every sign-in, so the instance is not ready).
//!
//! Neither body says more than a state word; causes go to the log. Both routes
//! are unauthenticated and outside the door's rate limit, as the VTA's are.
//! `/health` (task 1b) is unchanged.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use vti_common::health::{CheckState, LiveResponse, ReadinessProbe};
use vti_common::store::KeyspaceHandle;

use crate::admission::AllowList;
use crate::vtc::VtcMembers;

/// `/readyz` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ready {
    /// `ready` or `notReady`.
    pub status: &'static str,
    /// The store.
    pub storage: CheckState,
    /// The ID-token signers.
    pub signer: CheckState,
    /// The allow list.
    pub allow_list: CheckState,
}

impl Ready {
    /// Whether every check passed.
    pub fn is_ready(&self) -> bool {
        [self.storage, self.signer, self.allow_list]
            .iter()
            .all(|c| *c == CheckState::Ok)
    }
}

impl IntoResponse for Ready {
    fn into_response(self) -> Response {
        let code = if self.is_ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (code, axum::Json(self)).into_response()
    }
}

/// The admission source whose readiness `/readyz` reports (the `allow_list`
/// member of its body, whichever source is configured).
#[derive(Clone)]
pub enum AdmissionReadiness {
    /// The allow file reads and parses.
    AllowList(Arc<AllowList>),
    /// The VTC member list is fresh and the provider's entry is accepted.
    Vtc(Arc<VtcMembers>),
}

impl From<Arc<AllowList>> for AdmissionReadiness {
    fn from(allow: Arc<AllowList>) -> Self {
        Self::AllowList(allow)
    }
}

impl From<Arc<VtcMembers>> for AdmissionReadiness {
    fn from(members: Arc<VtcMembers>) -> Self {
        Self::Vtc(members)
    }
}

impl AdmissionReadiness {
    /// `Err(why)` when sign-ins cannot be admitted now.
    fn check(&self) -> Result<(), String> {
        match self {
            // `refresh` looks at the file's stamp (cheap) and re-reads only
            // after a change, so a repaired file turns readiness back on at the
            // next probe.
            Self::AllowList(allow) => {
                allow.refresh();
                allow.load_error().map_or(Ok(()), Err)
            }
            Self::Vtc(members) => members.ready(),
        }
    }
}

/// What the probes look at. Cheap to share.
pub struct Probes {
    store: ReadinessProbe,
    signers_loaded: bool,
    allow: AdmissionReadiness,
}

impl Probes {
    /// Probes over the store `storage` was opened from, the signers' state at
    /// start and the allow list.
    pub fn new(
        storage: KeyspaceHandle,
        signers_loaded: bool,
        allow: impl Into<AdmissionReadiness>,
    ) -> Self {
        Self {
            store: ReadinessProbe::new(storage),
            signers_loaded,
            allow: allow.into(),
        }
    }

    /// The `/livez` answer.
    pub async fn live(&self) -> LiveResponse {
        self.store.liveness().await
    }

    /// The `/readyz` answer.
    pub async fn ready(&self) -> Ready {
        let storage = self.store.check().await.storage;
        let signer = state(self.signers_loaded);
        let allow_list = match self.allow.check().err() {
            None => CheckState::Ok,
            Some(why) => {
                tracing::warn!(%why, "readiness: the allow list cannot be used");
                CheckState::Unavailable
            }
        };
        if !self.signers_loaded {
            tracing::warn!("readiness: the ID-token signers are not loaded");
        }
        let all = [storage, signer, allow_list]
            .iter()
            .all(|c| *c == CheckState::Ok);
        Ready {
            status: if all { "ready" } else { "notReady" },
            storage,
            signer,
            allow_list,
        }
    }
}

fn state(ok: bool) -> CheckState {
    if ok {
        CheckState::Ok
    } else {
        CheckState::Unavailable
    }
}

/// The probe routes, to merge into the public router.
pub fn router(probes: Arc<Probes>) -> Router {
    Router::new()
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .with_state(probes)
}

async fn livez(State(probes): State<Arc<Probes>>) -> LiveResponse {
    probes.live().await
}

async fn readyz(State(probes): State<Arc<Probes>>) -> Ready {
    probes.ready().await
}
