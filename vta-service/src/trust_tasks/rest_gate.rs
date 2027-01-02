//! The one way in for a REST route that does a Trust Task's work.
//!
//! A few routes are REST by design (`deprecation::rest_exceptions_table`) and
//! never reach the dispatcher. One that names a task as its twin performs that
//! task, so it asks here first: the caller as it stands now, still an
//! administrator, and the task's own gate ([`super::policy_gate`]), which
//! applies the approval rules and the caller's entry's step-up requirement. The
//! refusal carries what the task's carries.
//!
//! `GET /calendar/feeds/{token}` names a twin and does not ask: it changes
//! nothing, and its address is the credential, made by a task that met its own
//! rules. A rule for `vta/calendar/export` does not hold a feed that exists.

use std::future::Future;

use serde::Serialize;

use crate::auth::standing::{self, ClaimsSource};
use crate::auth::{AdminAuth, AuthClaims};
use crate::error::AppError;
use crate::server::AppState;

/// A caller let through, and what an approval conferred on it for this one call.
pub(crate) struct Admitted {
    pub(crate) auth: AuthClaims,
    delegated: Vec<String>,
}

/// Lets `auth` do `task` with `payload`, the task's own payload, or says why not.
///
/// The extractor judged the caller on the headers, before the body arrived, so
/// it is read again, and once more after the gate, which may have planned the
/// task or sent for approvers.
pub(crate) async fn admit<P: Serialize>(
    state: &AppState,
    auth: AdminAuth,
    task: &str,
    payload: &P,
) -> Result<Admitted, AppError> {
    let asking = standing::reread(state, ClaimsSource::Bearer, &auth.0).await?;
    asking.require_admin()?;
    let payload = serde_json::to_value(payload)?;
    let delegated = super::policy_gate::rest_gate(state, &asking, task, &payload).await?;
    let now = standing::reread(state, ClaimsSource::Bearer, &asking).await?;
    now.require_admin()?;
    Ok(Admitted {
        auth: now.with_delegated_authority(&delegated),
        delegated,
    })
}

impl Admitted {
    /// `act`, asking about the caller's standing on the way as a task does.
    pub(crate) async fn run<T, E: Into<AppError>>(
        &self,
        state: &AppState,
        act: impl Future<Output = Result<T, E>>,
    ) -> Result<T, AppError> {
        let delegated = self.delegated.clone();
        standing::with_dispatch(state, ClaimsSource::Bearer, &self.auth, delegated, act)
            .await
            .map_err(Into::into)
    }
}
