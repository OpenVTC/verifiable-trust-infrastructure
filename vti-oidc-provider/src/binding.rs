//! Binding an `auth/oob` request to the browser that started it (note §3.2
//! rule 3).
//!
//! The browser holds the authorization cookie ([`crate::cookie::AUTHZ_COOKIE`]),
//! the id of its authorization request. Three points use it:
//!
//! 1. the door, before dispatch: [`may_start_request`] refuses a `request`
//!    document unless the cookie names a live authorization request with no
//!    approval and no binding yet;
//! 2. `audit(stage = "requested")`: [`bind`] writes the binding, the first one
//!    only (`insert_if_absent`), so two `request`s for one cookie cannot both
//!    bind;
//! 3. `complete`: [`bound_authorization`] requires the cookie on the `redeem`
//!    connection to equal what the request was bound to.
//!
//! Every failure is a refusal: a request that was never bound can never
//! complete.

use vti_common::error::AppError;
use vti_oob_server::HttpContext;

use crate::cookie::AUTHZ_COOKIE;
use crate::store::ProviderStore;

/// Why the door refuses a `request`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// No authorization cookie, or one that names no live authorization request.
    NoLiveAuthorization,
    /// The authorization request already has an `auth/oob` request, or was
    /// already approved (by a wallet or from a session).
    AlreadyStarted,
}

/// The authorization request id the connection's cookie names, if it carries
/// the cookie at all (not checked against the store).
pub fn authz_cookie(http: &HttpContext) -> Option<&str> {
    http.cookie(AUTHZ_COOKIE).filter(|v| !v.is_empty())
}

/// The door's fast refusal for a `request` document (note §3.2 rule 3). The
/// compare-and-set in [`bind`] is what makes one binding per authorization
/// request hold; this only keeps the library from creating a record that could
/// never complete.
pub async fn may_start_request(
    store: &ProviderStore,
    http: &HttpContext,
    now: u64,
) -> Result<Result<String, Refusal>, AppError> {
    let Some(id) = authz_cookie(http) else {
        return Ok(Err(Refusal::NoLiveAuthorization));
    };
    if store.live_authz(id, now).await?.is_none() {
        return Ok(Err(Refusal::NoLiveAuthorization));
    }
    if store.authz_approval(id).await?.is_some() || store.authz_binding(id).await?.is_some() {
        return Ok(Err(Refusal::AlreadyStarted));
    }
    Ok(Ok(id.to_string()))
}

/// At `audit(stage = "requested")`: bind `request_id` to the authorization
/// request the current connection's cookie names. `true` when this call made
/// the binding; `false` (fail closed: the request can never complete) when
/// there is no connection, no cookie, no live authorization request, or a
/// binding already exists.
pub async fn bind(
    store: &ProviderStore,
    http: Option<&HttpContext>,
    request_id: &str,
    now: u64,
) -> Result<bool, AppError> {
    let Some(id) = http.and_then(authz_cookie) else {
        return Ok(false);
    };
    if store.live_authz(id, now).await?.is_none() {
        return Ok(false);
    }
    if !store.bind_authz(id, request_id).await? {
        return Ok(false);
    }
    store.bind_oob_request(request_id, id).await
}

/// At `complete`: the authorization request the `redeem` connection's cookie
/// names, if it is the one `request_id` was bound to and is still live.
pub async fn bound_authorization(
    store: &ProviderStore,
    http: &HttpContext,
    request_id: &str,
    now: u64,
) -> Result<Option<String>, AppError> {
    let Some(cookie) = authz_cookie(http) else {
        return Ok(None);
    };
    let Some(bound) = store.oob_request_binding(request_id).await? else {
        return Ok(None);
    };
    if bound != cookie {
        return Ok(None);
    }
    // The authorization request's own record must still be live and must
    // itself name this request (the two writes of `bind`).
    if store.live_authz(&bound, now).await?.is_none()
        || store.authz_binding(&bound).await?.as_deref() != Some(request_id)
    {
        return Ok(None);
    }
    Ok(Some(bound))
}
