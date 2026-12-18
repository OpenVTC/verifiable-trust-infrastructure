//! Public BitstringStatusList route — `GET
//! /v1/status-lists/{purpose}` (M2.11).
//!
//! Verifier-facing, unauthenticated, Trust-Task-exempt — same
//! rationale as `/.well-known/did.jsonl`: external verifiers
//! resolve credentials through standard W3C verification flows
//! that don't carry our extension header.
//!
//! Responses:
//!
//! - `200` with the signed `BitstringStatusListCredential` VC as JSON:
//!   the copy signed when the list last changed (`status_list::publish`),
//!   byte for byte.
//! - `404` for `purpose` values other than `revocation` /
//!   `suspension`, or when the daemon has not provisioned that
//!   purpose yet (pre-`public_url` deployment).
//! - `503` when the list has never been signed (at key assurance level 2,
//!   the community's VTA has not answered since the list was created), when
//!   the stored copy does not match the digest stored with it, or when the
//!   list changed and has stayed unsigned longer than
//!   `status_list::publish::UNPUBLISHED_BOUND` (a verifier then reports
//!   `STATUS_RETRIEVAL_ERROR`, never a revoked credential as valid).
//!
//! - `304` with no body when `If-None-Match` names the list's current `ETag`.
//!
//! A request never signs and never waits for a signature: it reads the stored
//! copy and the list row, and checks the copy against its digest only when the
//! stored copy changed since the last check (`status_list::publish::serve_copy`,
//! L-C), which is why the route stays off the unauthenticated governor, like
//! the logo — verifiers poll it, often many from one address, and a
//! 1-per-5-s refill would fail them.
//!
//! A `200` or `304` carries a strong `ETag` over the credential's bytes and
//! `Cache-Control: public, no-cache, must-revalidate`: a cache may keep the
//! list but must revalidate it before every use, and may never use a stale copy
//! it could not revalidate (RFC 9111 §5.2.2.2), since flips land in real time
//! and a stale copy would mask a revocation; the revalidation costs a `304`.
//! Errors carry no `ETag` and `Cache-Control: no-store`, so no cache keeps one
//! or answers the last `200` in place of a `503` (L2).

use affinidi_status_list::StatusPurpose;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vti_common::error::AppError;

use crate::server::AppState;
use crate::status_list;
use crate::status_list::publish::Served;

/// Parse the wire-form `purpose` path segment. Returns `None` for
/// unknown values (which the handler maps to 404).
fn parse_purpose(s: &str) -> Option<StatusPurpose> {
    match s {
        "revocation" => Some(StatusPurpose::Revocation),
        "suspension" => Some(StatusPurpose::Suspension),
        _ => None,
    }
}

/// GET /status-lists/{purpose} — public BitstringStatusList credential.
/// Unauthenticated, Trust-Task-exempt verifier endpoint.
#[utoipa::path(
    get, path = "/status-lists/{purpose}",
    operation_id = "statusListShow", tag = "status-lists",
    params(("purpose" = String, Path, description = "'revocation' or 'suspension'")),
    responses(
        (status = 200, description = "Bitstring status list credential", content_type = "application/json"),
        (status = 304, description = "Not modified: If-None-Match names the current ETag"),
        (status = 404, description = "Unknown or unprovisioned purpose"),
        (status = 503, description = "Credential signer or state not ready"),
    ),
)]
pub async fn show(
    State(state): State<AppState>,
    Path(purpose_str): Path<String>,
    headers: HeaderMap,
) -> Response {
    match show_list(&state, &purpose_str, &headers).await {
        Ok(response) => response,
        Err(e) => uncacheable(e),
    }
}

/// An error answer no cache may keep (L2): `Cache-Control: no-store`. Above
/// all the `503` for a list unpublished past its bound — without it a cache set
/// to serve stale content on an origin error could go on answering the last
/// `200`, the very copy the `503` exists to withhold.
fn uncacheable(e: AppError) -> Response {
    let mut response = e.into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

async fn show_list(
    state: &AppState,
    purpose_str: &str,
    headers: &HeaderMap,
) -> Result<Response, AppError> {
    let purpose = parse_purpose(purpose_str).ok_or_else(|| {
        AppError::NotFound(format!(
            "unknown status-list purpose '{purpose_str}' \
             (expected 'revocation' or 'suspension')"
        ))
    })?;

    // Same shape `install::ops` returns when the secret store is unset —
    // operators get a clear "run setup first" signal rather than an opaque 500.
    if state.credential_signer.is_none() {
        return Err(AppError::Internal(format!(
            "credential signer not initialised — status list for {purpose} unavailable"
        )));
    }

    if status_list::get_state(&state.status_lists_ks, purpose.clone())
        .await?
        .is_none()
    {
        return Err(AppError::NotFound(format!(
            "status list for {purpose} not provisioned — \
             set `public_url` and restart the daemon to initialise"
        )));
    }

    // The stored signed copy, served at once (decision D7): never a signature
    // or a wait per request — the publisher signs a list when it changes. While
    // signing fails the last signed copy is served and the failure alerted, up
    // to a bound (`status_list::publish`).
    let served = status_list::publish::serve_copy(state, purpose.clone())
        .await?
        .ok_or_else(|| AppError::ServiceError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: format!("the status list for {purpose} has not been signed yet"),
        })?;
    Ok(status_list_response(headers, served))
}

/// `Cache-Control` of a served list: any cache may keep it, but must ask again
/// before every use. Bitstring Status List v1.0 §6.2 calls a flip "immediate
/// locally", so unlike the VTA's `did.jsonl` (`max-age=60`, an append-only log
/// where a cached copy only lacks the newest entries) no copy may be used
/// unrevalidated: a stale one would read a revoked credential as valid. The
/// `ETag` makes the revalidation a `304` with no body (L-C).
///
/// `must-revalidate` (RFC 9111 §5.2.2.2) forbids a cache from using a stale copy
/// it could not revalidate — it must answer `504` instead — so a cache set to
/// serve stale content on an origin error cannot go on answering the last `200`
/// once the origin answers `503` (L2).
const STATUS_LIST_CACHE_CONTROL: &str = "public, no-cache, must-revalidate";

/// A `200` with the list, or a `304` when `If-None-Match` names its `ETag`.
/// Built as the VTA's `did_log_response` is: the caching headers on both, the
/// content type on the `200` only, `nosniff`, and never on an error.
fn status_list_response(request_headers: &HeaderMap, served: Served) -> Response {
    let not_modified = if_none_match_hits(request_headers, &served.etag);
    let builder = Response::builder()
        .status(if not_modified {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::OK
        })
        .header(header::ETAG, &served.etag)
        .header(header::CACHE_CONTROL, STATUS_LIST_CACHE_CONTROL)
        .header("x-content-type-options", "nosniff");
    if not_modified {
        builder.body(Body::empty())
    } else {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(served.credential))
    }
    .expect("static headers + owned body always build a valid response")
}

/// Does `If-None-Match` match `etag`? RFC 9110 §13.1.2: `*` matches any current
/// representation, otherwise a comma-separated list compared with the weak
/// comparison function (a `W/` prefix is ignored). A malformed header does not
/// match, so the client gets the full `200`. As the VTA's `did.jsonl` route.
fn if_none_match_hits(request_headers: &HeaderMap, etag: &str) -> bool {
    request_headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|candidate| {
            candidate == "*" || candidate.strip_prefix("W/").unwrap_or(candidate) == etag
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served() -> Served {
        Served::for_test("{\"id\":\"list\"}", "\"sha256-abc\"")
    }

    fn with_inm(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            header::IF_NONE_MATCH,
            axum::http::HeaderValue::from_str(value).unwrap(),
        );
        h
    }

    /// A `200` carries the list, its `ETag` and a cache rule that always
    /// revalidates; `If-None-Match` naming the tag answers `304` with no body
    /// (L-C).
    #[tokio::test]
    async fn the_list_is_revalidated_by_etag() {
        let ok = status_list_response(&HeaderMap::new(), served());
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers()[header::ETAG], "\"sha256-abc\"");
        assert_eq!(
            ok.headers()[header::CACHE_CONTROL],
            "public, no-cache, must-revalidate"
        );
        assert_eq!(ok.headers()[header::CONTENT_TYPE], "application/json");

        for inm in [
            "\"sha256-abc\"",
            "W/\"sha256-abc\"",
            "\"x\", \"sha256-abc\"",
            "*",
        ] {
            let res = status_list_response(&with_inm(inm), served());
            assert_eq!(res.status(), StatusCode::NOT_MODIFIED, "{inm}");
            assert_eq!(res.headers()[header::ETAG], "\"sha256-abc\"");
            assert!(res.headers().get(header::CONTENT_TYPE).is_none());
            let body = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
            assert!(body.is_empty());
        }
        let stale = status_list_response(&with_inm("\"sha256-old\""), served());
        assert_eq!(stale.status(), StatusCode::OK);
    }

    /// **No cache keeps an error** (L2): the `503` a list unpublished past its
    /// bound answers, and every other refusal, carry `Cache-Control: no-store`
    /// and no `ETag`, so a cache serving stale content on origin errors has no
    /// stored error to replay and, by the `200`'s `must-revalidate`, may not
    /// fall back to the last `200` either.
    #[tokio::test]
    async fn an_error_is_never_cached() {
        let withheld = uncacheable(AppError::ServiceError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "the status list has changed and has not been signed".into(),
        });
        assert_eq!(withheld.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(withheld.headers()[header::CACHE_CONTROL], "no-store");
        assert!(withheld.headers().get(header::ETAG).is_none());

        // Through the handler: a provisioned list never signed answers 503.
        let tv = crate::test_support::TestVtc::builder()
            .with_signers(true)
            .build()
            .await;
        status_list::ensure_initial(
            &tv.state.status_lists_ks,
            StatusPurpose::Revocation,
            "https://vtc.example/v1/status-lists/revocation".into(),
        )
        .await
        .unwrap();
        let res = show(
            State(tv.state.clone()),
            Path("revocation".into()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers()[header::CACHE_CONTROL], "no-store");
        assert!(res.headers().get(header::ETAG).is_none());

        let unknown = show(
            State(tv.state.clone()),
            Path("other".into()),
            HeaderMap::new(),
        )
        .await;
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
        assert_eq!(unknown.headers()[header::CACHE_CONTROL], "no-store");
    }
}
