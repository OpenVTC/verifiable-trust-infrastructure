//! `GET`/`POST /userinfo` (note §3.2 rule 8, RFC 6750).
//!
//! The access token comes in the `Authorization: Bearer` header or, for POST, in
//! a form body, never in the query. A DID that admission now refuses gets
//! `invalid_token`, exactly as an expired or revoked token does (VTI-SES-021).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::Response;
use serde_json::json;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;

use super::errors::{json_no_store, with_header};
use super::{OpState, Params, add_profile_claims};

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// A `401` or `400` with the `WWW-Authenticate: Bearer` challenge.
fn challenge(status: StatusCode, error: Option<(&str, &str)>) -> Response {
    let (value, body) = match error {
        None => ("Bearer".to_string(), json!({})),
        Some((e, d)) => (
            format!("Bearer error=\"{e}\", error_description=\"{d}\""),
            json!({ "error": e, "error_description": d }),
        ),
    };
    with_header(
        json_no_store(status, body),
        header::WWW_AUTHENTICATE,
        &value,
    )
}

fn invalid_token() -> Response {
    challenge(
        StatusCode::UNAUTHORIZED,
        Some(("invalid_token", "the access token is not valid")),
    )
}

/// The bearer token in the `Authorization` header, if any: `Err` for a header
/// that is not a Bearer one.
fn header_token(headers: &HeaderMap) -> Result<Option<String>, ()> {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let value = value.to_str().map_err(|_| ())?;
    match value.split_once(' ') {
        Some((scheme, token))
            if scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() =>
        {
            Ok(Some(token.trim().to_string()))
        }
        _ => Err(()),
    }
}

/// `GET`/`POST /userinfo`.
pub async fn userinfo(State(st): State<Arc<OpState>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    // RFC 6750 §2.3: a token in the query is refused.
    let query = Params::parse(parts.uri.query().unwrap_or_default().as_bytes());
    if query.has("access_token") {
        return challenge(
            StatusCode::BAD_REQUEST,
            Some((
                "invalid_request",
                "the access token must not be sent in the query",
            )),
        );
    }
    let in_header = match header_token(&parts.headers) {
        Ok(t) => t,
        Err(()) => return invalid_token(),
    };
    let in_form = if parts.method == Method::POST
        && parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with(FORM_CONTENT_TYPE))
    {
        match axum::body::to_bytes(body, 64 * 1024).await {
            Ok(b) => Params::parse(&b).get("access_token").map(str::to_string),
            Err(_) => None,
        }
    } else {
        None
    };
    let token = match (in_header, in_form) {
        (Some(_), Some(_)) => {
            return challenge(
                StatusCode::BAD_REQUEST,
                Some(("invalid_request", "more than one access token")),
            );
        }
        (Some(t), None) | (None, Some(t)) => t,
        (None, None) => return challenge(StatusCode::UNAUTHORIZED, None),
    };
    match answer(&st, &token, now_epoch()).await {
        Ok(response) => response,
        Err(e) => {
            tracing::error!(error = %e, "userinfo failed");
            json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "server_error" }),
            )
        }
    }
}

async fn answer(st: &OpState, token: &str, now: u64) -> Result<Response, AppError> {
    let store = st.store();
    let Some(record) = store.access(token).await? else {
        return Ok(invalid_token());
    };
    if now >= record.expires_at
        || now >= record.not_after
        || store.family_revoked(&record.family_id).await?
    {
        return Ok(invalid_token());
    }
    let Some(client) = st.client(&record.client_id) else {
        return Ok(invalid_token());
    };
    // Admission again, now.
    let Some((groups, subject_key)) = st.admit(&record.did).await else {
        return Ok(invalid_token());
    };
    let person = st.person(client, &groups, &subject_key);
    let mut claims = json!({ "sub": person.sub });
    add_profile_claims(&mut claims, &person);
    Ok(json_no_store(StatusCode::OK, claims))
}
