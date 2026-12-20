//! Answers shared by the endpoints: HTML pages (with the framing refusals),
//! redirected errors (with `state` and `iss`), JSON errors with the token
//! endpoint's cache headers.

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use url::Url;

/// The `Content-Security-Policy` of a page with no script and no style.
pub const PLAIN_PAGE_CSP: &str = "default-src 'none'; frame-ancestors 'none'";

/// The `Referrer-Policy` of a page that posts a form to this provider. Under
/// `no-referrer` Chrome serializes the `Origin` of even a same-origin POST as
/// `null` (Fetch, "append a request `Origin` header"), which `resume_post`
/// must refuse; `same-origin` sends the real origin to ourselves and nothing
/// to any other site, so the app still gets no referrer.
pub const FORM_PAGE_REFERRER_POLICY: &str = "same-origin";

/// Add the headers every HTML page carries: no framing (OIDC Core §3.1.2.3,
/// RFC 6749 §10.13, RFC 9700 §4.16), no caching, no referrer.
pub fn harden_page(headers: &mut HeaderMap, csp: &'static str) {
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
}

/// An HTML response with the page headers.
pub fn html(status: StatusCode, csp: &'static str, body: String) -> Response {
    let mut response = (status, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    harden_page(response.headers_mut(), csp);
    response
}

/// Escape text for an HTML body or a double-quoted attribute.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The provider's own error page: for an error that must not be redirected
/// (an unknown client, an unregistered redirect URI, a `response_mode` it does
/// not serve, an authorization request that is gone; RFC 6749 §4.1.2.1).
pub fn error_page(status: StatusCode, message: &str) -> Response {
    html(
        status,
        PLAIN_PAGE_CSP,
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <title>Sign-in error</title></head><body><h1>Sign-in error</h1>\
             <p>{}</p></body></html>",
            escape(message)
        ),
    )
}

/// A `302` to `redirect_uri` with `params` added to its query. Never `307`
/// (RFC 9700 §4.12).
pub fn redirect(redirect_uri: &str, params: &[(&str, &str)], cookies: &[String]) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        // A registered URI always parses (checked at load).
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "The redirect address is invalid.",
        );
    };
    {
        let mut query = url.query_pairs_mut();
        for (name, value) in params {
            query.append_pair(name, value);
        }
    }
    let mut response = StatusCode::FOUND.into_response();
    let headers = response.headers_mut();
    if let Ok(location) = HeaderValue::from_str(url.as_str()) {
        headers.insert(header::LOCATION, location);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    for cookie in cookies {
        if let Ok(value) = HeaderValue::from_str(cookie) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    response
}

/// A redirected error: `error`, `error_description`, `state` exactly as
/// received, and `iss` (RFC 9207 §2), never a code.
pub fn redirect_error(
    issuer: &str,
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: Option<&str>,
    cookies: &[String],
) -> Response {
    let mut params = vec![("error", error), ("error_description", description)];
    if let Some(state) = state {
        params.push(("state", state));
    }
    params.push(("iss", issuer));
    redirect(redirect_uri, &params, cookies)
}

/// A JSON answer of the token endpoint or userinfo: `no-store` and `no-cache`
/// (RFC 6749 §5.1, OIDC Core §3.1.3.3).
pub fn json_no_store(status: StatusCode, body: serde_json::Value) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    no_store(response.headers_mut());
    response
}

/// `Cache-Control: no-store` and `Pragma: no-cache`.
pub fn no_store(headers: &mut HeaderMap) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// An OAuth error body (RFC 6749 §5.2), with no-store headers.
pub fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    json_no_store(
        status,
        json!({ "error": error, "error_description": description }),
    )
}

/// Add a header to a response.
pub fn with_header(mut response: Response, name: HeaderName, value: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(value) {
        response.headers_mut().insert(name, value);
    }
    response
}
