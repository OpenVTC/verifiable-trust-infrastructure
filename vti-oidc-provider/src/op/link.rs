//! `GET /link`: the linking page (plan task 2a; note §3.6).
//!
//! The provider never links accounts; the app does, on (issuer, `sub`). A person
//! with an existing account in an app signs in once, opens this page and gives
//! the `sub` it shows for the app to that app's administrator. **Never by
//! email.**
//!
//! - It is served from the provider session cookie alone, and only for
//!   [`LINK_WINDOW_SECS`] after the sign-in that made the session (`auth_time`).
//!   A session older than that, no session, a session that has ended, or one
//!   whose DID admission no longer admits, gets the same page with no `sub`.
//! - It shows the `sub` of the signed-in person for each configured client,
//!   computed from the session's DID through admission, never from a
//!   parameter, so no `sub` for another person can be shown.
//! - The copy button is a script served here (`script-src 'self'`); without it
//!   the `sub` is still on the page to select.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use vti_common::auth::session::now_epoch;

use super::OpState;
use super::authorize::live_session;
use super::errors::{escape, html};
use crate::signin::{PAGE_CSP, STYLE_PATH};

/// How long after a sign-in the page is served (note §3.6).
pub const LINK_WINDOW_SECS: u64 = 600;

/// The path of the page's script.
pub const SCRIPT_PATH: &str = "/link/link.js";

const SCRIPT: &str = include_str!("../../web/link.js");

fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let doc = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<meta name=\"referrer\" content=\"no-referrer\">\n<title>{t}</title>\n\
<link rel=\"stylesheet\" href=\"{STYLE_PATH}\">\n\
<script type=\"module\" src=\"{SCRIPT_PATH}\"></script>\n</head>\n<body>\n<main>\n\
<h1>{t}</h1>\n{body}</main>\n</body>\n</html>\n",
        t = escape(title),
    );
    html(status, PAGE_CSP, doc)
}

/// The page when there is nothing to show: it names no `sub` and does not say
/// why (no session, an old one or a removed person look the same).
fn not_available() -> Response {
    page(
        StatusCode::FORBIDDEN,
        "Connect an existing account",
        "<p>This page is available for ten minutes after you sign in, in the same browser. \
Sign in to an application again, then open this page.</p>\n",
    )
}

/// `GET /link`.
pub async fn link_page(State(st): State<Arc<OpState>>, headers: HeaderMap) -> Response {
    let now = now_epoch();
    let session = match live_session(&st, &headers, now).await {
        Ok(Some(s)) if now.saturating_sub(s.record.auth_time) <= LINK_WINDOW_SECS => s,
        Ok(_) => return not_available(),
        Err(e) => {
            tracing::error!(error = %e, "link page failed");
            return page(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Connect an existing account",
                "<p>The page could not be shown. Try again later.</p>\n",
            );
        }
    };
    let mut body = String::new();
    for client in st.clients() {
        let Some(sub) = st.sub_for(&client.client_id, &session.subject_key) else {
            continue;
        };
        let app = escape(&client.client_id);
        body.push_str(&format!(
            "<section data-link-app=\"{app}\">\n<h2>{app}</h2>\n\
<p>Give this code to the administrator of {app} to connect your existing account.</p>\n\
<p><code data-link-sub>{sub}</code> \
<button type=\"button\" data-link-copy=\"{sub}\" hidden>Copy</button></p>\n</section>\n",
            sub = escape(&sub),
        ));
    }
    if body.is_empty() {
        body.push_str("<p>No application is configured.</p>\n");
    }
    page(StatusCode::OK, "Connect an existing account", &body)
}

/// `GET /link/link.js`.
pub async fn link_script() -> Response {
    let mut response = (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        SCRIPT,
    )
        .into_response();
    let h = response.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PAGE_CSP),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}
