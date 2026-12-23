//! The sign-in page, its assets and the QR route (plan task 1b', note §3.2
//! rules 2, 4 and 6).
//!
//! - [`page_response`] is the page task 1d's `/authorize` serves once it has
//!   stored the authorization request and set the cookie. It is rendered here
//!   from `web/signin.html`, so the strict headers (every HTML page the
//!   provider serves) live in one place.
//! - [`routes`] adds `GET /signin/qr/{request id}` and the two static assets
//!   the page loads (`/signin/signin.js`, `/signin/signin.css`). It is merged
//!   into the router by `serve`; it holds no state of the door's.
//!
//! The page has no inline script and no inline style, so its policy needs no
//! `unsafe-inline`.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use affinidi_rate_limit::{KeyedRateLimiterState, Refusal};
use axum::Router;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use vti_common::rate_limit::LimiterSweep;
use vti_oob_server::{OobHost, OobRequest, record_key};

use crate::http::Door;
use crate::oob_host::OnlyAudience;
use crate::qr;

/// The path of the sign-in page's script.
pub const SCRIPT_PATH: &str = "/signin/signin.js";
/// The path of the sign-in page's stylesheet.
pub const STYLE_PATH: &str = "/signin/signin.css";

const PAGE: &str = include_str!("../web/signin.html");
const SCRIPT: &str = include_str!("../web/signin.js");
const STYLE: &str = include_str!("../web/signin.css");

/// The policy every HTML page sends: nothing but the page's own origin, no
/// framing (clickjacking: OIDC Core §3.1.2.3, RFC 6749 §10.13, RFC 9700 §4.16),
/// no `<base>`, forms only to ourselves.
pub const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; \
img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// QR requests per address: a burst of 20, then one every 2 seconds. The page
/// loads one image per sign-in.
const QR_BURST: u32 = 20;
const QR_PERIOD: Duration = Duration::from_secs(2);

/// Headers every page and asset the provider serves carries.
fn page_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(PAGE_CSP),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
}

fn escape(text: &str) -> String {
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

/// The sign-in page's HTML for a person signing in to `app_name` through a
/// provider named `service_name` with DID `service_did` (the recipient of the
/// page's documents), showing a trigger link on `link_host`.
pub fn page_html(app_name: &str, service_name: &str, service_did: &str, link_host: &str) -> String {
    PAGE.replace("{{app_name}}", &escape(app_name))
        .replace("{{service_name}}", &escape(service_name))
        .replace("{{service_did}}", &escape(service_did))
        .replace("{{link_host}}", &escape(link_host))
}

/// The sign-in page as a response, with the headers of every HTML page and
/// `Cache-Control: no-store` (the page is tied to one authorization request).
pub fn page_response(
    app_name: &str,
    service_name: &str,
    service_did: &str,
    link_host: &str,
) -> Response {
    let mut response = (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        page_html(app_name, service_name, service_did, link_host),
    )
        .into_response();
    page_headers(&mut response);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What the sign-in routes share.
pub struct SigninState {
    door: Arc<Door>,
    link_host: String,
    qr_limit: KeyedRateLimiterState<IpAddr>,
    _sweep: LimiterSweep,
}

impl SigninState {
    /// Routes over `door`'s host, building trigger links on `link_host`.
    /// Clients are attributed by the door's trusted-proxy rule.
    pub fn new(door: Arc<Door>, link_host: String) -> Self {
        Self::with_limit(
            door,
            link_host,
            KeyedRateLimiterState::per_period(QR_PERIOD, QR_BURST),
        )
    }

    /// As [`Self::new`], with the QR limit chosen by the caller (tests).
    pub fn with_limit(
        door: Arc<Door>,
        link_host: String,
        qr_limit: KeyedRateLimiterState<IpAddr>,
    ) -> Self {
        let sweep = LimiterSweep::new();
        Self {
            door,
            link_host,
            qr_limit: sweep.swept(qr_limit),
            _sweep: sweep,
        }
    }
}

/// `GET /signin/qr/{id}` and the page's assets.
pub fn routes(state: Arc<SigninState>) -> Router {
    Router::new()
        .route("/signin/qr/{id}", get(qr_route))
        .route(SCRIPT_PATH, get(script))
        .route(STYLE_PATH, get(style))
        .with_state(state)
}

async fn script() -> Response {
    asset("text/javascript; charset=utf-8", SCRIPT)
}

async fn style() -> Response {
    asset("text/css; charset=utf-8", STYLE)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    let mut response = ([(header::CONTENT_TYPE, content_type)], body).into_response();
    page_headers(&mut response);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// A request id is 22 base64url characters; anything else is not one we hold.
fn is_request_id(id: &str) -> bool {
    id.len() == 22
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `GET /signin/qr/{id}`: the trigger link of a request the provider holds and
/// no wallet has claimed, as an SVG. Anything else is `404` with no body that
/// tells held from unknown.
async fn qr_route(
    State(state): State<Arc<SigninState>>,
    Path(id): Path<String>,
    request: Request,
) -> Response {
    let client = match state.door.extractor().client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return state.qr_limit.refuse(&refusal),
    };
    if let Err(limited) = state.qr_limit.charge(client.key) {
        return state.qr_limit.refuse(&Refusal::RateLimited {
            retry_after_secs: limited.retry_after_secs,
        });
    }
    let not_found = || StatusCode::NOT_FOUND.into_response();
    if !is_request_id(&id) {
        return not_found();
    }
    let host = state.door.host();
    let row = match host
        .records()
        .get::<OobRequest<OnlyAudience>>(record_key(&id))
        .await
    {
        Ok(row) => row,
        Err(e) => {
            tracing::error!(error = %e, "could not read an auth/oob request for its QR code");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let now = vti_common::auth::session::now_epoch();
    let service_did = &host.settings().service_did;
    let Some(link) = row
        .as_ref()
        .and_then(|r| qr::link_for(&state.link_host, service_did, r, now))
    else {
        return not_found();
    };
    match qr::qr_svg(&link) {
        Ok(svg) => {
            let mut response = ([(header::CONTENT_TYPE, "image/svg+xml")], svg).into_response();
            let headers = response.headers_mut();
            // The image is tied to a request that ends: never cached. Opened
            // directly, the document may run nothing.
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            headers.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            headers.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'"),
            );
            response
        }
        Err(e) => {
            tracing::error!(error = %e, "could not render a sign-in QR code");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_escapes_what_it_embeds() {
        let html = page_html(
            "App <i>x</i>",
            "A \"<b>\" & co",
            "did:web:x\"y",
            "link.example.org",
        );
        assert!(!html.contains("<b>") && !html.contains("<i>"));
        assert!(html.contains("App &lt;i&gt;x&lt;/i&gt;"));
        assert!(html.contains("A &quot;&lt;b&gt;&quot; &amp; co"));
        assert!(html.contains("did:web:x&quot;y"));
        assert!(!html.contains("{{"));
    }

    #[test]
    fn request_ids_are_22_base64url_characters() {
        assert!(is_request_id("AAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_request_id("short"));
        assert!(!is_request_id("AAAAAAAAAAAAAAAAAAAA/A"));
    }
}
