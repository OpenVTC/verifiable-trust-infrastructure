//! `/authorize` and `/authorize/resume` (note §3.2 rules 1, 2 and 6, §3.7).
//!
//! `/authorize` validates the client and the exact redirect URI first; an error
//! there is shown on the provider's own page and never redirected (RFC 6749
//! §4.1.2.1). Every later error is redirected with `error`, `state` and `iss`
//! (RFC 9207), never with a code. A request that needs the wallet gets the
//! sign-in page and the `__Host-` authorization cookie; one a live provider
//! session can answer skips the wallet and goes to the confirmation.
//! `/authorize/resume` shows the confirmation and, on "Continue", mints the
//! one-use code; "Not me" ends the session.

use std::sync::Arc;

use affinidi_rate_limit::Refusal;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;

use super::errors::{
    FORM_PAGE_REFERRER_POLICY, PLAIN_PAGE_CSP, error_page, error_page_back, escape, harden_page,
    html, page_shell, redirect, redirect_error, with_header,
};
use super::rows::HintRecord;
use super::{OpState, Params, single_cookie};
use crate::config::ClientConfig;
use crate::cookie::{AUTHZ_COOKIE, SESSION_COOKIE, clear_cookie, new_authz_id, set_cookie};
use crate::store::{AuthzApproval, AuthzRequest, CodeRecord, SessionRecord};

/// How long an authorization request, its cookie and its rows live:
/// `CLAIM_WINDOW_SECS + DECISION_WINDOW_SECS` plus 60 s to reach
/// `/authorize/resume` (note §3.2 rule 2), computed from the library's
/// constants, not copied.
pub const AUTHZ_WINDOW_SECS: u64 =
    vti_oob_server::CLAIM_WINDOW_SECS + vti_oob_server::DECISION_WINDOW_SECS + 60;

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

fn internal(e: AppError) -> Response {
    tracing::error!(error = %e, "OIDC endpoint failed");
    error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        "The sign-in could not be completed. Try again later.",
    )
}

/// Whether `value` is an RFC 7636 §4.2 S256 challenge: 43 base64url characters.
fn is_challenge(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A provider session the browser holds, and what admission says about it now.
pub(super) struct LiveSession {
    cookie: String,
    pub(super) record: SessionRecord,
    pub(super) subject_key: String,
}

/// The session the browser's cookie names, if it is live and admission still
/// admits its person (asked at every use; a removed DID's session is deleted).
/// A source that cannot answer gives no session but keeps the row.
pub(super) async fn live_session(
    st: &OpState,
    headers: &HeaderMap,
    now: u64,
) -> Result<Option<LiveSession>, AppError> {
    if st.tokens().session_max_secs == 0 {
        return Ok(None);
    }
    let Some(cookie) = single_cookie(headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let Some(record) = st.store().live_session(&cookie, now).await? else {
        return Ok(None);
    };
    match st.try_admit(&record.did).await {
        Ok(Some((_, subject_key))) => Ok(Some(LiveSession {
            cookie,
            record,
            subject_key,
        })),
        Ok(None) => {
            st.store().delete_session(&cookie).await?;
            Ok(None)
        }
        Err(_) => Ok(None),
    }
}

/// Whether the person with `subject_key` is the `id_token_hint`'s person.
fn hint_matches(st: &OpState, hint: Option<&HintRecord>, subject_key: &str) -> bool {
    hint.is_none_or(|h| st.sub_for(&h.client_id, subject_key).as_deref() == Some(&h.sub))
}

/// Verify an `id_token_hint` as an ID token this provider signed (`exp` not
/// enforced, OIDC Core §3.1.2.2) for a registered client.
fn check_hint(st: &OpState, token: &str, now: u64) -> Result<HintRecord, &'static str> {
    let claims = st
        .keys()
        .verify_own(token, now)
        .ok_or("the id_token_hint was not signed by this provider")?;
    if claims.get("iss").and_then(|v| v.as_str()) != Some(st.issuer()) {
        return Err("the id_token_hint was not issued by this provider");
    }
    let aud = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => Some(s.as_str()),
        Some(serde_json::Value::Array(a)) => a.first().and_then(|v| v.as_str()),
        _ => None,
    };
    let client = aud
        .and_then(|a| st.client(a))
        .ok_or("the id_token_hint names no registered client")?;
    let sub = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .ok_or("the id_token_hint has no sub")?;
    Ok(HintRecord {
        client_id: client.client_id.clone(),
        sub: sub.to_string(),
    })
}

/// `GET`/`POST /authorize`.
pub async fn authorize(State(st): State<Arc<OpState>>, request: Request) -> Response {
    // The per-address limit of the door's limiter, before anything is read.
    let client = match st.door().extractor().client_of(&request) {
        Ok(client) => client,
        Err(refusal) => return st.door().authorize_limit().refuse(&refusal),
    };
    if let Err(limited) = st.door().authorize_limit().charge(client.key) {
        return st.door().authorize_limit().refuse(&Refusal::RateLimited {
            retry_after_secs: limited.retry_after_secs,
        });
    }
    let (parts, body) = request.into_parts();
    let raw = if parts.method == Method::GET {
        parts.uri.query().unwrap_or_default().as_bytes().to_vec()
    } else {
        let is_form = parts
            .headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with(FORM_CONTENT_TYPE));
        if !is_form {
            return error_page(
                StatusCode::BAD_REQUEST,
                "An authorization request must be a form (application/x-www-form-urlencoded).",
            );
        }
        match axum::body::to_bytes(body, 64 * 1024).await {
            Ok(b) => b.to_vec(),
            Err(_) => {
                return error_page(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large.");
            }
        }
    };
    let params = Params::parse(&raw);
    match authorize_inner(&st, &parts.headers, &params).await {
        Ok(response) => response,
        Err(e) => internal(e),
    }
}

async fn authorize_inner(
    st: &OpState,
    headers: &HeaderMap,
    p: &Params,
) -> Result<Response, AppError> {
    let now = now_epoch();

    // 1. The client and the exact redirect URI: errors here are never redirected.
    if p.repeated("client_id") || p.repeated("redirect_uri") {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "The request repeats client_id or redirect_uri.",
        ));
    }
    let Some(client) = p.get("client_id").and_then(|id| st.client(id)) else {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "The application is not registered here.",
        ));
    };
    let Some(redirect_uri) = p
        .get("redirect_uri")
        .filter(|u| client.redirect_uris.iter().any(|r| r == u))
    else {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "The redirect address is not registered for this application.",
        ));
    };
    let state = p.get("state");
    let fail = |error: &str, description: &str| -> Result<Response, AppError> {
        Ok(redirect_error(
            st.issuer(),
            redirect_uri,
            error,
            description,
            state,
            &[],
        ))
    };

    // 2. A response mode the provider does not serve: 400 on this page, no
    //    error parameters (OIDC Core §3.1.2.6).
    if p.get("response_mode").is_some_and(|m| m != "query") {
        return Ok(error_page(
            StatusCode::BAD_REQUEST,
            "Only response_mode=query is supported.",
        ));
    }
    if let Some(name) = p.first_repeated() {
        return fail(
            "invalid_request",
            &format!("the parameter {name} is repeated"),
        );
    }
    if p.get("response_type") != Some("code") {
        return fail(
            "unsupported_response_type",
            "only response_type=code is supported",
        );
    }
    if !p
        .get("scope")
        .is_some_and(|s| s.split_whitespace().any(|v| v == "openid"))
    {
        return fail("invalid_scope", "the scope must contain openid");
    }
    for (param, error) in [
        ("request", "request_not_supported"),
        ("request_uri", "request_uri_not_supported"),
        ("registration", "registration_not_supported"),
    ] {
        if p.has(param) {
            return fail(error, &format!("the {param} parameter is not supported"));
        }
    }

    // 3. PKCE (RFC 7636 §4.4.1, RFC 9700 §2.1.1).
    let challenge = p.get("code_challenge");
    match (challenge, p.get("code_challenge_method")) {
        (Some(c), Some("S256")) if is_challenge(c) => {}
        (Some(_), Some("S256")) => {
            return fail("invalid_request", "the code_challenge is malformed");
        }
        (Some(_), _) => {
            return fail("invalid_request", "code_challenge_method must be S256");
        }
        (None, _) if client.is_public() || client.require_pkce => {
            return fail("invalid_request", "a PKCE code_challenge is required");
        }
        (None, _) => {}
    }

    // 4. prompt, max_age, id_token_hint.
    let prompt: Vec<&str> = p
        .get("prompt")
        .map(|v| v.split_whitespace().collect())
        .unwrap_or_default();
    if prompt.contains(&"none") && prompt.len() > 1 {
        return fail(
            "invalid_request",
            "prompt=none cannot be combined with another value",
        );
    }
    let max_age = match p.get("max_age") {
        None => None,
        Some(v) => match v.parse::<u64>() {
            Ok(n) => Some(n),
            Err(_) => return fail("invalid_request", "max_age must be a number of seconds"),
        },
    };
    let hint = match p.get("id_token_hint") {
        None => None,
        Some(token) => match check_hint(st, token, now) {
            Ok(hint) => Some(hint),
            Err(why) => return fail("invalid_request", why),
        },
    };

    // 5. Can a live session answer this request?
    let session = live_session(st, headers, now).await?;
    let force_login = prompt.contains(&"login") || max_age == Some(0);
    let fresh_enough =
        |s: &LiveSession| max_age.is_none_or(|m| now.saturating_sub(s.record.auth_time) <= m);
    let usable = session.as_ref().filter(|s| {
        !force_login && fresh_enough(s) && hint_matches(st, hint.as_ref(), &s.subject_key)
    });

    let request = AuthzRequest {
        client_id: client.client_id.clone(),
        redirect_uri: redirect_uri.to_string(),
        state: state.map(str::to_string),
        nonce: p.get("nonce").map(str::to_string),
        code_challenge: challenge.map(str::to_string),
        max_age,
        expires_at: now + AUTHZ_WINDOW_SECS,
    };

    if prompt.contains(&"none") {
        // No page: a code from a live session in which this client was
        // confirmed, else an error.
        let Some(s) = usable else {
            return fail("login_required", "no live session satisfies this request");
        };
        if !s.record.confirmed_client_ids.contains(&client.client_id) {
            return fail(
                "consent_required",
                "this application has not been confirmed in the session",
            );
        }
        let id = new_authz_id();
        st.store().put_authz(&id, &request).await?;
        st.store().approve_from_session(&id, &s.record).await?;
        let code = issue_code(st, &id, now).await?;
        return Ok(code_redirect(st, &request, &code, &[]));
    }

    // 6. A new authorization request, its cookie, and either the confirmation
    //    (a live session; the wallet is skipped) or the sign-in page.
    let id = new_authz_id();
    st.store().put_authz(&id, &request).await?;
    if let Some(h) = &hint {
        st.store().put_hint(&id, h).await?;
    }
    let cookie = set_cookie(AUTHZ_COOKIE, &id, AUTHZ_WINDOW_SECS);
    if let Some(s) = usable {
        st.store().approve_from_session(&id, &s.record).await?;
        let mut response = StatusCode::FOUND.into_response();
        let h = response.headers_mut();
        h.insert(
            header::LOCATION,
            HeaderValue::from_static("/authorize/resume"),
        );
        harden_page(h, PLAIN_PAGE_CSP);
        append_cookie(&mut response, &cookie);
        return Ok(response);
    }
    let settings = st.settings();
    let mut response = crate::signin::page_response(
        client.display_name(),
        &settings.service_name,
        &settings.service_did,
        &settings.link_host,
    );
    append_cookie(&mut response, &cookie);
    Ok(response)
}

fn append_cookie(response: &mut Response, cookie: &str) {
    if let Ok(v) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, v);
    }
}

/// Mint a one-use code (256 random bits) for the authorization request `id`.
async fn issue_code(st: &OpState, id: &str, now: u64) -> Result<String, AppError> {
    let code = B64.encode(rand::random::<[u8; 32]>());
    st.store()
        .put_code(
            &code,
            &CodeRecord {
                authz_request_id: id.to_string(),
                issued_at: now,
                used: false,
            },
        )
        .await?;
    Ok(code)
}

fn code_redirect(st: &OpState, request: &AuthzRequest, code: &str, cookies: &[String]) -> Response {
    let mut params = vec![("code", code)];
    if let Some(state) = request.state.as_deref() {
        params.push(("state", state));
    }
    params.push(("iss", st.issuer()));
    redirect(&request.redirect_uri, &params, cookies)
}

/// What `/authorize/resume` found.
struct Resume {
    id: String,
    request: AuthzRequest,
    client: ClientConfig,
    approval: AuthzApproval,
}

/// The page for a sign-in the browser no longer holds. It links back to an
/// application only when the browser's live provider session already
/// confirmed one that is registered here (the origin of its registered
/// redirect address, never a value from the request), so there is no open
/// redirect and a stranger's browser gets no link.
async fn gone_page(st: &OpState, headers: &HeaderMap, now: u64, expired: bool) -> Response {
    let app = match live_session(st, headers, now).await {
        Ok(Some(s)) => s
            .record
            .confirmed_client_ids
            .last()
            .and_then(|id| st.client(id))
            .and_then(|c| c.origin().map(|o| (c.display_name().to_string(), o))),
        _ => None,
    };
    let message = if expired {
        "This sign-in has expired: it has to be finished within a few minutes. Go back to the \
         application and start again."
    } else {
        "This sign-in was not started in this browser, or it was already completed. If you were \
         signing in, go back to the application and start again."
    };
    error_page_back(
        StatusCode::BAD_REQUEST,
        message,
        app.as_ref().map(|(n, o)| (n.as_str(), o.as_str())),
    )
}

/// Load and check the authorization request the browser's cookie names. `Err`
/// is the response to give: a page when no trusted redirect URI is left, else a
/// redirected `access_denied` (a sign-in that ended without approval, or that
/// admission no longer allows) or `login_required` (a hint for another person).
async fn load_resume(st: &OpState, headers: &HeaderMap, now: u64) -> Result<Resume, Box<Response>> {
    let gone = |expired: bool| gone_page(st, headers, now, expired);
    let Some(id) = single_cookie(headers, AUTHZ_COOKIE) else {
        return Err(Box::new(gone(false).await));
    };
    let live = st
        .store()
        .live_authz(&id, now)
        .await
        .map_err(|e| Box::new(internal(e)))?;
    // The browser holds a cookie for a request the provider no longer has: it
    // lived out its window (or was used), which is not "never started here".
    let Some(request) = live else {
        return Err(Box::new(gone(true).await));
    };
    let Some(client) = st.client(&request.client_id).cloned() else {
        return Err(Box::new(gone(true).await));
    };
    let clear = [clear_cookie(AUTHZ_COOKIE)];
    let end = |error: &'static str, description: &'static str| {
        let issuer = st.issuer().to_string();
        let (uri, state) = (request.redirect_uri.clone(), request.state.clone());
        let store = st.store().clone();
        let id = id.clone();
        async move {
            let _ = store.delete_authz(&id).await;
            redirect_error(&issuer, &uri, error, description, state.as_deref(), &clear)
        }
    };
    let approval = st
        .store()
        .authz_approval(&id)
        .await
        .map_err(|e| Box::new(internal(e)))?;
    let Some(approval) = approval.filter(|a| now < a.not_after) else {
        return Err(Box::new(
            end("access_denied", "the sign-in did not complete").await,
        ));
    };
    let Some((_, subject_key)) = st.admit(&approval.did).await else {
        return Err(Box::new(
            end("access_denied", "this account is not allowed to sign in").await,
        ));
    };
    let hint = st
        .store()
        .hint(&id)
        .await
        .map_err(|e| Box::new(internal(e)))?;
    if !hint_matches(st, hint.as_ref(), &subject_key) {
        return Err(Box::new(
            end(
                "login_required",
                "the signed-in person is not the id_token_hint's",
            )
            .await,
        ));
    }
    Ok(Resume {
        id,
        request,
        client,
        approval,
    })
}

/// A DID for reading: the start and the end, escaped, with the middle left
/// out when it is long. The full value stays on the page beside it.
fn shorten_did(did: &str) -> String {
    let chars: Vec<char> = did.chars().collect();
    if chars.len() <= 28 {
        return escape(did);
    }
    let head: String = chars[..16].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{}&hellip;{}", escape(&head), escape(&tail))
}

/// `GET /authorize/resume`: the confirmation.
pub async fn resume_get(State(st): State<Arc<OpState>>, request: Request) -> Response {
    let now = now_epoch();
    let resume = match load_resume(&st, request.headers(), now).await {
        Ok(r) => r,
        Err(response) => return *response,
    };
    // The page posts a form: `same-origin`, so the browser sends the real
    // `Origin` (not `null`) that `resume_post` checks.
    let app = escape(resume.client.display_name());
    let did = &resume.approval.did;
    let page = html(
        StatusCode::OK,
        PLAIN_PAGE_CSP,
        page_shell(
            "Confirm sign-in",
            &format!(
                "<h1>Confirm sign-in</h1>\
                 <p>Sign in to <strong>{app}</strong> with your VTA?</p>\
                 <p>Your VTA is <span>{short}</span>.</p>\
                 <details><summary>Show the full identifier</summary><p><code>{did}</code></p></details>\
                 <form method=\"post\" action=\"/authorize/resume\">\
                 <input type=\"hidden\" name=\"authz_id\" value=\"{id}\">\
                 <button type=\"submit\" name=\"action\" value=\"continue\">Continue to {app}</button> \
                 <button type=\"submit\" name=\"action\" value=\"not_me\">Not me</button>\
                 </form>\
                 <p><strong>Not me</strong> cancels this sign-in and also signs you out of this \
                 provider in this browser.</p>\
                 <p>Signing out of {app} does not sign you out of this provider. Until you choose \
                 Not me here, or this session ends, anyone using this browser can sign in to {app} \
                 again without your VTA.</p>",
                short = shorten_did(did),
                did = escape(did),
                id = escape(&resume.id),
            ),
        ),
    );
    with_header(page, header::REFERRER_POLICY, FORM_PAGE_REFERRER_POLICY)
}

/// `POST /authorize/resume`: "Continue" mints the code, "Not me" signs out.
pub async fn resume_post(State(st): State<Arc<OpState>>, request: Request) -> Response {
    let now = now_epoch();
    let (parts, body) = request.into_parts();
    let headers = &parts.headers;
    // The Origin must be the provider's own; a missing one is refused, and so is
    // a literal `null` (what a browser sends from a `no-referrer` page, or from
    // a sandboxed or cross-origin context): it names no site.
    let origin_ok = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o == st.origin());
    if !origin_ok {
        // Silent refusals made a real-browser failure slow to find: say what
        // arrived (an origin names a site, it is no secret) and nothing else
        // (no cookie, no form, no id).
        let seen = headers.get(header::ORIGIN).map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .chars()
                .take(100)
                .collect::<String>()
        });
        tracing::warn!(
            path = "/authorize/resume",
            origin = seen.as_deref().unwrap_or("missing"),
            expected = st.origin(),
            "form POST refused: its Origin is not this provider's"
        );
        return error_page(
            StatusCode::FORBIDDEN,
            "The request did not come from this site.",
        );
    }
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with(FORM_CONTENT_TYPE));
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await else {
        return error_page(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large.");
    };
    if !is_form {
        return error_page(StatusCode::BAD_REQUEST, "The request must be a form.");
    }
    let form = Params::parse(&bytes);
    let cookie_id = single_cookie(headers, AUTHZ_COOKIE);
    if cookie_id.is_none() || form.get("authz_id") != cookie_id.as_deref() {
        return error_page(
            StatusCode::FORBIDDEN,
            "The form does not belong to this sign-in.",
        );
    }
    let resume = match load_resume(&st, headers, now).await {
        Ok(r) => r,
        Err(response) => return *response,
    };
    let action = form.get("action").unwrap_or_default();
    if action != "continue" && action != "not_me" {
        return error_page(StatusCode::BAD_REQUEST, "Choose Continue or Not me.");
    }
    // One resume per authorization request.
    match st
        .store()
        .claim_resume(&resume.id, resume.request.expires_at)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return error_page(StatusCode::BAD_REQUEST, "This sign-in was already used.");
        }
        Err(e) => return internal(e),
    }
    let mut cookies = vec![clear_cookie(AUTHZ_COOKIE)];
    if action == "not_me" {
        // Refusing the identity signs out at once, and the apps that were given
        // this session are told (back-channel logout, an early end).
        if let Some(session) = single_cookie(headers, SESSION_COOKIE) {
            match st.store().live_session(&session, now).await {
                Ok(Some(record)) if !record.sid.is_empty() => {
                    // The refresh-token families issued under this session go
                    // first (BCL 1.0 section 2.7), so an app that is about to be
                    // told to log out cannot refresh, and a refresh already in
                    // flight finds the marker (see `token::issue`) before the
                    // logout is decided.
                    if let Err(e) = st.store().revoke_session_families(&record.sid, now).await {
                        return internal(e);
                    }
                    if let Err(e) = st.store().end_logout_session(&record.sid, now).await {
                        return internal(e);
                    }
                }
                Ok(_) => {}
                Err(e) => return internal(e),
            }
            if let Err(e) = st.store().delete_session(&session).await {
                return internal(e);
            }
        }
        cookies.push(clear_cookie(SESSION_COOKIE));
        if let Err(e) = st.store().delete_authz(&resume.id).await {
            return internal(e);
        }
        return redirect_error(
            st.issuer(),
            &resume.request.redirect_uri,
            "access_denied",
            "the person declined this sign-in",
            resume.request.state.as_deref(),
            &cookies,
        );
    }
    // The client is now confirmed in the person's session.
    if let Ok(Some(mut session)) = live_session(&st, headers, now).await
        && session.record.did == resume.approval.did
        && !session
            .record
            .confirmed_client_ids
            .contains(&resume.client.client_id)
    {
        session
            .record
            .confirmed_client_ids
            .push(resume.client.client_id.clone());
        if let Err(e) = st
            .store()
            .put_session(&session.cookie, &session.record)
            .await
        {
            return internal(e);
        }
    }
    match issue_code(&st, &resume.id, now).await {
        Ok(code) => code_redirect(&st, &resume.request, &code, &cookies),
        Err(e) => internal(e),
    }
}
