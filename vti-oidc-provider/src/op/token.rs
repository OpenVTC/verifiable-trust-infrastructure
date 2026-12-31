//! `POST /token` (note §3.2 rule 7, §3.7): the `authorization_code` grant and,
//! for clients configured for it, `refresh_token` with rotation, reuse
//! detection and a compare-and-set claim. Every response, errors included,
//! carries `Cache-Control: no-store` and `Pragma: no-cache` (RFC 6749 §5.1).

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;

use super::errors::{json_no_store, oauth_error, with_header};
use super::rows::{REFRESH_RACE_GRACE_SECS, digest_hex};
use super::{OpState, Params};
use crate::config::ClientConfig;
use crate::logout::LogoutRecord;
use crate::metrics::TokenKind;
use crate::store::{AccessTokenRecord, AuthzApproval, AuthzRequest, RefreshTokenRecord};

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

fn bad_request(error: &str, description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, error, description)
}

fn invalid_grant(description: &str) -> Response {
    bad_request("invalid_grant", description)
}

fn server_error(e: &AppError) -> Response {
    tracing::error!(error = %e, "token endpoint failed");
    oauth_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "server_error",
        "the token could not be issued",
    )
}

/// `invalid_client`: `401` with `WWW-Authenticate: Basic` when the client tried
/// Basic (RFC 6749 §5.2), else `400`.
fn invalid_client(tried_basic: bool) -> Response {
    if tried_basic {
        with_header(
            oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_client",
                "client authentication failed",
            ),
            header::WWW_AUTHENTICATE,
            "Basic realm=\"token\", charset=\"UTF-8\"",
        )
    } else {
        bad_request("invalid_client", "client authentication failed")
    }
}

/// A form-encoded string, decoded as RFC 6749 §2.3.1 requires of Basic
/// credentials (`application/x-www-form-urlencoded`, so `+` is a space).
fn form_decode(part: &str) -> Option<String> {
    url::form_urlencoded::parse(format!("v={part}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
}

/// What the client presented.
struct Presented {
    client_id: String,
    secret: Option<String>,
    basic: bool,
}

fn presented(headers: &HeaderMap, form: &Params) -> Result<Presented, Box<Response>> {
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        let invalid = || Err(Box::new(invalid_client(true)));
        let Some(value) = auth.to_str().ok() else {
            return invalid();
        };
        let Some((scheme, rest)) = value.split_once(' ') else {
            return invalid();
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return invalid();
        }
        if form.has("client_secret") {
            return Err(Box::new(bad_request(
                "invalid_request",
                "more than one client authentication method",
            )));
        }
        let Some(decoded) = STANDARD
            .decode(rest.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        else {
            return invalid();
        };
        let Some((id, secret)) = decoded.split_once(':') else {
            return invalid();
        };
        let (Some(id), Some(secret)) = (form_decode(id), form_decode(secret)) else {
            return invalid();
        };
        if form.get("client_id").is_some_and(|b| b != id) {
            return invalid();
        }
        return Ok(Presented {
            client_id: id,
            secret: Some(secret),
            basic: true,
        });
    }
    let Some(id) = form.get("client_id") else {
        return Err(Box::new(invalid_client(false)));
    };
    Ok(Presented {
        client_id: id.to_string(),
        secret: form.get("client_secret").map(str::to_string),
        basic: false,
    })
}

/// Authenticate the client as registered: `client_secret_basic`,
/// `client_secret_post`, or `none` (a public client, protected by PKCE).
fn authenticate<'a>(
    st: &'a OpState,
    headers: &HeaderMap,
    form: &Params,
) -> Result<&'a ClientConfig, Box<Response>> {
    let presented = presented(headers, form)?;
    let client = st.client(&presented.client_id);
    // Compared whether or not the client exists, so timing does not tell.
    let offered = Sha256::digest(presented.secret.as_deref().unwrap_or_default().as_bytes());
    let offered_hex = hex::encode(offered);
    let stored = client
        .and_then(|c| c.client_secret_sha256.as_deref())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| "0".repeat(64));
    let digest_ok: bool = offered_hex.as_bytes().ct_eq(stored.as_bytes()).into();
    let Some(client) = client else {
        return Err(Box::new(invalid_client(presented.basic)));
    };
    let ok = match client.token_endpoint_auth_method.as_str() {
        "client_secret_basic" => presented.basic && presented.secret.is_some() && digest_ok,
        "client_secret_post" => !presented.basic && presented.secret.is_some() && digest_ok,
        // A public client presents no secret.
        _ => presented.secret.is_none(),
    };
    if ok {
        Ok(client)
    } else {
        Err(Box::new(invalid_client(presented.basic)))
    }
}

/// The answer when admission cannot say: not `invalid_grant`, which tells a
/// client to throw its grant away.
fn admission_unavailable() -> Response {
    json_no_store(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "error": "temporarily_unavailable",
            "error_description": "the sign-in could not be checked; try again",
        }),
    )
}

/// `POST /token`.
pub async fn token(State(st): State<Arc<OpState>>, request: Request) -> Response {
    let now = now_epoch();
    let (parts, body) = request.into_parts();
    // Client credentials never travel in the query.
    let query = Params::parse(parts.uri.query().unwrap_or_default().as_bytes());
    if query.has("client_secret") || query.has("client_id") {
        return bad_request(
            "invalid_request",
            "client credentials must be sent in the request body",
        );
    }
    let is_form = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with(FORM_CONTENT_TYPE));
    if !is_form {
        return bad_request(
            "invalid_request",
            "the body must be application/x-www-form-urlencoded",
        );
    }
    let Ok(bytes) = axum::body::to_bytes(body, 64 * 1024).await else {
        return bad_request("invalid_request", "the body is too large");
    };
    let form = Params::parse(&bytes);
    if let Some(name) = form.first_repeated() {
        return bad_request("invalid_request", &format!("{name} is repeated"));
    }
    let client = match authenticate(&st, &parts.headers, &form) {
        Ok(c) => c,
        Err(response) => return *response,
    };
    let result = match form.get("grant_type") {
        Some("authorization_code") => code_grant(&st, client, &form, now).await,
        Some("refresh_token") => refresh_grant(&st, client, &form, now).await,
        _ => Ok(bad_request(
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        )),
    };
    result.unwrap_or_else(|e| server_error(&e))
}

/// Whether `value` is an RFC 7636 §4.1 verifier: 43 to 128 unreserved characters.
fn is_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

async fn code_grant(
    st: &OpState,
    client: &ClientConfig,
    form: &Params,
    now: u64,
) -> Result<Response, AppError> {
    let Some(code) = form.get("code") else {
        return Ok(bad_request("invalid_request", "the code is missing"));
    };
    let store = st.store();
    let Some(record) = store.code(code).await? else {
        return Ok(invalid_grant("the code is not valid"));
    };
    let Some(request) = store.authz(&record.authz_request_id).await? else {
        return Ok(invalid_grant("the code is not valid"));
    };
    // Issued to this client only.
    if request.client_id != client.client_id {
        return Ok(invalid_grant("the code was issued to another client"));
    }
    let family = digest_hex(code);
    // A second use revokes what the first issued (RFC 6749 §4.1.2).
    if store.code_used(code).await? {
        store.revoke_family(&family, now).await?;
        return Ok(invalid_grant("the code was already used"));
    }
    if now >= record.issued_at + st.tokens().code_ttl_secs {
        return Ok(invalid_grant("the code has expired"));
    }
    if form.get("redirect_uri") != Some(request.redirect_uri.as_str()) {
        return Ok(invalid_grant(
            "the redirect_uri differs from the authorization request's",
        ));
    }
    if let Some(refusal) = check_pkce(&request, form.get("code_verifier")) {
        return Ok(refusal);
    }
    let Some(approval) = store.authz_approval(&record.authz_request_id).await? else {
        return Ok(invalid_grant("the code is not valid"));
    };
    // Admission again, now (VTI-SES-021).
    let admitted = if now < approval.not_after {
        match st.try_admit(&approval.did).await {
            Ok(admitted) => admitted,
            Err(_) => return Ok(admission_unavailable()),
        }
    } else {
        None
    };
    let Some((groups, subject_key)) = admitted else {
        return Ok(invalid_grant("this account may not sign in"));
    };
    // The one claim: a racing second use loses and revokes.
    if !store
        .claim_code(code, record.issued_at + crate::config::MAX_CODE_TTL_SECS)
        .await?
    {
        store.revoke_family(&family, now).await?;
        return Ok(invalid_grant("the code was already used"));
    }
    let refresh_expires = client
        .refresh_tokens
        .then(|| (now + st.tokens().refresh_token_max_secs).min(approval.not_after));
    issue(
        st,
        client,
        &Grant {
            authz_id: &record.authz_request_id,
            family: &family,
            approval: &approval,
            groups: &groups,
            subject_key: &subject_key,
            nonce: request.nonce.as_deref(),
            refresh_expires,
        },
        now,
    )
    .await
}

/// PKCE (RFC 7636): the verifier must hash to the stored S256 challenge; one
/// sent for a code issued without a challenge is a downgrade (RFC 9700 §2.1.1).
fn check_pkce(request: &AuthzRequest, verifier: Option<&str>) -> Option<Response> {
    match (request.code_challenge.as_deref(), verifier) {
        (None, None) => None,
        (None, Some(_)) => Some(invalid_grant(
            "a code_verifier was sent for a code issued without a challenge",
        )),
        (Some(_), None) => Some(invalid_grant("the code_verifier is missing")),
        (Some(challenge), Some(verifier)) => {
            if !is_verifier(verifier) {
                return Some(invalid_grant("the code_verifier is malformed"));
            }
            let computed = B64.encode(Sha256::digest(verifier.as_bytes()));
            let ok: bool = computed.as_bytes().ct_eq(challenge.as_bytes()).into();
            (!ok).then(|| invalid_grant("the code_verifier does not match the challenge"))
        }
    }
}

async fn refresh_grant(
    st: &OpState,
    client: &ClientConfig,
    form: &Params,
    now: u64,
) -> Result<Response, AppError> {
    if !client.refresh_tokens {
        return Ok(bad_request(
            "unauthorized_client",
            "this client is not configured for refresh tokens",
        ));
    }
    let Some(presented) = form.get("refresh_token") else {
        return Ok(bad_request(
            "invalid_request",
            "the refresh_token is missing",
        ));
    };
    let store = st.store();
    let Some(record) = store.refresh(presented).await? else {
        return Ok(invalid_grant("the refresh token is not valid"));
    };
    if record.client_id != client.client_id {
        return Ok(invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    if store.family_revoked(&record.family_id).await? {
        return Ok(invalid_grant("the refresh token is not valid"));
    }
    // Never past the grant, nor past the family's end.
    if now >= record.expires_at || now >= record.not_after {
        return Ok(invalid_grant("the refresh token has expired"));
    }
    // Admission again, now (VTI-SES-022): a removed DID gets no refresh, and
    // its family is revoked so a later re-listing does not revive it. A source
    // that cannot answer refuses too, but leaves the token unspent and the
    // family live: nobody has said this person was removed.
    let (groups, subject_key) = match st.try_admit(&record.did).await {
        Ok(Some(admitted)) => admitted,
        Ok(None) => {
            store.revoke_family(&record.family_id, now).await?;
            return Ok(invalid_grant("this account may not sign in"));
        }
        Err(_) => return Ok(admission_unavailable()),
    };
    // The claim: exactly one of any number of concurrent uses wins; a second
    // use of a spent token is reuse and revokes the family (RFC 9700 §2.2.2).
    if !store
        .claim_refresh(presented, record.expires_at, now)
        .await?
    {
        // Within the grace window it is the loser of a race: refused, but the
        // winner's tokens stand. Later, it is a replay.
        let at = store.refresh_spent_at(presented).await?.unwrap_or(0);
        if now.saturating_sub(at) > REFRESH_RACE_GRACE_SECS {
            store.revoke_family(&record.family_id, now).await?;
        }
        return Ok(invalid_grant("the refresh token was already used"));
    }
    let approval = AuthzApproval {
        did: record.did.clone(),
        not_after: record.not_after,
        auth_time: record.auth_time,
        sid: record.sid.clone(),
    };
    issue(
        st,
        client,
        &Grant {
            authz_id: &record.session_id,
            family: &record.family_id,
            approval: &approval,
            groups: &groups,
            subject_key: &subject_key,
            nonce: None,
            refresh_expires: Some(record.expires_at),
        },
        now,
    )
    .await
}

/// What a token response is issued for.
struct Grant<'a> {
    authz_id: &'a str,
    family: &'a str,
    approval: &'a AuthzApproval,
    groups: &'a [String],
    subject_key: &'a str,
    /// Only on the first response (never in a refreshed ID token, Core §12.2).
    nonce: Option<&'a str>,
    /// `Some` when a refresh token is issued, with its expiry.
    refresh_expires: Option<u64>,
}

async fn issue(
    st: &OpState,
    client: &ClientConfig,
    g: &Grant<'_>,
    now: u64,
) -> Result<Response, AppError> {
    let store = st.store();
    let person = st.person(client, g.groups, g.subject_key);
    let mut claims = st.id_token_claims(
        client,
        &person,
        g.approval.auth_time,
        g.nonce,
        now,
        g.approval.not_after,
    );
    // The provider session, for back-channel logout (a row from before step 5
    // has none, and nothing is recorded for it).
    let sid = Some(g.approval.sid.as_str()).filter(|s| !s.is_empty());
    if let Some(sid) = sid {
        claims["sid"] = json!(sid);
    }
    let Some(signer) = st.keys().signer(&client.id_token_signed_response_alg) else {
        return Err(AppError::Internal(format!(
            "no signer for {}",
            client.id_token_signed_response_alg
        )));
    };
    let id_token = signer.sign(&claims).await?;
    // Remember what the app was given before it is given it: a token that
    // cannot be logged out is not issued.
    let mut wrote_target = false;
    if let (Some(sid), Some(secs)) = (sid, client.backchannel_logout_session_secs)
        && client.backchannel_logout_uri.is_some()
    {
        wrote_target = store
            .note_logout_target(LogoutRecord {
                did: g.approval.did.clone(),
                client_id: client.client_id.clone(),
                sub: person.sub.clone(),
                sid: sid.to_string(),
                expires_at: now + secs,
                ended_at: None,
                attempts: 0,
                next_attempt_at: 0,
            })
            .await?;
    }

    let access = B64.encode(rand::random::<[u8; 32]>());
    let access_ttl = st.tokens().access_token_ttl_secs;
    store
        .put_access(
            &access,
            &AccessTokenRecord {
                session_id: g.authz_id.to_string(),
                client_id: client.client_id.clone(),
                expires_at: (now + access_ttl).min(g.approval.not_after),
                family_id: g.family.to_string(),
                did: g.approval.did.clone(),
                auth_time: g.approval.auth_time,
                not_after: g.approval.not_after,
            },
        )
        .await?;
    let mut body = json!({
        "access_token": access,
        "token_type": "Bearer",
        "expires_in": access_ttl.min(g.approval.not_after.saturating_sub(now)),
        "id_token": id_token,
    });
    if let Some(expires_at) = g.refresh_expires {
        let refresh = B64.encode(rand::random::<[u8; 32]>());
        store
            .put_refresh(
                &refresh,
                &RefreshTokenRecord {
                    session_id: g.authz_id.to_string(),
                    client_id: client.client_id.clone(),
                    family_id: g.family.to_string(),
                    expires_at,
                    did: g.approval.did.clone(),
                    auth_time: g.approval.auth_time,
                    not_after: g.approval.not_after,
                    sid: g.approval.sid.clone(),
                },
            )
            .await?;
        body["refresh_token"] = json!(refresh);
    }
    // A reuse that revoked the family while this response was being made leaves
    // nothing live: the marker is checked after the rows are written.
    if store.family_revoked(g.family).await? {
        store.revoke_family(g.family, now).await?;
        // A logout record this call made for a session "Not me" has since ended
        // (delivered and removed) would stay live: take it back. A record that
        // was there before, or whose logout was decided, is kept.
        if let (Some(sid), true) = (sid, wrote_target) {
            store
                .forget_live_logout_target(sid, &client.client_id)
                .await?;
        }
        return Ok(invalid_grant("the grant was revoked"));
    }
    st.metrics().token_issued(TokenKind::Id);
    st.metrics().token_issued(TokenKind::Access);
    if g.refresh_expires.is_some() {
        st.metrics().token_issued(TokenKind::Refresh);
    }
    let mut response = json_no_store(StatusCode::OK, body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok(response)
}
