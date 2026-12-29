//! The providers a calendar connector writes to and reads free/busy from (VTI-CAL-100 – 118):
//! Google Calendar and Microsoft Graph (OAuth 2.0 — and for Microsoft, the device
//! authorization grant of RFC 8628, VTI-CAL-119 – 122), CalDAV (an app-specific password), and
//! a private iCalendar address read for busy time alone (VTI-CAL-123, 124).
//!
//! Every request goes through the shared foreign-fetch client — no proxy, no redirect followed
//! (so never to another host), bounded time, and a guarded resolver — and every body read is
//! capped (VTI-CAL-107). A provider's answer is never logged or passed on: a failure becomes a
//! [`Fault`] class, never the provider's message, which can carry an account name
//! (VTI-CAL-106, 108).

use std::time::SystemTime;

use crate::clock;
use crate::operations::calendar_tz;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// The largest answer read from a provider.
const MAX_BODY: usize = 1024 * 1024;

/// The class of a provider failure, as `VtaCalendarConnectorFault.code` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FaultCode {
    ProviderRefused,
    ProviderUnreachable,
    RateLimited,
    GrantRevoked,
    CalendarMissing,
    CredentialRejected,
    /// A device authorization the principal (or their organisation) refused (VTI-CAL-122).
    AuthorizationDenied,
    /// A device authorization that lapsed before the principal entered the code.
    AuthorizationExpired,
    /// A private iCalendar address that no longer answers with a calendar (VTI-CAL-124).
    AddressRejected,
}

impl FaultCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProviderRefused => "providerRefused",
            Self::ProviderUnreachable => "providerUnreachable",
            Self::RateLimited => "rateLimited",
            Self::GrantRevoked => "grantRevoked",
            Self::CalendarMissing => "calendarMissing",
            Self::CredentialRejected => "credentialRejected",
            Self::AuthorizationDenied => "authorizationDenied",
            Self::AuthorizationExpired => "authorizationExpired",
            Self::AddressRejected => "addressRejected",
        }
    }

    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "providerRefused" => Self::ProviderRefused,
            "providerUnreachable" => Self::ProviderUnreachable,
            "rateLimited" => Self::RateLimited,
            "grantRevoked" => Self::GrantRevoked,
            "calendarMissing" => Self::CalendarMissing,
            "credentialRejected" => Self::CredentialRejected,
            "authorizationDenied" => Self::AuthorizationDenied,
            "authorizationExpired" => Self::AuthorizationExpired,
            "addressRejected" => Self::AddressRejected,
            _ => return None,
        })
    }

    /// The provider no longer honours the grant: nothing is written or read until the
    /// principal grants access again (VTI-CAL-108).
    #[must_use]
    pub fn needs_reauthorization(self) -> bool {
        matches!(
            self,
            Self::GrantRevoked
                | Self::CredentialRejected
                | Self::AuthorizationDenied
                | Self::AuthorizationExpired
                | Self::AddressRejected
        )
    }

    /// The class as a `…/0.1` connector names it: 0.1 has no device flow and no iCalendar
    /// address, so their faults read as the nearest it knows.
    #[must_use]
    pub fn as_v1_str(self) -> &'static str {
        match self {
            Self::AuthorizationDenied | Self::AuthorizationExpired => "grantRevoked",
            Self::AddressRejected => "providerRefused",
            other => other.as_str(),
        }
    }
}

/// A provider failure: its class, and how long the provider asked the VTA to wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fault {
    pub code: FaultCode,
    pub retry_after: Option<std::time::Duration>,
}

impl Fault {
    #[must_use]
    pub fn of(code: FaultCode) -> Self {
        Self {
            code,
            retry_after: None,
        }
    }
}

/// One entry as written: the times and, where the mode is `titles`, the title. Nothing else
/// is ever written (VTI-CAL-104).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub start: SystemTime,
    pub end: SystemTime,
    pub title: Option<String>,
}

/// Where each provider is reached. Production uses [`Endpoints::default`]; tests point them at
/// a loopback fake. Holds only public URLs; no `Debug`, so nothing here is ever formatted
/// beside a credential.
#[derive(Clone)]
pub struct Endpoints {
    pub google_auth: String,
    pub google_token_endpoint: String,
    pub google_revoke: String,
    pub google_api: String,
    /// Microsoft's identity platform; the tenant and `/oauth2/v2.0/…` follow it.
    pub microsoft_login: String,
    pub microsoft_graph: String,
    /// Admit private and loopback hosts and `http` (tests only).
    pub allow_private: bool,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            google_auth: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            google_token_endpoint: "https://oauth2.googleapis.com/token".into(),
            google_revoke: "https://oauth2.googleapis.com/revoke".into(),
            google_api: "https://www.googleapis.com/calendar/v3".into(),
            microsoft_login: "https://login.microsoftonline.com".into(),
            microsoft_graph: "https://graph.microsoft.com/v1.0".into(),
            allow_private: false,
        }
    }
}

/// The name of the connector's own calendar at a provider, and — where the provider lets the
/// VTA keep one beside it — the marker that finds it again: derived from the connector alone,
/// never the principal or a community (VTI-CAL-104). A creation whose answer was lost is
/// found by its marker rather than made twice (VTI-CAL-108).
#[must_use]
pub fn calendar_marker(connector_id: &str) -> String {
    use sha2::Digest as _;
    let d = hex::encode(sha2::Sha256::digest(
        format!("vti-cal-connector-calendar\0{connector_id}").as_bytes(),
    ));
    format!("vti-{}", &d[..24])
}

/// Text for an XML element's content.
fn xml_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Whether CalDAV address `u` is one of the VTA's own calendars.
fn is_own(own: &[String], u: &str) -> bool {
    let u = u.trim_end_matches('/');
    own.iter().any(|o| o.trim_end_matches('/') == u)
}

#[cfg(test)]
static TEST_ENDPOINTS: std::sync::RwLock<Option<Endpoints>> = std::sync::RwLock::new(None);

/// Point every provider at `e` for the rest of this test process.
#[cfg(test)]
pub fn set_test_endpoints(e: Endpoints) {
    *TEST_ENDPOINTS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e);
}

/// The endpoints in force.
#[must_use]
pub fn endpoints() -> Endpoints {
    #[cfg(test)]
    if let Some(e) = TEST_ENDPOINTS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    {
        return e;
    }
    Endpoints::default()
}

fn policy() -> vta_sdk::http::EndpointPolicy {
    if endpoints().allow_private {
        vta_sdk::http::EndpointPolicy::private_allowed()
    } else {
        vta_sdk::http::EndpointPolicy::public_only()
    }
}

fn client() -> reqwest::Client {
    vta_sdk::http::foreign_fetch_client_for(policy())
}

/// Whether `url` may be reached: HTTPS at a public host (VTI-CAL-107). Tests admit loopback.
#[must_use]
pub fn reachable(url: &str) -> bool {
    // Tests reach their fake server over loopback HTTP; nothing else ever may.
    #[cfg(test)]
    if endpoints().allow_private
        && (url.starts_with("http://127.0.0.1:") || url.starts_with("https://127.0.0.1:"))
    {
        return true;
    }
    url.starts_with("https://") && vta_sdk::http::guard_foreign_url(url, policy()).is_ok()
}

/// The address a request to `url` goes to. In production, `url` itself. The
/// published schemas require an `https://` authorization URL and CalDAV
/// endpoint, so tests name their loopback fake `https://127.0.0.1:…` and reach
/// it here over plain HTTP; nothing outside a test build is rewritten.
fn wire(url: &str) -> std::borrow::Cow<'_, str> {
    #[cfg(test)]
    if endpoints().allow_private
        && let Some(rest) = url.strip_prefix("https://127.0.0.1:")
    {
        return std::borrow::Cow::Owned(format!("http://127.0.0.1:{rest}"));
    }
    std::borrow::Cow::Borrowed(url)
}

fn retry_after(resp: &reqwest::Response) -> Option<std::time::Duration> {
    resp.headers()
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .map(std::time::Duration::from_secs)
}

/// The class of a non-success answer.
fn fault_of(resp: &reqwest::Response, missing_is_calendar: bool) -> Fault {
    let status = resp.status().as_u16();
    let code = match status {
        401 => FaultCode::GrantRevoked,
        429 => FaultCode::RateLimited,
        404 | 410 if missing_is_calendar => FaultCode::CalendarMissing,
        500..=599 => FaultCode::ProviderUnreachable,
        _ => FaultCode::ProviderRefused,
    };
    Fault {
        code,
        retry_after: retry_after(resp),
    }
}

async fn body(resp: reqwest::Response) -> Result<Vec<u8>, Fault> {
    vta_sdk::http::read_body_capped(resp, MAX_BODY)
        .await
        .map_err(|_| Fault::of(FaultCode::ProviderUnreachable))
}

async fn json_body(resp: reqwest::Response) -> Result<Value, Fault> {
    let bytes = body(resp).await?;
    serde_json::from_slice(&bytes).map_err(|_| Fault::of(FaultCode::ProviderRefused))
}

async fn send(rb: reqwest::RequestBuilder) -> Result<reqwest::Response, Fault> {
    rb.send()
        .await
        .map_err(|_| Fault::of(FaultCode::ProviderUnreachable))
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

fn rfc3339(t: SystemTime) -> String {
    clock::rfc3339_secs(t)
}

// ─── OAuth 2.0 (Google) ──────────────────────────────────────────────────

/// The PKCE `S256` challenge of `verifier` (RFC 7636 §4.2).
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier))
}

/// The Google scopes a connector asks for (VTI-CAL-105): calendars the VTA itself creates,
/// and free/busy alone only where reading it back is on.
#[must_use]
pub fn google_scopes(busy: bool) -> Vec<&'static str> {
    let mut s = vec!["https://www.googleapis.com/auth/calendar.app.created"];
    if busy {
        s.push("https://www.googleapis.com/auth/calendar.freebusy");
    }
    s
}

/// The address the principal's browser is sent to, to grant access (VTI-CAL-101).
#[must_use]
pub fn google_authorize_url(
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
    busy: bool,
) -> String {
    let mut url = url::Url::parse(&endpoints().google_auth).expect("a fixed endpoint parses");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &google_scopes(busy).join(" "))
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce_challenge(verifier))
        .append_pair("code_challenge_method", "S256")
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent")
        .append_pair("include_granted_scopes", "false");
    url.into()
}

/// What a token endpoint answered.
pub struct Tokens {
    pub access_token: Zeroizing<String>,
    pub expires_at: SystemTime,
    pub refresh_token: Option<Zeroizing<String>>,
    pub scopes: Vec<String>,
}

fn tokens_of(v: &Value, now: SystemTime) -> Result<Tokens, Fault> {
    let access = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| Fault::of(FaultCode::ProviderRefused))?;
    let secs = v.get("expires_in").and_then(Value::as_i64).unwrap_or(3600);
    Ok(Tokens {
        access_token: Zeroizing::new(access.to_string()),
        // A minute's margin, so a token is never used in its last seconds.
        expires_at: clock::add_secs(now, secs.saturating_sub(60).max(0)),
        refresh_token: v
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(|s| Zeroizing::new(s.to_string())),
        scopes: v
            .get("scope")
            .and_then(Value::as_str)
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
    })
}

/// Why a code could not be redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedeemError {
    /// The provider refused the code (`invalid_grant` and the like).
    Refused,
    /// The provider did not answer.
    Unreachable,
}

/// An OAuth client as a token request names it.
pub struct OAuthClient<'a> {
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
}

/// Redeem an authorization code at `token_endpoint` with the verifier only the VTA holds
/// (VTI-CAL-101). `scope` is sent where the provider wants it again (Microsoft).
async fn redeem_at(
    token_endpoint: &str,
    c: &OAuthClient<'_>,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
    scope: Option<&str>,
) -> Result<Tokens, RedeemError> {
    let mut pairs = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("client_id", c.client_id),
        ("code_verifier", verifier),
    ];
    if let Some(s) = c.client_secret {
        pairs.push(("client_secret", s));
    }
    if let Some(s) = scope {
        pairs.push(("scope", s));
    }
    let resp = client()
        .post(token_endpoint)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form(&pairs))
        .send()
        .await
        .map_err(|_| RedeemError::Unreachable)?;
    if resp.status().is_server_error() {
        return Err(RedeemError::Unreachable);
    }
    if !resp.status().is_success() {
        return Err(RedeemError::Refused);
    }
    let v = json_body(resp).await.map_err(|_| RedeemError::Refused)?;
    tokens_of(&v, clock::now()).map_err(|_| RedeemError::Refused)
}

/// A fresh access token from the refresh token at `token_endpoint`. A provider that rotates
/// refresh tokens (Microsoft) answers a new one, which replaces the old.
async fn refresh_at(
    token_endpoint: &str,
    c: &OAuthClient<'_>,
    refresh_token: &str,
    scope: Option<&str>,
) -> Result<Tokens, Fault> {
    let mut pairs = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
        ("client_id", c.client_id),
    ];
    if let Some(s) = c.client_secret {
        pairs.push(("client_secret", s));
    }
    if let Some(s) = scope {
        pairs.push(("scope", s));
    }
    let resp = send(
        client()
            .post(token_endpoint)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form(&pairs)),
    )
    .await?;
    let status = resp.status().as_u16();
    if status == 400 || status == 401 {
        // `invalid_grant`: revoked, expired or the password changed.
        return Err(Fault::of(FaultCode::GrantRevoked));
    }
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    tokens_of(&json_body(resp).await?, clock::now())
}

/// Redeem a Google authorization code (VTI-CAL-101).
///
/// # Errors
/// [`RedeemError`].
pub async fn google_redeem(
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<Tokens, RedeemError> {
    let c = OAuthClient {
        client_id,
        client_secret,
    };
    redeem_at(
        &endpoints().google_token_endpoint,
        &c,
        redirect_uri,
        code,
        verifier,
        None,
    )
    .await
}

/// A fresh Google access token.
///
/// # Errors
/// A [`Fault`]: `grantRevoked` when the provider no longer honours the grant.
pub async fn google_refresh(
    client_id: &str,
    client_secret: Option<&str>,
    refresh_token: &str,
) -> Result<Tokens, Fault> {
    let c = OAuthClient {
        client_id,
        client_secret,
    };
    refresh_at(&endpoints().google_token_endpoint, &c, refresh_token, None).await
}

/// Revoke the grant at Google (VTI-CAL-116). Best effort: a grant already revoked is gone.
pub async fn google_revoke(token: &str) {
    let _ = client()
        .post(endpoints().google_revoke)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form(&[("token", token)]))
        .send()
        .await;
}

fn google_api(path: &str) -> String {
    format!("{}{path}", endpoints().google_api)
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// A context's calendar made under `marker` (VTI-CAL-108, 127) — by an attempt whose answer
/// was lost — if Google holds one.
///
/// # Errors
/// A [`Fault`].
pub async fn google_find_calendar(token: &str, marker: &str) -> Result<Option<String>, Fault> {
    // `calendar.app.created` lists only the calendars this client made.
    let resp = send(
        client()
            .get(google_api(
                "/users/me/calendarList?minAccessRole=owner&maxResults=250",
            ))
            .bearer_auth(token),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    Ok(json_body(resp)
        .await?
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|c| c.get("description").and_then(Value::as_str) == Some(marker))
        .and_then(|c| c.get("id").and_then(Value::as_str))
        .map(str::to_string))
}

/// A context's calendar (VTI-CAL-127): the one already made under `marker`, or a new one
/// named `name` carrying it. Returns the provider's identifier.
///
/// # Errors
/// A [`Fault`].
pub async fn google_ensure_calendar(
    token: &str,
    marker: &str,
    name: &str,
) -> Result<String, Fault> {
    if let Some(id) = google_find_calendar(token, marker).await? {
        return Ok(id);
    }
    let resp = send(
        client()
            .post(google_api("/calendars"))
            .bearer_auth(token)
            .json(&json!({ "summary": name, "description": marker })),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    json_body(resp)
        .await?
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Fault::of(FaultCode::ProviderRefused))
}

/// Give a context's calendar a new name (VTI-CAL-127). `calendarMissing` when it is gone.
///
/// # Errors
/// A [`Fault`].
pub async fn google_rename_calendar(token: &str, calendar: &str, name: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .patch(google_api(&format!("/calendars/{}", enc(calendar))))
            .bearer_auth(token)
            .json(&json!({ "summary": name })),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() {
        Ok(())
    } else if s == 404 || s == 410 {
        Err(Fault::of(FaultCode::CalendarMissing))
    } else {
        Err(fault_of(&resp, false))
    }
}

/// Delete the connector's own calendar. A calendar already gone is done.
///
/// # Errors
/// A [`Fault`].
pub async fn google_delete_calendar(token: &str, calendar: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .delete(google_api(&format!("/calendars/{}", enc(calendar))))
            .bearer_auth(token),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() || s == 404 || s == 410 {
        Ok(())
    } else {
        Err(fault_of(&resp, false))
    }
}

fn google_event(uid: &str, w: &Written) -> Value {
    let mut v = json!({
        "id": uid,
        "start": { "dateTime": rfc3339(w.start) },
        "end": { "dateTime": rfc3339(w.end) },
        // Busy, never an invitation, never a provider reminder (VTI-CAL-104).
        "transparency": "opaque",
        "reminders": { "useDefault": false, "overrides": [] },
        "guestsCanSeeOtherGuests": false,
    });
    if let Some(t) = &w.title {
        v["summary"] = json!(t);
    }
    v
}

/// Write one entry under the identifier the VTA chose: updated where it exists, inserted
/// where it does not — so sending it again changes nothing (VTI-CAL-108).
///
/// # Errors
/// A [`Fault`]; `calendarMissing` when the connector's calendar is gone.
pub async fn google_upsert(
    token: &str,
    calendar: &str,
    uid: &str,
    w: &Written,
) -> Result<(), Fault> {
    let body = google_event(uid, w);
    let base = format!("/calendars/{}/events", enc(calendar));
    let resp = send(
        client()
            .put(google_api(&format!("{base}/{}", enc(uid))))
            .bearer_auth(token)
            .json(&body),
    )
    .await?;
    if resp.status().is_success() {
        return Ok(());
    }
    if resp.status().as_u16() != 404 {
        return Err(fault_of(&resp, false));
    }
    let resp = send(
        client()
            .post(google_api(&base))
            .bearer_auth(token)
            .json(&body),
    )
    .await?;
    match resp.status().as_u16() {
        s if (200..300).contains(&s) => Ok(()),
        // Inserted by an earlier attempt whose answer was lost: done.
        409 => Ok(()),
        _ => Err(fault_of(&resp, true)),
    }
}

/// Remove one entry. An entry already gone is done.
///
/// # Errors
/// A [`Fault`].
pub async fn google_delete(token: &str, calendar: &str, uid: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .delete(google_api(&format!(
                "/calendars/{}/events/{}",
                enc(calendar),
                enc(uid)
            )))
            .bearer_auth(token),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() || s == 404 || s == 410 {
        Ok(())
    } else {
        Err(fault_of(&resp, false))
    }
}

/// Free/busy for `calendars` (default `primary`) between `from` and `to`: intervals only
/// (VTI-CAL-110).
///
/// # Errors
/// A [`Fault`].
pub async fn google_free_busy(
    token: &str,
    own: &[String],
    calendars: &[String],
    from: SystemTime,
    to: SystemTime,
) -> Result<Vec<(SystemTime, SystemTime)>, Fault> {
    // The VTA's own calendars are never read back (VTI-CAL-112).
    let named: Vec<String> = calendars
        .iter()
        .filter(|c| !own.contains(c))
        .cloned()
        .collect();
    let ids: Vec<String> = if named.is_empty() {
        vec!["primary".into()]
    } else {
        named
    };
    let resp = send(
        client()
            .post(google_api("/freeBusy"))
            .bearer_auth(token)
            .json(&json!({
                "timeMin": rfc3339(from),
                "timeMax": rfc3339(to),
                "items": ids.iter().map(|i| json!({ "id": i })).collect::<Vec<_>>(),
            })),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    let v = json_body(resp).await?;
    let mut out = Vec::new();
    if let Some(cals) = v.get("calendars").and_then(Value::as_object) {
        for cal in cals.values() {
            for b in cal
                .get("busy")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let at = |k: &str| b.get(k).and_then(Value::as_str).and_then(clock::parse);
                if let (Some(s), Some(e)) = (at("start"), at("end")) {
                    out.push((s, e));
                }
            }
        }
    }
    Ok(out)
}

// ─── Microsoft Graph (Microsoft 365, Outlook.com) ───────────────────────

/// The Microsoft scopes a connector asks for (VTI-CAL-105). Graph offers no permission
/// narrower than every calendar in the account, nor free/busy alone, so these serve both
/// writing and reading back; the VTA writes only to its own calendar and reads only times.
pub const MICROSOFT_SCOPES: &str = "offline_access Calendars.ReadWrite";

fn microsoft_tenant(tenant: Option<&str>) -> &str {
    tenant.filter(|t| !t.is_empty()).unwrap_or("common")
}

fn microsoft_token_endpoint(tenant: Option<&str>) -> String {
    wire(&format!(
        "{}/{}/oauth2/v2.0/token",
        endpoints().microsoft_login,
        enc(microsoft_tenant(tenant))
    ))
    .into_owned()
}

/// The address the principal's browser is sent to, to grant access (VTI-CAL-101).
#[must_use]
pub fn microsoft_authorize_url(
    client_id: &str,
    tenant: Option<&str>,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
) -> String {
    let base = format!(
        "{}/{}/oauth2/v2.0/authorize",
        endpoints().microsoft_login,
        enc(microsoft_tenant(tenant))
    );
    let mut url = url::Url::parse(&base).expect("a fixed endpoint parses");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("response_mode", "query")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", MICROSOFT_SCOPES)
        .append_pair("state", state)
        .append_pair("code_challenge", &pkce_challenge(verifier))
        .append_pair("code_challenge_method", "S256");
    url.into()
}

/// Whether the scopes Microsoft granted serve the connector: `Calendars.ReadWrite`, whether
/// answered bare or as `https://graph.microsoft.com/Calendars.ReadWrite`.
#[must_use]
pub fn microsoft_scope_ok(granted: &[String]) -> bool {
    granted.iter().any(|s| {
        s.rsplit('/')
            .next()
            .unwrap_or(s)
            .eq_ignore_ascii_case("Calendars.ReadWrite")
    })
}

/// Redeem a Microsoft authorization code (VTI-CAL-101).
///
/// # Errors
/// [`RedeemError`].
pub async fn microsoft_redeem(
    c: &OAuthClient<'_>,
    tenant: Option<&str>,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<Tokens, RedeemError> {
    redeem_at(
        &microsoft_token_endpoint(tenant),
        c,
        redirect_uri,
        code,
        verifier,
        Some(MICROSOFT_SCOPES),
    )
    .await
}

/// A fresh Microsoft access token. Microsoft rotates refresh tokens: the answer's replaces the
/// one kept.
///
/// # Errors
/// A [`Fault`]: `grantRevoked` when Microsoft no longer honours the grant.
pub async fn microsoft_refresh(
    c: &OAuthClient<'_>,
    tenant: Option<&str>,
    refresh_token: &str,
) -> Result<Tokens, Fault> {
    refresh_at(
        &microsoft_token_endpoint(tenant),
        c,
        refresh_token,
        Some(MICROSOFT_SCOPES),
    )
    .await
}

/// A device authorization Microsoft opened (RFC 8628 §3.2). The user code is answered only
/// to the party that asked and never kept (VTI-CAL-121); the device code is kept sealed, and
/// only the VTA presents it (VTI-CAL-120).
pub struct DeviceAuthorization {
    pub device_code: Zeroizing<String>,
    pub user_code: Zeroizing<String>,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: i64,
    pub interval: i64,
}

/// Why a device authorization could not be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceStartError {
    /// The provider refused: the app does not allow public client flows, or the tenant
    /// forbids the device flow (`flowUnavailable`).
    Refused,
    /// The provider did not answer.
    Unreachable,
}

/// An address a principal is told to visit: the provider's own, over HTTPS.
fn provider_page(v: Option<&str>) -> Option<String> {
    let v = v?;
    let ok = v.starts_with("https://") || (endpoints().allow_private && v.starts_with("http://"));
    (ok && url::Url::parse(v).is_ok()).then(|| v.to_string())
}

/// Ask Microsoft for a device authorization for the connector scopes alone (VTI-CAL-105, 120).
/// A public client: no secret is sent.
///
/// # Errors
/// [`DeviceStartError`].
pub async fn microsoft_device_authorize(
    client_id: &str,
    tenant: Option<&str>,
) -> Result<DeviceAuthorization, DeviceStartError> {
    let endpoint = format!(
        "{}/{}/oauth2/v2.0/devicecode",
        endpoints().microsoft_login,
        enc(microsoft_tenant(tenant))
    );
    let resp = client()
        .post(wire(&endpoint).as_ref())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form(&[
            ("client_id", client_id),
            ("scope", MICROSOFT_SCOPES),
        ]))
        .send()
        .await
        .map_err(|_| DeviceStartError::Unreachable)?;
    if resp.status().is_server_error() || resp.status().as_u16() == 429 {
        return Err(DeviceStartError::Unreachable);
    }
    if !resp.status().is_success() {
        return Err(DeviceStartError::Refused);
    }
    let v = json_body(resp)
        .await
        .map_err(|_| DeviceStartError::Refused)?;
    let text = |k: &str| v.get(k).and_then(Value::as_str);
    let (Some(device_code), Some(user_code), Some(verification_uri)) = (
        text("device_code"),
        text("user_code"),
        provider_page(text("verification_uri")),
    ) else {
        return Err(DeviceStartError::Refused);
    };
    Ok(DeviceAuthorization {
        device_code: Zeroizing::new(device_code.to_string()),
        user_code: Zeroizing::new(user_code.to_string()),
        verification_uri,
        verification_uri_complete: provider_page(text("verification_uri_complete")),
        expires_in: v
            .get("expires_in")
            .and_then(Value::as_i64)
            .unwrap_or(900)
            .clamp(60, 3600),
        // RFC 8628 §3.2: five seconds when the provider names none.
        interval: v
            .get("interval")
            .and_then(Value::as_i64)
            .unwrap_or(5)
            .clamp(1, 300),
    })
}

/// What one poll of the token endpoint answered (RFC 8628 §3.5).
pub enum DevicePoll {
    Granted(Tokens),
    /// `authorization_pending`: ask again after the interval.
    Pending,
    /// `slow_down`: ask again after a longer interval.
    SlowDown,
    /// `authorization_declined` / `access_denied`, or any other refusal.
    Denied,
    /// `expired_token`.
    Expired,
    /// No answer, or a server error: ask again.
    Unreachable,
}

/// Poll Microsoft's token endpoint with the device code (VTI-CAL-120).
pub async fn microsoft_device_poll(
    client_id: &str,
    tenant: Option<&str>,
    device_code: &str,
) -> DevicePoll {
    let resp = match client()
        .post(microsoft_token_endpoint(tenant))
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("client_id", client_id),
            ("device_code", device_code),
        ]))
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return DevicePoll::Unreachable,
    };
    let status = resp.status();
    if status.is_server_error() || status.as_u16() == 429 {
        return DevicePoll::Unreachable;
    }
    let Ok(v) = json_body(resp).await else {
        return DevicePoll::Unreachable;
    };
    if status.is_success() {
        return match tokens_of(&v, clock::now()) {
            Ok(t) => DevicePoll::Granted(t),
            Err(_) => DevicePoll::Denied,
        };
    }
    match v.get("error").and_then(Value::as_str).unwrap_or_default() {
        "authorization_pending" => DevicePoll::Pending,
        "slow_down" => DevicePoll::SlowDown,
        "expired_token" | "code_expired" => DevicePoll::Expired,
        _ => DevicePoll::Denied,
    }
}

// ─── a private iCalendar address (VTI-CAL-123, 124) ──────────────────────

/// The largest published calendar read: years of history fit, and no more.
const MAX_ICS_BODY: usize = 4 * 1024 * 1024;

/// `webcal://` is the same address over HTTPS (calendar applications' convention).
#[must_use]
pub fn ics_address(address: &str) -> String {
    let a = address.trim();
    match a.get(..9) {
        Some(p) if p.eq_ignore_ascii_case("webcal://") => format!("https://{}", &a[9..]),
        _ => a.to_string(),
    }
}

/// Read a private iCalendar address. Refused (`addressRejected`) when it is gone, forbidden,
/// too large or answers anything but an iCalendar object (VTI-CAL-124).
///
/// # Errors
/// A [`Fault`].
pub async fn ics_fetch(address: &str) -> Result<Zeroizing<Vec<u8>>, Fault> {
    // A published calendar may move to another of its provider's hosts (iCloud answers from
    // whichever `pNN-caldav` holds it): a redirect is followed a few times, each hop checked
    // as the address itself was (VTI-CAL-107) and never logged.
    let mut at = Zeroizing::new(address.to_string());
    let mut hops = 0;
    let resp = loop {
        let resp = send(
            client()
                .get(at.as_str())
                .header(reqwest::header::ACCEPT, "text/calendar"),
        )
        .await?;
        if !resp.status().is_redirection() {
            break resp;
        }
        hops += 1;
        let next = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|l| l.to_str().ok())
            .and_then(|l| url::Url::parse(at.as_str()).ok()?.join(l).ok())
            .map(String::from);
        match next {
            Some(n) if hops <= 3 && reachable(&n) => at = Zeroizing::new(n),
            _ => return Err(Fault::of(FaultCode::AddressRejected)),
        }
    };
    let status = resp.status().as_u16();
    if status == 429 || (500..=599).contains(&status) {
        return Err(fault_of(&resp, false));
    }
    if !resp.status().is_success() {
        return Err(Fault::of(FaultCode::AddressRejected));
    }
    let bytes = match vta_sdk::http::read_body_capped(resp, MAX_ICS_BODY).await {
        Ok(b) => Zeroizing::new(b),
        Err(vta_sdk::http::ForeignFetchError::BodyTooLarge { .. }) => {
            return Err(Fault::of(FaultCode::AddressRejected));
        }
        Err(_) => return Err(Fault::of(FaultCode::ProviderUnreachable)),
    };
    if !super::ics::is_calendar(&bytes) {
        return Err(Fault::of(FaultCode::AddressRejected));
    }
    Ok(bytes)
}

/// The busy time a private iCalendar address holds within `[from, to)`: times only.
///
/// # Errors
/// A [`Fault`] from [`ics_fetch`].
pub async fn ics_free_busy(
    address: &str,
    from: SystemTime,
    to: SystemTime,
) -> Result<Vec<(SystemTime, SystemTime)>, Fault> {
    let bytes = ics_fetch(address).await?;
    let text = Zeroizing::new(String::from_utf8_lossy(&bytes).into_owned());
    Ok(super::ics::busy(&text, from, to))
}

fn graph(path: &str) -> String {
    format!("{}{path}", endpoints().microsoft_graph)
}

/// The extended property a context's calendar at Microsoft carries its marker in: Graph keeps
/// no description beside a calendar, and the name is the principal's to choose (VTI-CAL-127).
pub const GRAPH_MARKER_PROPERTY: &str =
    "String {00020329-0000-0000-C000-000000000046} Name vtiCalendarMarker";

/// A context's calendar at Microsoft made under `marker` (VTI-CAL-108, 127) — by an attempt
/// whose answer was lost — if Graph holds one.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_find_calendar(token: &str, marker: &str) -> Result<Option<String>, Fault> {
    let mut url = url::Url::parse(&graph("/me/calendars"))
        .map_err(|_| Fault::of(FaultCode::ProviderRefused))?;
    url.query_pairs_mut()
        .append_pair(
            "$filter",
            &format!(
                "singleValueExtendedProperties/Any(ep: ep/id eq '{GRAPH_MARKER_PROPERTY}' and ep/value eq '{marker}')"
            ),
        )
        .append_pair("$select", "id");
    let resp = send(client().get(String::from(url)).bearer_auth(token)).await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    Ok(json_body(resp)
        .await?
        .get("value")
        .and_then(Value::as_array)
        .and_then(|v| v.first())
        .and_then(|c| c.get("id").and_then(Value::as_str))
        .map(str::to_string))
}

/// A context's calendar at Microsoft (VTI-CAL-127): the one already made under `marker`, or a
/// new one named `name` carrying it. Returns its id.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_ensure_calendar(token: &str, marker: &str, name: &str) -> Result<String, Fault> {
    if let Some(id) = graph_find_calendar(token, marker).await? {
        return Ok(id);
    }
    let resp = send(
        client()
            .post(graph("/me/calendars"))
            .bearer_auth(token)
            .json(&json!({
                "name": name,
                "singleValueExtendedProperties": [
                    { "id": GRAPH_MARKER_PROPERTY, "value": marker }
                ],
            })),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, false));
    }
    json_body(resp)
        .await?
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Fault::of(FaultCode::ProviderRefused))
}

/// Give a context's calendar at Microsoft a new name (VTI-CAL-127). `calendarMissing` when it
/// is gone.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_rename_calendar(token: &str, calendar: &str, name: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .patch(graph(&format!("/me/calendars/{}", enc(calendar))))
            .bearer_auth(token)
            .json(&json!({ "name": name })),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() {
        Ok(())
    } else if s == 404 || s == 410 {
        Err(Fault::of(FaultCode::CalendarMissing))
    } else {
        Err(fault_of(&resp, false))
    }
}

/// Delete the connector's own calendar. Gone already is done.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_delete_calendar(token: &str, calendar: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .delete(graph(&format!("/me/calendars/{}", enc(calendar))))
            .bearer_auth(token),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() || s == 404 || s == 410 {
        Ok(())
    } else {
        Err(fault_of(&resp, false))
    }
}

fn graph_time(t: SystemTime) -> Value {
    json!({ "dateTime": calendar_tz::local_text(calendar_tz::utc_local(t)), "timeZone": "UTC" })
}

fn graph_event(w: &Written) -> Value {
    json!({
        // Busy is times alone: no subject, body, place or attendee (VTI-CAL-104).
        "subject": w.title.clone().unwrap_or_default(),
        "start": graph_time(w.start),
        "end": graph_time(w.end),
        "showAs": "busy",
        "sensitivity": "private",
        "isReminderOn": false,
        "responseRequested": false,
    })
}

/// Write one entry. Graph names events itself, so an entry already written is changed under
/// the identifier it answered (`known`); a new one is created with the VTA's identifier as
/// `transactionId`, which Graph uses to refuse a second creation of the same entry, so a resend
/// whose answer was lost does not make it twice (VTI-CAL-108). Returns Graph's identifier.
///
/// # Errors
/// A [`Fault`]; `calendarMissing` when the connector's calendar is gone.
pub async fn graph_upsert(
    token: &str,
    calendar: &str,
    uid: &str,
    known: Option<&str>,
    w: &Written,
) -> Result<String, Fault> {
    let body = graph_event(w);
    if let Some(id) = known {
        let resp = send(
            client()
                .patch(graph(&format!("/me/events/{}", enc(id))))
                .bearer_auth(token)
                .json(&body),
        )
        .await?;
        if resp.status().is_success() {
            return Ok(id.to_string());
        }
        if resp.status().as_u16() != 404 {
            return Err(fault_of(&resp, false));
        }
        // Deleted at Microsoft: written again below.
    }
    let mut create = body;
    create["transactionId"] = json!(uid);
    let resp = send(
        client()
            .post(graph(&format!("/me/calendars/{}/events", enc(calendar))))
            .bearer_auth(token)
            .json(&create),
    )
    .await?;
    if !resp.status().is_success() {
        return Err(fault_of(&resp, true));
    }
    json_body(resp)
        .await?
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| Fault::of(FaultCode::ProviderRefused))
}

/// Remove one entry by Graph's identifier. Gone already is done.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_delete(token: &str, id: &str) -> Result<(), Fault> {
    let resp = send(
        client()
            .delete(graph(&format!("/me/events/{}", enc(id))))
            .bearer_auth(token),
    )
    .await?;
    let s = resp.status().as_u16();
    if resp.status().is_success() || s == 404 || s == 410 {
        Ok(())
    } else {
        Err(fault_of(&resp, false))
    }
}

/// The most pages of one calendar's view read in one pass.
const GRAPH_MAX_PAGES: usize = 20;

/// Busy time between `from` and `to` from `calendars` — or, absent, every calendar in the
/// account but the connector's own — reading each event's start, end, `showAs` and whether it
/// is cancelled, and nothing else (VTI-CAL-110, 112). Graph's `getSchedule` would answer for
/// the whole mailbox, the VTA's own calendar included, so the view is read per calendar.
///
/// # Errors
/// A [`Fault`].
pub async fn graph_free_busy(
    token: &str,
    own: &[String],
    calendars: &[String],
    from: SystemTime,
    to: SystemTime,
) -> Result<Vec<(SystemTime, SystemTime)>, Fault> {
    let targets: Vec<String> = if calendars.is_empty() {
        let resp = send(
            client()
                .get(graph("/me/calendars?$select=id&$top=250"))
                .bearer_auth(token),
        )
        .await?;
        if !resp.status().is_success() {
            return Err(fault_of(&resp, false));
        }
        json_body(resp)
            .await?
            .get("value")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_string))
            .collect()
    } else {
        calendars.to_vec()
    };
    let at = |v: &Value| {
        v.get("dateTime")
            .and_then(Value::as_str)
            .and_then(|s| calendar_tz::parse_local(s.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f"))
            .map(calendar_tz::utc_instant)
    };
    let origin = endpoints().microsoft_graph;
    let mut out = Vec::new();
    for cal in targets.iter().filter(|c| !own.contains(c)) {
        let mut url = url::Url::parse(&graph(&format!("/me/calendars/{}/calendarView", enc(cal))))
            .map_err(|_| Fault::of(FaultCode::ProviderRefused))?;
        url.query_pairs_mut()
            .append_pair("startDateTime", &rfc3339(from))
            .append_pair("endDateTime", &rfc3339(to))
            .append_pair("$select", "start,end,showAs,isCancelled")
            .append_pair("$top", "100");
        let mut next = Some(String::from(url));
        let mut pages = 0;
        while let Some(u) = next.take() {
            pages += 1;
            if pages > GRAPH_MAX_PAGES {
                break;
            }
            let resp = send(
                client()
                    .get(&u)
                    .header("Prefer", "outlook.timezone=\"UTC\"")
                    .bearer_auth(token),
            )
            .await?;
            if !resp.status().is_success() {
                return Err(fault_of(&resp, false));
            }
            let v = json_body(resp).await?;
            for e in v
                .get("value")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let busy = matches!(
                    e.get("showAs").and_then(Value::as_str),
                    Some("busy" | "tentative" | "oof")
                );
                if !busy || e.get("isCancelled").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                if let (Some(s), Some(en)) =
                    (e.get("start").and_then(at), e.get("end").and_then(at))
                    && en > s
                {
                    out.push((s, en));
                }
            }
            // Follow the next page only at Graph itself (VTI-CAL-107).
            next = v
                .get("@odata.nextLink")
                .and_then(Value::as_str)
                .filter(|n| n.starts_with(&origin))
                .map(str::to_string);
        }
    }
    Ok(out)
}

// ─── CalDAV (RFC 4791) ───────────────────────────────────────────────────

/// A CalDAV account: the server the principal named, its user name and the app-specific
/// password.
pub struct Caldav<'a> {
    pub endpoint: &'a str,
    pub username: &'a str,
    pub password: &'a str,
}

fn method(m: &str) -> reqwest::Method {
    reqwest::Method::from_bytes(m.as_bytes()).expect("a fixed method name parses")
}

/// `href` resolved against `base`: the server's answers name resources by path.
fn absolute(base: &str, href: &str) -> Option<String> {
    url::Url::parse(base)
        .ok()?
        .join(href.trim())
        .ok()
        .map(String::from)
}

/// The text of the first `<…name>` element inside `scope` (namespace prefixes ignored).
fn element<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = xml;
    loop {
        let open = rest.find('<')?;
        rest = &rest[open + 1..];
        let end = rest.find('>')?;
        let tag = &rest[..end];
        let bare = tag.split_whitespace().next().unwrap_or("");
        let local = bare.rsplit(':').next().unwrap_or(bare);
        if !tag.starts_with('/') && local == name && !tag.ends_with('/') {
            let inner = &rest[end + 1..];
            // The matching close tag, with or without a prefix.
            let close_at = inner.find(&format!("{name}>")).and_then(|i| {
                let before = &inner[..i];
                before.rfind("</").map(|j| (j, i + name.len() + 1))
            })?;
            return Some(&inner[..close_at.0]);
        }
        rest = &rest[end + 1..];
    }
}

/// Every `<…name>` element's text inside `xml`.
fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(inner) = element(rest, name) {
        out.push(inner);
        let start = inner.as_ptr() as usize - rest.as_ptr() as usize + inner.len();
        rest = &rest[start..];
    }
    out
}

impl Caldav<'_> {
    async fn dav(
        &self,
        verb: &str,
        url: &str,
        depth: Option<&str>,
        body: Option<String>,
        content_type: &str,
    ) -> Result<reqwest::Response, Fault> {
        if !reachable(url) {
            return Err(Fault::of(FaultCode::ProviderRefused));
        }
        let mut rb = client()
            .request(method(verb), wire(url).as_ref())
            .basic_auth(self.username, Some(self.password));
        if let Some(d) = depth {
            rb = rb.header("Depth", d);
        }
        if let Some(b) = body {
            rb = rb
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(b);
        }
        let resp = send(rb).await?;
        // 401 is the password refused. 403 is not: a server answers it for one request it
        // will not serve (iCloud's `free-busy-query`), and the caller decides what that means.
        if resp.status().as_u16() == 401 {
            return Err(Fault::of(FaultCode::CredentialRejected));
        }
        Ok(resp)
    }

    async fn propfind(&self, url: &str, depth: &str, props: &str) -> Result<String, Fault> {
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop>{props}</d:prop></d:propfind>"#
        );
        let resp = self
            .dav(
                "PROPFIND",
                url,
                Some(depth),
                Some(body),
                "application/xml; charset=utf-8",
            )
            .await?;
        if resp.status().as_u16() != 207 && !resp.status().is_success() {
            return Err(fault_of(&resp, false));
        }
        String::from_utf8(body_of(resp).await?).map_err(|_| Fault::of(FaultCode::ProviderRefused))
    }

    /// The account's calendar home (RFC 4791 §6.2.1, via RFC 5397's principal).
    ///
    /// # Errors
    /// A [`Fault`]; `credentialRejected` when the server refuses the password.
    pub async fn home(&self) -> Result<String, Fault> {
        let xml = self
            .propfind(self.endpoint, "0", "<d:current-user-principal/>")
            .await?;
        let principal = element(&xml, "current-user-principal")
            .and_then(|p| element(p, "href"))
            .and_then(|h| absolute(self.endpoint, h))
            .unwrap_or_else(|| self.endpoint.to_string());
        let xml = self
            .propfind(&principal, "0", "<c:calendar-home-set/>")
            .await?;
        element(&xml, "calendar-home-set")
            .and_then(|p| element(p, "href"))
            .and_then(|h| absolute(&principal, h))
            .ok_or_else(|| Fault::of(FaultCode::ProviderRefused))
    }

    /// The address the connector's own calendar has under `home`: fixed by its name, so it is
    /// known — and recorded — before anything is created at the server (VTI-CAL-108).
    #[must_use]
    pub fn calendar_url(home: &str, slug: &str) -> Option<String> {
        absolute(home, &format!("{slug}/"))
    }

    /// Create the connector's own calendar under `home` (VTI-CAL-103). Returns its address. One
    /// already there under this name — made by an attempt whose answer was lost — is taken as
    /// made.
    ///
    /// # Errors
    /// A [`Fault`].
    pub async fn create_calendar(
        &self,
        home: &str,
        slug: &str,
        name: &str,
    ) -> Result<String, Fault> {
        let url =
            Self::calendar_url(home, slug).ok_or_else(|| Fault::of(FaultCode::ProviderRefused))?;
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><c:mkcalendar xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:set><d:prop><d:displayname>{}</d:displayname></d:prop></d:set></c:mkcalendar>"#,
            xml_text(name)
        );
        let resp = self
            .dav(
                "MKCALENDAR",
                &url,
                None,
                Some(body),
                "application/xml; charset=utf-8",
            )
            .await?;
        // 405: it exists already, from an attempt whose answer was lost.
        if resp.status().is_success() || resp.status().as_u16() == 405 {
            Ok(url)
        } else {
            Err(fault_of(&resp, false))
        }
    }

    /// Delete the connector's own calendar. Gone already is done.
    ///
    /// # Errors
    /// A [`Fault`].
    pub async fn delete_calendar(&self, calendar: &str) -> Result<(), Fault> {
        let resp = self.dav("DELETE", calendar, None, None, "").await?;
        let s = resp.status().as_u16();
        if resp.status().is_success() || s == 404 || s == 410 {
            Ok(())
        } else {
            Err(fault_of(&resp, false))
        }
    }

    fn resource(calendar: &str, uid: &str) -> String {
        format!("{}/{uid}.ics", calendar.trim_end_matches('/'))
    }

    /// Write one entry at `<calendar>/<uid>.ics`, replacing what is there: sending it again
    /// changes nothing (VTI-CAL-108).
    ///
    /// # Errors
    /// A [`Fault`]; `calendarMissing` when the connector's calendar is gone.
    pub async fn upsert(&self, calendar: &str, uid: &str, w: &Written) -> Result<(), Fault> {
        let resp = self
            .dav(
                "PUT",
                &Self::resource(calendar, uid),
                None,
                Some(vevent(uid, w, clock::now())),
                "text/calendar; charset=utf-8",
            )
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(fault_of(&resp, true))
        }
    }

    /// Remove one entry. Gone already is done.
    ///
    /// # Errors
    /// A [`Fault`].
    pub async fn delete(&self, calendar: &str, uid: &str) -> Result<(), Fault> {
        let resp = self
            .dav("DELETE", &Self::resource(calendar, uid), None, None, "")
            .await?;
        let s = resp.status().as_u16();
        if resp.status().is_success() || s == 404 || s == 410 {
            Ok(())
        } else {
            Err(fault_of(&resp, false))
        }
    }

    /// Give a context's calendar a new name (VTI-CAL-127). `calendarMissing` when it is gone.
    ///
    /// # Errors
    /// A [`Fault`].
    pub async fn rename_calendar(&self, calendar: &str, name: &str) -> Result<(), Fault> {
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><d:propertyupdate xmlns:d="DAV:"><d:set><d:prop><d:displayname>{}</d:displayname></d:prop></d:set></d:propertyupdate>"#,
            xml_text(name)
        );
        let resp = self
            .dav(
                "PROPPATCH",
                calendar,
                None,
                Some(body),
                "application/xml; charset=utf-8",
            )
            .await?;
        let s = resp.status().as_u16();
        if resp.status().is_success() {
            Ok(())
        } else if s == 404 || s == 410 {
            Err(Fault::of(FaultCode::CalendarMissing))
        } else {
            Err(fault_of(&resp, false))
        }
    }

    /// The calendars in `home`, but `skip` (the connector's own, VTI-CAL-112).
    async fn calendars(&self, home: &str, skip: &[String]) -> Result<Vec<String>, Fault> {
        let xml = self.propfind(home, "1", "<d:resourcetype/>").await?;
        Ok(elements(&xml, "response")
            .into_iter()
            .filter(|r| element(r, "resourcetype").is_some_and(|t| t.contains("calendar")))
            .filter_map(|r| element(r, "href").and_then(|h| absolute(home, h)))
            .filter(|u| !is_own(skip, u))
            .collect())
    }

    /// Free/busy between `from` and `to`, from `calendars` or — absent — every calendar in
    /// `home` but the connector's own: through `free-busy-query` where the server answers it,
    /// and otherwise by reading only each event's start, end, transparency and status,
    /// discarding everything else as it is read (VTI-CAL-110, 112).
    ///
    /// # Errors
    /// A [`Fault`].
    pub async fn free_busy(
        &self,
        home: &str,
        own: &[String],
        calendars: &[String],
        from: SystemTime,
        to: SystemTime,
    ) -> Result<Vec<(SystemTime, SystemTime)>, Fault> {
        let named: Vec<String> = calendars
            .iter()
            .filter_map(|c| absolute(home, c))
            .filter(|c| !is_own(own, c))
            .collect();
        let targets = if named.is_empty() {
            self.calendars(home, own).await?
        } else {
            named
        };
        let range = format!(
            r#"<c:time-range start="{}" end="{}"/>"#,
            ical_utc(from),
            ical_utc(to)
        );
        let mut out = Vec::new();
        for cal in targets {
            let fb = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><c:free-busy-query xmlns:c="urn:ietf:params:xml:ns:caldav">{range}</c:free-busy-query>"#
            );
            let resp = self
                .dav(
                    "REPORT",
                    &cal,
                    Some("1"),
                    Some(fb),
                    "application/xml; charset=utf-8",
                )
                .await?;
            if resp.status().is_success() {
                let text = String::from_utf8(body_of(resp).await?)
                    .map_err(|_| Fault::of(FaultCode::ProviderRefused))?;
                out.extend(freebusy_lines(&text));
                continue;
            }
            // No free/busy facility (Apple iCloud): read the events' times alone.
            let q = format!(
                r#"<?xml version="1.0" encoding="utf-8"?><c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:prop><c:calendar-data><c:comp name="VCALENDAR"><c:comp name="VEVENT"><c:prop name="DTSTART"/><c:prop name="DTEND"/><c:prop name="DURATION"/><c:prop name="TRANSP"/><c:prop name="STATUS"/></c:comp></c:comp></c:calendar-data></d:prop><c:filter><c:comp-filter name="VCALENDAR"><c:comp-filter name="VEVENT">{range}</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"#
            );
            let resp = self
                .dav(
                    "REPORT",
                    &cal,
                    Some("1"),
                    Some(q),
                    "application/xml; charset=utf-8",
                )
                .await?;
            if resp.status().as_u16() != 207 && !resp.status().is_success() {
                return Err(fault_of(&resp, false));
            }
            let text = String::from_utf8(body_of(resp).await?)
                .map_err(|_| Fault::of(FaultCode::ProviderRefused))?;
            for data in elements(&text, "calendar-data") {
                out.extend(event_times(&xml_unescape(data)));
            }
        }
        Ok(out)
    }
}

async fn body_of(resp: reqwest::Response) -> Result<Vec<u8>, Fault> {
    body(resp).await
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#13;", "\r")
        .replace("&amp;", "&")
}

fn ical_utc(t: SystemTime) -> String {
    calendar_tz::ical_utc(t)
}

fn ical_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
}

/// One entry as an iCalendar object: its UID, times and — for `titles` — its title. No
/// description, place, attendee or alarm (VTI-CAL-104).
#[must_use]
pub fn vevent(uid: &str, w: &Written, now: SystemTime) -> String {
    let mut s = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//OpenVTC//VTI calendar connector//EN\r\nBEGIN:VEVENT\r\n",
    );
    s.push_str(&format!("UID:{uid}\r\n"));
    s.push_str(&format!("DTSTAMP:{}\r\n", ical_utc(now)));
    s.push_str(&format!("DTSTART:{}\r\n", ical_utc(w.start)));
    s.push_str(&format!("DTEND:{}\r\n", ical_utc(w.end)));
    if let Some(t) = &w.title {
        s.push_str(&format!("SUMMARY:{}\r\n", ical_escape(t)));
    }
    s.push_str("TRANSP:OPAQUE\r\nCLASS:PRIVATE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
    s
}

/// iCalendar content lines, unfolded (RFC 5545 §3.1).
pub(super) fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            if let Some(last) = out.last_mut() {
                last.push_str(&line[1..]);
            }
        } else {
            out.push(line.to_string());
        }
    }
    out
}

/// An iCalendar date or date-time, in UTC: `…Z`, a floating or `TZID=` local time, or a date.
pub(super) fn ical_instant(params: &str, value: &str) -> Option<SystemTime> {
    let v = value.trim();
    if params.contains("VALUE=DATE") && !params.contains("DATE-TIME") || v.len() == 8 {
        let d = calendar_tz::parse_date(v, "%Y%m%d")?;
        return Some(calendar_tz::utc_instant(d.midnight()));
    }
    if let Some(z) = v.strip_suffix('Z') {
        let n = calendar_tz::parse_local(z, "%Y%m%dT%H%M%S")?;
        return Some(calendar_tz::utc_instant(n));
    }
    let n = calendar_tz::parse_local(v, "%Y%m%dT%H%M%S")?;
    let tz = params
        .split(';')
        .find_map(|p| p.strip_prefix("TZID="))
        .and_then(|t| calendar_tz::Zone::parse(t.trim_matches('"')))
        .unwrap_or(calendar_tz::Zone::UTC);
    tz.local_to_instant(n)
}

/// `FREEBUSY:` periods marked busy, from a `free-busy-query` answer.
fn freebusy_lines(text: &str) -> Vec<(SystemTime, SystemTime)> {
    let mut out = Vec::new();
    for line in unfold(text) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.starts_with("FREEBUSY") || name.contains("FBTYPE=FREE") {
            continue;
        }
        for period in value.split(',') {
            let Some((a, b)) = period.split_once('/') else {
                continue;
            };
            let Some(s) = ical_instant("", a) else {
                continue;
            };
            let e = ical_instant("", b)
                .or_else(|| super::super::calendar::parse_duration(b).map(|d| clock::add(s, d)));
            if let Some(e) = e {
                out.push((s, e));
            }
        }
    }
    out
}

/// Each busy event's times from `calendar-data`, and nothing else: an event marked
/// `TRANSPARENT` or `CANCELLED` is free (VTI-CAL-110).
fn event_times(text: &str) -> Vec<(SystemTime, SystemTime)> {
    let mut out = Vec::new();
    let (mut start, mut end, mut dur, mut free) = (None, None, None, false);
    for line in unfold(text) {
        if line == "BEGIN:VEVENT" {
            (start, end, dur, free) = (None, None, None, false);
            continue;
        }
        if line == "END:VEVENT" {
            if let Some(s) = start
                && !free
            {
                let e = end.or_else(|| dur.map(|d| clock::add(s, d))).unwrap_or(s);
                if e > s {
                    out.push((s, e));
                }
            }
            continue;
        }
        let Some((head, value)) = line.split_once(':') else {
            continue;
        };
        let (name, params) = head.split_once(';').unwrap_or((head, ""));
        match name {
            "DTSTART" => start = ical_instant(params, value),
            "DTEND" => end = ical_instant(params, value),
            "DURATION" => dur = super::super::calendar::parse_duration(value),
            "TRANSP" => free |= value.trim() == "TRANSPARENT",
            "STATUS" => free |= value.trim() == "CANCELLED",
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_cal_104_a_written_entry_carries_times_and_at_most_a_title() {
        let w = Written {
            start: clock::parse("2026-12-01T09:00:00Z").unwrap(),
            end: clock::parse("2026-12-01T10:00:00Z").unwrap(),
            title: None,
        };
        let ics = vevent("abc", &w, w.start);
        assert!(ics.contains("DTSTART:20261201T090000Z"));
        assert!(!ics.contains("SUMMARY"));
        for never in ["DESCRIPTION", "LOCATION", "ATTENDEE", "VALARM", "ORGANIZER"] {
            assert!(!ics.contains(never), "{never}");
        }
        let g = google_event("abc", &w);
        assert!(g.get("summary").is_none());
        assert!(g.get("attendees").is_none());
        assert_eq!(g["reminders"]["useDefault"], json!(false));
    }

    #[test]
    fn vti_cal_110_only_busy_times_are_read() {
        let data = "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART;TZID=Europe/London:20261201T090000\r\nDTEND;TZID=Europe/London:20261201T100000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nDTSTART:20261202T090000Z\r\nDURATION:PT30M\r\nTRANSP:TRANSPARENT\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nDTSTART:20261203T090000Z\r\nDURATION:PT30M\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let t = event_times(data);
        assert_eq!(t.len(), 2, "the transparent one is free");
        assert_eq!(ical_utc(t[0].0), "20261201T090000Z");
        assert_eq!(ical_utc(t[1].1), "20261203T093000Z");
        let fb = freebusy_lines(
            "BEGIN:VFREEBUSY\r\nFREEBUSY;FBTYPE=BUSY:20261201T090000Z/20261201T100000Z,20261201T110000Z/PT1H\r\nFREEBUSY;FBTYPE=FREE:20261201T120000Z/20261201T130000Z\r\nEND:VFREEBUSY\r\n",
        );
        assert_eq!(fb.len(), 2);
    }

    /// The written forms are byte for byte what they were (`%Y%m%dT%H%M%SZ` and
    /// `%Y-%m-%dT%H:%M:%S`), whatever fraction the instant carries.
    #[test]
    fn written_times_keep_their_exact_form() {
        let w = Written {
            start: clock::parse("2026-12-01T09:00:00.999Z").unwrap(),
            end: clock::parse("2026-12-01T10:30:05Z").unwrap(),
            title: Some("Stand-up, daily; team\\a".into()),
        };
        let now = clock::parse("2026-11-30T23:59:59.123456789Z").unwrap();
        assert_eq!(
            vevent("u1", &w, now),
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//OpenVTC//VTI calendar connector//EN\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261130T235959Z\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T103005Z\r\nSUMMARY:Stand-up\\, daily\\; team\\\\a\r\nTRANSP:OPAQUE\r\nCLASS:PRIVATE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        );
        assert_eq!(
            graph_time(w.start),
            json!({ "dateTime": "2026-12-01T09:00:00", "timeZone": "UTC" })
        );
        assert_eq!(rfc3339(w.start), "2026-12-01T09:00:00Z");
    }

    #[test]
    fn ical_instants_are_read_as_before() {
        let at = |s: &str| clock::parse(s).unwrap();
        assert_eq!(
            ical_instant("", "20261201T090000Z"),
            Some(at("2026-12-01T09:00:00Z"))
        );
        assert_eq!(
            ical_instant("VALUE=DATE", "20261201"),
            Some(at("2026-12-01T00:00:00Z"))
        );
        assert_eq!(
            ical_instant("TZID=\"Europe/London\"", "20260701T090000"),
            Some(at("2026-07-01T08:00:00Z"))
        );
        // An unknown zone is read as UTC; a local time in a gap names nothing.
        assert_eq!(
            ical_instant("TZID=Mars/Base", "20260701T090000"),
            Some(at("2026-07-01T09:00:00Z"))
        );
        assert_eq!(ical_instant("TZID=Europe/London", "20260329T013000"), None);
        assert_eq!(ical_instant("", "2026-12-01"), None);
        assert_eq!(ical_instant("", "20261301T090000Z"), None);
    }

    #[test]
    fn dav_elements_are_read_whatever_their_prefix() {
        let xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/a/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><cal:calendar xmlns:cal="urn:ietf:params:xml:ns:caldav"/></d:resourcetype></d:prop></d:propstat></d:response><D:response><D:href>/b/</D:href></D:response></d:multistatus>"#;
        let rs = elements(xml, "response");
        assert_eq!(rs.len(), 2);
        assert_eq!(element(rs[0], "href"), Some("/a/"));
        assert!(element(rs[0], "resourcetype").unwrap().contains("calendar"));
        assert_eq!(element(rs[1], "href"), Some("/b/"));
    }

    #[test]
    fn vti_cal_101_the_challenge_is_s256_of_the_verifier() {
        // RFC 7636 Appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        let u = google_authorize_url("cid", "http://127.0.0.1:5/cb", "st", "v", false);
        assert!(u.contains("code_challenge_method=S256"));
        assert!(
            !u.contains("freebusy"),
            "free/busy only where reading is on"
        );
        assert!(!u.contains("mail") && !u.contains("contacts"));
    }
}
