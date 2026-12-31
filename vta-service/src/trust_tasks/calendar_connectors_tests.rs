//! Calendar connectors through their own handlers (VTI-CAL-100 – 126), against a fake Google
//! Calendar, a fake Microsoft Graph (with its device authorization endpoint), a fake CalDAV
//! server and a published iCalendar address on a loopback port — no real network. Each declared code
//! is driven and asserted; the grant, the writes per mode, the free/busy read, its counting
//! and the removal are each followed end to end.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};
use vta_sdk::trust_tasks as uris;

use super::*;
use crate::operations::calendar::{self as cal, Entry};
use crate::operations::calendar_connectors::{self as conn, provider};
use crate::server::AppState;
use crate::test_support::{admin_claims_for_context, did_for_seed};

const CTX: &str = "alice";
const OTHER: &str = "bob";
const REDIRECT: &str = "http://127.0.0.1/callback";
const PASSWORD: &str = "app-specific-pass";
const FREEBUSY: &str = "https://www.googleapis.com/auth/calendar.freebusy";
const APP_CREATED: &str = "https://www.googleapis.com/auth/calendar.app.created";

/// Connector tests share one process-wide set of provider endpoints.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ─── the fake providers ──────────────────────────────────────────────────

#[derive(Default)]
struct Fake {
    /// Google calendars → event id → event JSON.
    google: BTreeMap<String, BTreeMap<String, Value>>,
    /// CalDAV resources written, by path.
    dav: BTreeMap<String, String>,
    calendars_deleted: Vec<String>,
    revoked: Vec<String>,
    /// The scopes the token endpoint grants.
    scopes: String,
    /// Refresh refused (the grant was revoked at the provider).
    refresh_refused: bool,
    /// Each Google token request's grant type and client id, in order.
    token_clients: Vec<(String, String)>,
    freebusy_reads: usize,
    /// Google calendars' descriptions (the VTA's marker), and how many were created.
    google_desc: BTreeMap<String, String>,
    google_created: usize,
    /// Microsoft calendars (id → name), events (id → (calendar, event)), transaction ids
    /// seen (→ event id), and each refresh token presented, in order.
    ms_calendars: BTreeMap<String, String>,
    /// The marker each Microsoft calendar carries in its extended property.
    ms_markers: BTreeMap<String, String>,
    ms_cal_next: usize,
    /// Each Microsoft calendar rename asked for, as (id, name).
    ms_renamed: Vec<(String, String)>,
    /// Each Google calendar rename asked for, as (id, name), and each calendar's name.
    google_renamed: Vec<(String, String)>,
    google_names: BTreeMap<String, String>,
    /// Each CalDAV calendar made, as (path, displayname), and each PROPPATCH.
    dav_made: Vec<(String, String)>,
    dav_renamed: Vec<(String, String)>,
    ms_events: BTreeMap<String, (String, Value)>,
    ms_tx: BTreeMap<String, String>,
    ms_refreshes: Vec<String>,
    ms_scope: String,
    ms_expires_in: i64,
    ms_next: usize,
    /// MKCALENDAR makes the calendar but answers 500, as an answer lost would.
    mkcalendar_lost: bool,
    /// Device authorizations asked for, and whether Microsoft refuses them (an app that does
    /// not allow public client flows).
    ms_device_requests: usize,
    ms_device_refuse: bool,
    /// What each device-code poll answers, in order: `pending`, `slow_down`, `declined`,
    /// `expired` or `granted`. Empty answers `pending`.
    ms_device_answers: std::collections::VecDeque<&'static str>,
    ms_device_polls: usize,
    /// The published calendar `/ics/cal.ics` answers, and how often it was read.
    ics_body: String,
    ics_reads: usize,
    /// `/ics/cal.ics` is gone (`404`).
    ics_gone: bool,
    /// What happens while this path is next asked for.
    meanwhile: Option<(&'static str, Done)>,
}

/// Something done at one moment of a test.
type Done = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

type Shared = Arc<StdMutex<Fake>>;

fn form_of(body: &[u8]) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(body).into_owned().collect()
}

async fn fake(
    axum::extract::State(s): axum::extract::State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    let now = {
        let mut f = s.lock().unwrap();
        f.meanwhile.take_if(|(at, _)| *at == path)
    };
    if let Some((_, done)) = now {
        done.await;
    }
    let mut f = s.lock().unwrap();
    // ── Google ──
    if path == "/token" {
        let p = form_of(&body);
        f.token_clients.push((
            p.get("grant_type").cloned().unwrap_or_default(),
            p.get("client_id").cloned().unwrap_or_default(),
        ));
        return match (
            p.get("grant_type").map(String::as_str),
            p.get("code").map(String::as_str),
        ) {
            (Some("authorization_code"), Some("good")) if p.contains_key("code_verifier") => {
                Json(json!({ "access_token": "at-1", "expires_in": 3600,
                             "refresh_token": "rt-1", "scope": f.scopes }))
                .into_response()
            }
            (Some("authorization_code"), Some("down")) => {
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
            (Some("authorization_code"), _) => StatusCode::BAD_REQUEST.into_response(),
            (Some("refresh_token"), _) if !f.refresh_refused => {
                Json(json!({ "access_token": "at-2", "expires_in": 3600, "scope": f.scopes }))
                    .into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    if path == "/revoke" {
        f.revoked
            .push(form_of(&body).get("token").cloned().unwrap_or_default());
        return StatusCode::OK.into_response();
    }
    if let Some(rest) = path.strip_prefix("/calendar/v3") {
        if headers
            .get("authorization")
            .and_then(|h| h.to_str().ok())
            .is_none_or(|a| !a.starts_with("Bearer "))
        {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        if rest == "/calendars" && method == Method::POST {
            let id = format!("vti-cal-{}", f.google.len() + 1);
            f.google.insert(id.clone(), BTreeMap::new());
            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
            if let Some(d) = v["description"].as_str() {
                f.google_desc.insert(id.clone(), d.to_string());
            }
            if let Some(n) = v["summary"].as_str() {
                f.google_names.insert(id.clone(), n.to_string());
            }
            f.google_created += 1;
            return Json(json!({ "id": id })).into_response();
        }
        if rest == "/users/me/calendarList" {
            let items: Vec<Value> = f
                .google
                .keys()
                .map(|id| json!({ "id": id, "description": f.google_desc.get(id) }))
                .collect();
            return Json(json!({ "items": items })).into_response();
        }
        if rest == "/freeBusy" {
            f.freebusy_reads += 1;
            let start = crate::clock::parse(&format!(
                "{}T09:07:00Z",
                crate::clock::utc_layout(crate::clock::in_days(1), "%Y-%m-%d")
            ))
            .unwrap();
            return Json(json!({ "calendars": { "primary": { "busy": [
                { "start": crate::clock::rfc3339_offset(start), "end": crate::clock::rfc3339_offset(start + std::time::Duration::from_mins(50)) }
            ] } } }))
            .into_response();
        }
        let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
        // calendars/{cal}[/events[/{id}]]
        let cal = parts
            .get(1)
            .map(|c| urlencoding_decode(c))
            .unwrap_or_default();
        match (method.clone(), parts.as_slice()) {
            (Method::DELETE, ["calendars", _]) => {
                f.google.remove(&cal);
                f.calendars_deleted.push(cal);
                return StatusCode::NO_CONTENT.into_response();
            }
            (Method::PATCH, ["calendars", _]) => {
                if !f.google.contains_key(&cal) {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let v: Value = serde_json::from_slice(&body).unwrap();
                let name = v["summary"].as_str().unwrap_or_default().to_string();
                f.google_names.insert(cal.clone(), name.clone());
                f.google_renamed.push((cal, name));
                return Json(json!({})).into_response();
            }
            (Method::PUT, ["calendars", _, "events", id]) => {
                let Some(events) = f.google.get_mut(&cal) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                return if events.contains_key(*id) {
                    events.insert((*id).to_string(), serde_json::from_slice(&body).unwrap());
                    StatusCode::OK.into_response()
                } else {
                    StatusCode::NOT_FOUND.into_response()
                };
            }
            (Method::POST, ["calendars", _, "events"]) => {
                let Some(events) = f.google.get_mut(&cal) else {
                    return StatusCode::NOT_FOUND.into_response();
                };
                let v: Value = serde_json::from_slice(&body).unwrap();
                events.insert(v["id"].as_str().unwrap().to_string(), v);
                return StatusCode::OK.into_response();
            }
            (Method::DELETE, ["calendars", _, "events", id]) => {
                if let Some(events) = f.google.get_mut(&cal) {
                    events.remove(*id);
                }
                return StatusCode::NO_CONTENT.into_response();
            }
            _ => return StatusCode::NOT_FOUND.into_response(),
        }
    }
    // ── a published calendar ──
    if path == "/ics/cal.ics" {
        f.ics_reads += 1;
        if f.ics_gone {
            return StatusCode::NOT_FOUND.into_response();
        }
        return (
            [(axum::http::header::CONTENT_TYPE, "text/calendar")],
            f.ics_body.clone(),
        )
            .into_response();
    }
    if path == "/ics/moved.ics" {
        return (
            StatusCode::MOVED_PERMANENTLY,
            [(axum::http::header::LOCATION, "/ics/cal.ics")],
        )
            .into_response();
    }
    if path == "/ics/page.html" {
        return "<!doctype html><html>Sign in to see this calendar</html>".into_response();
    }
    // ── Microsoft ──
    if let Some(rest) = path.strip_prefix("/ms/") {
        if rest.ends_with("/oauth2/v2.0/devicecode") {
            f.ms_device_requests += 1;
            let p = form_of(&body);
            assert_eq!(
                p.get("scope").map(String::as_str),
                Some(provider::MICROSOFT_SCOPES),
                "the connector scopes alone (VTI-CAL-120)"
            );
            assert!(!p.contains_key("client_secret"), "a public client");
            if f.ms_device_refuse {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "invalid_client" })),
                )
                    .into_response();
            }
            return Json(json!({
                "device_code": "dc-secret-device-code",
                "user_code": "FJ3K8PLMN",
                "verification_uri": "https://microsoft.com/devicelogin",
                "expires_in": 900,
                "interval": 5,
                "message": "To sign in, use a web browser to open the page…",
            }))
            .into_response();
        }
        if !rest.ends_with("/oauth2/v2.0/token") {
            return StatusCode::NOT_FOUND.into_response();
        }
        let p = form_of(&body);
        if p.get("grant_type").map(String::as_str)
            == Some("urn:ietf:params:oauth:grant-type:device_code")
        {
            assert_eq!(
                p.get("device_code").map(String::as_str),
                Some("dc-secret-device-code")
            );
            f.ms_device_polls += 1;
            let error =
                |e: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response();
            return match f.ms_device_answers.pop_front().unwrap_or("pending") {
                "granted" => {
                    f.ms_next += 1;
                    let rt = format!("ms-rt-{}", f.ms_next);
                    Json(
                        json!({ "access_token": "ms-at", "expires_in": f.ms_expires_in,
                                 "refresh_token": rt, "scope": f.ms_scope }),
                    )
                    .into_response()
                }
                "slow_down" => error("slow_down"),
                "declined" => error("authorization_declined"),
                "expired" => error("expired_token"),
                _ => error("authorization_pending"),
            };
        }
        let next_rt = |f: &mut Fake| {
            f.ms_next += 1;
            format!("ms-rt-{}", f.ms_next)
        };
        return match p.get("grant_type").map(String::as_str) {
            Some("authorization_code")
                if p.get("code").map(String::as_str) == Some("good")
                    && p.contains_key("code_verifier") =>
            {
                let rt = next_rt(&mut f);
                Json(
                    json!({ "access_token": "ms-at", "expires_in": f.ms_expires_in,
                             "refresh_token": rt, "scope": f.ms_scope }),
                )
                .into_response()
            }
            Some("refresh_token") => {
                let presented = p.get("refresh_token").cloned().unwrap_or_default();
                f.ms_refreshes.push(presented);
                let rt = next_rt(&mut f);
                Json(
                    json!({ "access_token": "ms-at", "expires_in": f.ms_expires_in,
                             "refresh_token": rt, "scope": f.ms_scope }),
                )
                .into_response()
            }
            _ => StatusCode::BAD_REQUEST.into_response(),
        };
    }
    if let Some(rest) = path.strip_prefix("/graph/v1.0/me") {
        if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some("Bearer ms-at") {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let parts: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
        let day = crate::clock::utc_layout(crate::clock::in_days(1), "%Y-%m-%d");
        return match (method.as_str(), parts.as_slice()) {
            ("GET", ["calendars"]) => {
                // `$filter` on the marker's extended property (VTI-CAL-108): only the calendar
                // carrying it.
                let q = urlencoding_decode(uri.query().unwrap_or_default());
                let value: Vec<Value> = f
                    .ms_calendars
                    .iter()
                    .filter(|(id, _)| {
                        !q.contains("singleValueExtendedProperties")
                            || f.ms_markers
                                .get(*id)
                                .is_some_and(|m| q.contains(&format!("ep/value eq '{m}'")))
                    })
                    .map(|(id, name)| json!({ "id": id, "name": name }))
                    .collect();
                Json(json!({ "value": value })).into_response()
            }
            ("POST", ["calendars"]) => {
                let v: Value = serde_json::from_slice(&body).unwrap();
                f.ms_cal_next += 1;
                let id = format!("mscal-{}", f.ms_cal_next);
                f.ms_calendars
                    .insert(id.clone(), v["name"].as_str().unwrap().to_string());
                if let Some(m) = v
                    .pointer("/singleValueExtendedProperties/0/value")
                    .and_then(Value::as_str)
                {
                    assert_eq!(
                        v.pointer("/singleValueExtendedProperties/0/id")
                            .and_then(Value::as_str),
                        Some(provider::GRAPH_MARKER_PROPERTY)
                    );
                    f.ms_markers.insert(id.clone(), m.to_string());
                }
                Json(json!({ "id": id })).into_response()
            }
            ("PATCH", ["calendars", id]) => {
                let id = urlencoding_decode(id);
                if !f.ms_calendars.contains_key(&id) {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let v: Value = serde_json::from_slice(&body).unwrap();
                let name = v["name"].as_str().unwrap_or_default().to_string();
                f.ms_calendars.insert(id.clone(), name.clone());
                f.ms_renamed.push((id.clone(), name));
                Json(json!({ "id": id })).into_response()
            }
            ("DELETE", ["calendars", id]) => {
                let id = urlencoding_decode(id);
                f.ms_calendars.remove(&id);
                f.ms_events.retain(|_, (cal, _)| *cal != id);
                f.calendars_deleted.push(id);
                StatusCode::NO_CONTENT.into_response()
            }
            ("POST", ["calendars", cal, "events"]) => {
                let cal = urlencoding_decode(cal);
                if !f.ms_calendars.contains_key(&cal) {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let v: Value = serde_json::from_slice(&body).unwrap();
                let tx = v["transactionId"].as_str().unwrap_or_default().to_string();
                if let Some(id) = f.ms_tx.get(&tx).cloned() {
                    return (StatusCode::CREATED, Json(json!({ "id": id }))).into_response();
                }
                let id = format!("msevt-{}", f.ms_tx.len() + 1);
                f.ms_tx.insert(tx, id.clone());
                f.ms_events.insert(id.clone(), (cal, v));
                (StatusCode::CREATED, Json(json!({ "id": id }))).into_response()
            }
            ("PATCH", ["events", id]) => {
                let id = urlencoding_decode(id);
                match f.ms_events.get_mut(&id) {
                    Some((_, e)) => {
                        let v: Value = serde_json::from_slice(&body).unwrap();
                        for (k, val) in v.as_object().unwrap() {
                            e[k] = val.clone();
                        }
                        Json(json!({ "id": id })).into_response()
                    }
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }
            ("DELETE", ["events", id]) => {
                f.ms_events.remove(&urlencoding_decode(id));
                StatusCode::NO_CONTENT.into_response()
            }
            ("GET", ["calendars", id, "calendarView"]) => {
                f.freebusy_reads += 1;
                let id = urlencoding_decode(id);
                let value = if id == "work" {
                    json!([
                        { "start": { "dateTime": format!("{day}T09:07:00.0000000"), "timeZone": "UTC" },
                          "end": { "dateTime": format!("{day}T09:50:00.0000000"), "timeZone": "UTC" },
                          "showAs": "busy", "isCancelled": false },
                        { "start": { "dateTime": format!("{day}T13:00:00.0000000"), "timeZone": "UTC" },
                          "end": { "dateTime": format!("{day}T14:00:00.0000000"), "timeZone": "UTC" },
                          "showAs": "free", "isCancelled": false },
                    ])
                } else {
                    // The VTA's own calendar: never read (VTI-CAL-112).
                    json!([{ "start": { "dateTime": format!("{day}T16:00:00.0000000") },
                             "end": { "dateTime": format!("{day}T17:00:00.0000000") },
                             "showAs": "busy", "isCancelled": false }])
                };
                Json(json!({ "value": value })).into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        };
    }
    // ── CalDAV ──
    if let Some(rest) = path.strip_prefix("/dav") {
        use base64::Engine as _;
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("ada:{PASSWORD}"))
        );
        if headers.get("authorization").and_then(|h| h.to_str().ok()) != Some(expected.as_str()) {
            return StatusCode::UNAUTHORIZED.into_response();
        }
        let ms = |xml: String| (StatusCode::from_u16(207).unwrap(), xml).into_response();
        let text = String::from_utf8_lossy(&body).to_string();
        return match (method.as_str(), rest) {
            ("PROPFIND", "/") => ms(r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/dav/</d:href><d:propstat><d:prop><d:current-user-principal><d:href>/dav/principal/</d:href></d:current-user-principal></d:prop></d:propstat></d:response></d:multistatus>"#.into()),
            ("PROPFIND", "/principal/") => ms(r#"<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><d:href>/dav/principal/</d:href><d:propstat><d:prop><c:calendar-home-set><d:href>/dav/home/</d:href></c:calendar-home-set></d:prop></d:propstat></d:response></d:multistatus>"#.into()),
            ("PROPFIND", "/home/") => ms(format!(
                r#"<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><d:href>/dav/home/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response><d:response><d:href>/dav/home/work/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype></d:prop></d:propstat></d:response>{}</d:multistatus>"#,
                f.dav.keys().filter(|k| k.ends_with("/") && k.contains("vti-")).map(|k| format!(r#"<d:response><d:href>{k}</d:href><d:propstat><d:prop><d:resourcetype><d:collection/><c:calendar/></d:resourcetype></d:prop></d:propstat></d:response>"#)).collect::<String>()
            )),
            ("MKCALENDAR", p) => {
                f.dav.insert(format!("/dav{p}"), String::new());
                let name = text
                    .split("<d:displayname>")
                    .nth(1)
                    .and_then(|t| t.split("</d:displayname>").next())
                    .unwrap_or_default()
                    .to_string();
                f.dav_made.push((format!("/dav{p}"), name));
                if f.mkcalendar_lost {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                StatusCode::CREATED.into_response()
            }
            ("PUT", p) => {
                f.dav.insert(format!("/dav{p}"), text);
                StatusCode::CREATED.into_response()
            }
            ("PROPPATCH", p) => {
                let full = format!("/dav{p}");
                if !f.dav.contains_key(&full) {
                    return StatusCode::NOT_FOUND.into_response();
                }
                let name = text
                    .split("<d:displayname>")
                    .nth(1)
                    .and_then(|t| t.split("</d:displayname>").next())
                    .unwrap_or_default()
                    .to_string();
                f.dav_renamed.push((full, name));
                ms(r#"<d:multistatus xmlns:d="DAV:"/>"#.into())
            }
            ("DELETE", p) => {
                let full = format!("/dav{p}");
                f.dav.retain(|k, _| !k.starts_with(&full));
                f.calendars_deleted.push(full);
                StatusCode::NO_CONTENT.into_response()
            }
            ("REPORT", "/home/work/") if text.contains("free-busy-query") => {
                // No free/busy facility here: the VTA falls back to the events' times.
                StatusCode::FORBIDDEN.into_response()
            }
            ("REPORT", "/home/work/") => {
                f.freebusy_reads += 1;
                let day = crate::clock::utc_layout(crate::clock::in_days(1), "%Y%m%d");
                ms(format!(r#"<d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"><d:response><d:href>/dav/home/work/1.ics</d:href><d:propstat><d:prop><c:calendar-data>BEGIN:VCALENDAR
BEGIN:VEVENT
DTSTART:{day}T090000Z
DTEND:{day}T100000Z
SUMMARY:Board meeting
END:VEVENT
END:VCALENDAR
</c:calendar-data></d:prop></d:propstat></d:response></d:multistatus>"#))
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        };
    }
    StatusCode::NOT_FOUND.into_response()
}

use axum::Json;

fn urlencoding_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Start the fake providers and point every provider at them.
async fn start_fake() -> (Shared, String) {
    let mut ms_calendars = BTreeMap::new();
    ms_calendars.insert("work".to_string(), "Calendar".to_string());
    let shared: Shared = Arc::new(StdMutex::new(Fake {
        scopes: format!("{APP_CREATED} {FREEBUSY}"),
        ms_calendars,
        ms_scope: "https://graph.microsoft.com/Calendars.ReadWrite".into(),
        ms_expires_in: 3600,
        ..Fake::default()
    }));
    let app = axum::Router::new()
        .fallback(fake)
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    provider::set_test_endpoints(provider::Endpoints {
        google_auth: format!("{}/auth", https(&base)),
        google_token_endpoint: format!("{base}/token"),
        google_revoke: format!("{base}/revoke"),
        google_api: format!("{base}/calendar/v3"),
        microsoft_login: format!("{}/ms", https(&base)),
        microsoft_graph: format!("{base}/graph/v1.0"),
        allow_private: true,
    });
    (shared, base)
}

// ─── the VTA ─────────────────────────────────────────────────────────────

async fn state() -> (AppState, tempfile::TempDir) {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for (id, name) in [(CTX, "Alice"), (OTHER, "Bob")] {
        crate::contexts::create_context(&state.contexts_ks, id, name)
            .await
            .expect("create context");
    }
    // The configuring party holds standing in its context (VTI-CAL-100).
    let did = admin_claims_for_context(CTX).did;
    let mut entry = crate::acl::AclEntry::new(&did, crate::acl::Role::Admin, "t");
    entry.allowed_contexts = vec![CTX.to_string()];
    crate::acl::store_acl_entry(&state.acl_ks, &entry)
        .await
        .unwrap();
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.google =
            Some(vta_config::OAuthClientConfig::new("client-1", vec![REDIRECT.into()]).into());
    }
    (state, dir)
}

/// The fake's address as the schemas require it be named; the provider
/// reaches `https://127.0.0.1:…` over plain HTTP in a test build.
fn https(base: &str) -> String {
    base.replacen("http://", "https://", 1)
}

fn alice() -> crate::auth::AuthClaims {
    admin_claims_for_context(CTX)
}

fn task(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().unwrap();
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

/// An entry a sync of `CTX` would have left, starting `days` from now, `status` its
/// registration's.
async fn put_entry(state: &AppState, event_id: &str, title: &str, days: i64, status: &str) {
    put_entry_in(state, CTX, event_id, title, days, status).await;
}

/// An entry a sync of `ctx` would have left.
async fn put_entry_in(
    state: &AppState,
    ctx: &str,
    event_id: &str,
    title: &str,
    days: i64,
    status: &str,
) {
    let start = crate::clock::utc_layout(crate::clock::in_days(days), "%Y-%m-%dT%H:00:00");
    let e = Entry {
        context_id: ctx.into(),
        community: did_for_seed(51).0,
        identifier: "did:key:z6Mkalicemember".into(),
        event_id: event_id.into(),
        event: json!({
            "eventId": event_id, "title": title,
            "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT2H" },
            "status": "published", "sequence": 1,
        }),
        registration: json!({ "status": status }),
        read_at: crate::clock::now(),
        host_held: false,
        fired_sequence: 0,
        fired: Vec::new(),
    };
    cal::put_entry(&state.calendar_ks, &e).await.unwrap();
}

async fn create_google(state: &AppState, write: &str, busy: bool) -> (String, String) {
    let out = handle_create(
        state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
            json!({ "contextId": CTX, "provider": "google", "label": "Work",
                    "coverage": [{ "contextId": CTX, "write": write }],
                    "busy": { "enabled": busy }, "redirectUri": "http://127.0.0.1:53124/callback" }),
        ),
    )
    .await;
    let p = ok(&out);
    (
        p["connector"]["connectorId"].as_str().unwrap().to_string(),
        p["authorization"]["state"].as_str().unwrap().to_string(),
    )
}

async fn complete(state: &AppState, id: &str, st: &str, extra: Value) -> TrustTaskOutcome {
    complete_as(state, &alice(), id, st, extra).await
}

async fn complete_as(
    state: &AppState,
    who: &crate::auth::AuthClaims,
    id: &str,
    st: &str,
    extra: Value,
) -> TrustTaskOutcome {
    let mut p = json!({ "connectorId": id, "state": st });
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    handle_authorize_complete(
        state,
        who,
        task(uris::TASK_VTA_CALENDAR_CONNECTORS_AUTHORIZE_COMPLETE_0_1, p),
    )
    .await
}

async fn sealed_password(
    state: &AppState,
    endpoint: &str,
    username: &str,
    password: &str,
) -> String {
    // Sealed as `pnm calendar connectors` seals it, to a wrapping key the VTA issued.
    let key = state.wrapping_cache.generate().await;
    vta_sdk::sealed_transfer::seal_calendar_credential(
        &key.public_did,
        Some(&key.kem_key),
        Some(&key.ml_kem_1024_key),
        endpoint,
        username,
        password,
    )
    .await
    .unwrap()
}

fn caldav_create(endpoint: &str, sealed: &str) -> TrustTask<Value> {
    task(
        uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
        json!({ "contextId": CTX, "provider": "caldav", "label": "iCloud",
                "coverage": [{ "contextId": CTX, "write": "titles" }],
                "busy": { "enabled": true },
                "caldav": { "endpoint": endpoint, "username": "ada", "sealedPassword": sealed } }),
    )
}

// ─── the tests ───────────────────────────────────────────────────────────

/// VTI-CAL-101 – 104, 108, 109, 110, 113: a Google grant end to end; each mode written as
/// chosen; free/busy read back and counted where the principal said.
#[tokio::test]
async fn vti_cal_101_a_google_connector_grants_writes_and_reads_back() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    put_entry(
        &state,
        "evt_BBBBBBBBBBBBBBBB",
        "Declined thing",
        4,
        "declined",
    )
    .await;

    let (id, st) = create_google(&state, "busy", true).await;
    let shown = ok(&handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(shown["connector"]["state"], "authorizing");
    let text = shown.to_string();
    for never in ["rt-1", "verifier", "code_challenge"] {
        assert!(!text.contains(never), "{never} is never answered");
    }

    // A state not issued for it (VTI-CAL-101).
    let out = complete(&state, &id, &"A".repeat(43), json!({ "code": "good" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:stateMismatch"
    );

    // The grant.
    let active = ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    assert_eq!(active["connector"]["state"], "active");
    // A state is accepted once.
    let again = complete(&state, &id, &st, json!({ "code": "good" })).await;
    assert_eq!(
        code(&again),
        "vta/calendar/connectors/authorize/complete:notFound"
    );

    // Busy mode: times, no title (VTI-CAL-103, 104).
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let written = |fake: &Shared| -> Vec<Value> {
        fake.lock()
            .unwrap()
            .google
            .values()
            .flat_map(|e| e.values().cloned())
            .collect()
    };
    let w = written(&fake);
    assert_eq!(
        w.len(),
        1,
        "the declined registration is not written: {w:#?}"
    );
    assert!(
        w[0].get("summary").is_none(),
        "busy carries no title: {}",
        w[0]
    );
    assert!(w[0].get("attendees").is_none());
    let uid = w[0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        uid,
        conn::entry_uid(&id, &did_for_seed(51).0, "evt_AAAAAAAAAAAAAAAA")
    );
    assert_ne!(
        uid,
        conn::entry_uid("cconn_other", &did_for_seed(51).0, "evt_AAAAAAAAAAAAAAAA"),
        "not stable across connectors (VTI-CAL-109)"
    );

    // Free/busy read back counts in the connector's context (VTI-CAL-110, 113).
    let counted = conn::busy_counted(&state, CTX).await.unwrap();
    assert_eq!(counted.len(), 1);
    assert_eq!(
        crate::clock::utc_layout(counted[0].0, "%M"),
        "00",
        "widened to a quarter hour"
    );
    assert_eq!(crate::clock::utc_layout(counted[0].1, "%M"), "00");
    assert!(
        conn::busy_counted(&state, OTHER).await.unwrap().is_empty(),
        "nowhere else"
    );
    let hosting = crate::operations::poll_answering::hosting(&state, CTX)
        .await
        .unwrap();
    assert_eq!(
        hosting.len(),
        1,
        "a poll's answer counts it as going (VTI-CAL-064)"
    );

    // Titles, then off (VTI-CAL-109).
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "titles" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(written(&fake)[0]["summary"], "Soldering night");
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "off" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(written(&fake).is_empty(), "off removes what was written");

    // Reading turned off discards what was read (VTI-CAL-111).
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "busy": { "enabled": false } }),
        ),
    )
    .await);
    assert!(conn::busy_counted(&state, CTX).await.unwrap().is_empty());

    // Removed: the calendar deleted, the grant revoked, the connector forgotten (VTI-CAL-116).
    let removing = ok(&handle_remove(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(removing["connector"]["state"], "removing");
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let deleted = fake.lock().unwrap().calendars_deleted.clone();
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert_eq!(fake.lock().unwrap().revoked, vec!["rt-1".to_string()]);
    let gone = handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&gone), "vta/calendar/connectors/show:notFound");
    let gone = handle_remove(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&gone), "vta/calendar/connectors/remove:notFound");
}

/// VTI-CAL-101, 102, 105: every way a grant is refused.
#[tokio::test]
async fn vti_cal_101_a_grant_is_refused_as_declared() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;

    let out = complete(
        &state,
        "cconn_UNKNOWNUNKNOWNUNKNOWN",
        &"A".repeat(43),
        json!({ "code": "good" }),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:notFound"
    );

    let (id, st) = create_google(&state, "busy", false).await;
    let out = complete(
        &state,
        &id,
        &st,
        json!({ "providerError": "access_denied" }),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:authorizationDenied"
    );

    let (id, st) = create_google(&state, "busy", false).await;
    let out = complete(&state, &id, &st, json!({ "code": "down" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:providerUnreachable"
    );
    // Not accepted yet: the same state still stands.
    let out = complete(&state, &id, &st, json!({ "code": "refused" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:providerRefused"
    );

    let (id, st) = create_google(&state, "busy", false).await;
    fake.lock().unwrap().scopes = "https://www.googleapis.com/auth/userinfo.email".into();
    let out = complete(&state, &id, &st, json!({ "code": "good" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:scopeInsufficient"
    );
    fake.lock().unwrap().scopes = format!("{APP_CREATED} {FREEBUSY}");

    let (id, st) = create_google(&state, "busy", false).await;
    conn::CLOCK_OFFSET_MINUTES.store(11, std::sync::atomic::Ordering::SeqCst);
    let out = complete(&state, &id, &st, json!({ "code": "good" })).await;
    conn::CLOCK_OFFSET_MINUTES.store(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:authorizationExpired"
    );
}

/// VTI-CAL-100, 102, 107, 115: what `create` refuses.
#[tokio::test]
async fn vti_cal_100_create_refuses_as_declared() {
    let _g = SERIAL.lock().await;
    let (_fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let me = alice();
    let create = |p: Value| {
        handle_create(
            &state,
            &me,
            task(uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1, p),
        )
    };
    let base = json!({ "contextId": CTX, "provider": "google", "label": "L",
                       "coverage": [{ "contextId": CTX, "write": "busy" }] });
    let with = |k: &str, v: Value| {
        let mut p = base.clone();
        p[k] = v;
        p
    };

    // No client registered for Microsoft (owner's decision: each operator registers its own).
    let out = create(
        with("provider", json!("microsoft"))
            .as_object()
            .map(|o| {
                let mut p = Value::Object(o.clone());
                p["redirectUri"] = json!(REDIRECT);
                p
            })
            .unwrap(),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:providerUnavailable"
    );
    let out = create(base.clone()).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    let out = create(with("redirectUri", json!("https://evil.example/cb"))).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:redirectInvalid");
    let mut twice = with("redirectUri", json!(REDIRECT));
    twice["coverage"] =
        json!([{ "contextId": CTX, "write": "busy" }, { "contextId": CTX, "write": "off" }]);
    let out = create(twice).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:coverageInvalid");
    let mut elsewhere = with("redirectUri", json!(REDIRECT));
    elsewhere["coverage"] = json!([{ "contextId": OTHER, "write": "busy" }]);
    let out = create(elsewhere).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:coverageInvalid");

    // A party without standing learns nothing (VTI-CAL-100).
    let (id, _) = create_google(&state, "busy", false).await;
    let bob = admin_claims_for_context(OTHER);
    let out = handle_show(
        &state,
        &bob,
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/show:notFound");
    let listed = ok(&handle_list(
        &state,
        &bob,
        task(uris::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1, json!({})),
    )
    .await);
    assert_eq!(listed["connectors"], json!([]));

    // VTI-CAL-115.
    state.config.write().await.calendar.connectors.limit = 1;
    let out = create(with("redirectUri", json!(REDIRECT))).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:limitReached");
}

/// VTI-CAL-103, 106, 107, 110, 112: a CalDAV connector — the password only sealed, the
/// account confirmed, a calendar of its own, titles written, times alone read back from a
/// server with no free/busy facility.
#[tokio::test]
async fn vti_cal_106_a_caldav_connector_takes_its_password_sealed() {
    let _g = SERIAL.lock().await;
    let (fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    let endpoint = format!("{}/dav/", https(&base));
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;

    let out = handle_create(
        &state,
        &alice(),
        caldav_create(
            &endpoint,
            "-----BEGIN VTA SEALED BUNDLE-----\nnot a bundle\n-----END VTA SEALED BUNDLE-----",
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:secretInvalid");
    let wrong = sealed_password(&state, &endpoint, "ada", "wrong").await;
    let out = handle_create(&state, &alice(), caldav_create(&endpoint, &wrong)).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:credentialRejected"
    );
    let closed = "https://127.0.0.1:1/dav/";
    let sealed = sealed_password(&state, closed, "ada", PASSWORD).await;
    let out = handle_create(&state, &alice(), caldav_create(closed, &sealed)).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:providerUnreachable"
    );
    state.config.write().await.calendar.connectors.caldav_hosts = vec!["caldav.icloud.com".into()];
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let out = handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:endpointInvalid");
    state.config.write().await.calendar.connectors.caldav_hosts = Vec::new();

    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let created = ok(&handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await);
    let id = created["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(created["connector"]["state"], "active");
    assert!(created.get("authorization").is_none());
    let text = created.to_string();
    assert!(
        !text.contains(PASSWORD) && !text.contains("\"ada\""),
        "neither credential nor account is answered"
    );

    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let ics: Vec<String> = fake
        .lock()
        .unwrap()
        .dav
        .iter()
        .filter(|(k, _)| k.ends_with(".ics"))
        .map(|(_, v)| v.clone())
        .collect();
    assert_eq!(ics.len(), 1);
    assert!(ics[0].contains("SUMMARY:Soldering night"));
    assert!(!ics[0].contains("LOCATION") && !ics[0].contains("ATTENDEE"));
    let counted = conn::busy_counted(&state, CTX).await.unwrap();
    assert_eq!(
        counted.len(),
        1,
        "the work calendar's event, as times alone"
    );
    assert!(fake.lock().unwrap().freebusy_reads >= 1);

    // Update: a new password, sealed, confirmed before the old is replaced (update item 6).
    let me = alice();
    let update = |p: Value| {
        handle_update(
            &state,
            &me,
            task(uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1, p),
        )
    };
    let out = update(json!({ "connectorId": id, "caldavPassword": "-----BEGIN VTA SEALED BUNDLE-----\nnope, not one at all, nowhere near a sealed bundle here\n-----END VTA SEALED BUNDLE-----" })).await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:secretInvalid");
    let wrong = sealed_password(&state, &endpoint, "ada", "wrong").await;
    let out = update(json!({ "connectorId": id, "caldavPassword": wrong })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:credentialRejected"
    );
    let out =
        update(json!({ "connectorId": id, "reauthorize": { "redirectUri": REDIRECT } })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:parametersInvalid"
    );
    let fine = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    ok(&update(json!({ "connectorId": id, "caldavPassword": fine })).await);

    // Removed: its calendar deleted at the server.
    ok(&handle_remove(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    let out = update(json!({ "connectorId": id, "label": "x" })).await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:removing");
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(
        fake.lock().unwrap().dav.keys().all(|k| !k.contains("vti-")),
        "the VTA's calendar is gone"
    );
}

/// VTI-CAL-102, 108: `update` refusals, and a grant the provider stops honouring.
#[tokio::test]
async fn vti_cal_108_update_refuses_and_a_revoked_grant_stops_the_connector() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let me = alice();
    let update = |p: Value| {
        handle_update(
            &state,
            &me,
            task(uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1, p),
        )
    };

    let out = update(json!({ "connectorId": "cconn_UNKNOWNUNKNOWNUNKNOWN", "label": "x" })).await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:notFound");
    let (id, st) = create_google(&state, "busy", false).await;
    let out = update(json!({ "connectorId": id })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:parametersInvalid"
    );
    let out = update(
        json!({ "connectorId": id, "reauthorize": { "redirectUri": "https://evil.example/" } }),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:redirectInvalid");
    let out =
        update(json!({ "connectorId": id, "coverage": [{ "contextId": OTHER, "write": "busy" }] }))
            .await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:coverageInvalid");
    let out = update(json!({ "connectorId": id, "caldavPassword": "-----BEGIN VTA SEALED BUNDLE-----\nnot for an OAuth provider, a placeholder of length\n-----END VTA SEALED BUNDLE-----" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:parametersInvalid"
    );

    ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    // The provider no longer honours the grant (VTI-CAL-108).
    fake.lock().unwrap().refresh_refused = true;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let shown = ok(&handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    // The cached token still serves its hour; a restored VTA has no credential at all.
    assert!(matches!(
        shown["connector"]["state"].as_str(),
        Some("active")
    ));
    // A restore carries no credential (VTI-CAL-106): the connector asks for access again.
    vta_keys::imported::delete_secret(&state.external_secrets_ks, &format!("cconn:{id}"))
        .await
        .unwrap();
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_hours(2),
    )
    .await
    .unwrap();
    let shown = ok(&handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(shown["connector"]["state"], "reauthorizationRequired");
    assert_eq!(shown["connector"]["lastFault"]["code"], "grantRevoked");
    // Asking for a new grant answers a fresh authorization request.
    let again =
        ok(&update(json!({ "connectorId": id, "reauthorize": { "redirectUri": REDIRECT } })).await);
    assert!(
        again["authorization"]["url"]
            .as_str()
            .unwrap()
            .contains("code_challenge_method=S256")
    );
}

/// VTI-CAL-107: a CalDAV server that does not answer a new password is `providerUnreachable`.
#[tokio::test]
async fn vti_cal_107_an_unreachable_server_is_retryable() {
    let _g = SERIAL.lock().await;
    let (_fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    let endpoint = format!("{}/dav/", https(&base));
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let created = ok(&handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await);
    let id = created["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    // Let the pass the creation started finish first, so it cannot write the record back over
    // the change below.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    // The server moves out of reach.
    let mut rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    rec.caldav_endpoint = Some("https://127.0.0.1:1/dav/".into());
    conn::put(&state.calendar_ks, &rec).await.unwrap();
    let sealed = sealed_password(&state, "https://127.0.0.1:1/dav/", "ada", PASSWORD).await;
    let out = handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "caldavPassword": sealed }),
        ),
    )
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:providerUnreachable"
    );
}

// ─── several clients at one provider ─────────────────────────────────────

const EXTENSION_REDIRECT: &str = "https://abc.chromiumapp.org/connectors";

/// Two Google clients: a desktop one for `pnm`'s loopback redirect and a web one, with its
/// own secret, for a browser extension's redirect.
async fn with_two_google_clients(state: &AppState) {
    let desktop = vta_config::OAuthClientConfig::new("client-desk", vec![REDIRECT.into()]);
    let mut web = vta_config::OAuthClientConfig::new("client-web", vec![EXTENSION_REDIRECT.into()]);
    web.client_secret = Some("web-secret".into());
    let mut pc = vta_config::OAuthProviderConfig::default();
    pc.clients = vec![desktop, web];
    state.config.write().await.calendar.connectors.google = Some(pc);
}

async fn create_google_at(state: &AppState, redirect: &str) -> TrustTaskOutcome {
    handle_create(
        state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
            json!({ "contextId": CTX, "provider": "google", "label": "Work",
                    "coverage": [{ "contextId": CTX, "write": "busy" }],
                    "busy": { "enabled": true }, "redirectUri": redirect }),
        ),
    )
    .await
}

/// VTI-CAL-102: a provider may have several clients; a grant uses the one whose redirect
/// addresses admit the redirect named, and every later refresh uses the client the credential
/// was issued to — even when a reauthorization through another client is abandoned.
#[tokio::test]
async fn vti_cal_102_a_grant_uses_the_client_its_redirect_names() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    with_two_google_clients(&state).await;

    // A redirect no client registers.
    let out = create_google_at(&state, "https://evil.chromiumapp.org/connectors").await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:redirectInvalid");

    // The extension's redirect: the web client.
    let web = ok(&create_google_at(&state, EXTENSION_REDIRECT).await);
    let url = web["authorization"]["url"].as_str().unwrap();
    assert!(url.contains("client_id=client-web"), "{url}");
    let id = web["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    let st = web["authorization"]["state"].as_str().unwrap().to_string();
    ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);

    // A loopback redirect on any port: the desktop client.
    let desk = ok(&create_google_at(&state, "http://127.0.0.1:53124/callback").await);
    let url = desk["authorization"]["url"].as_str().unwrap();
    assert!(url.contains("client_id=client-desk"), "{url}");

    // A reauthorization begun through the desktop client and never finished leaves the
    // connector on the web client its credential was issued to.
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "reauthorize": { "redirectUri": REDIRECT } }),
        ),
    )
    .await);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    conn::forget_access(&id).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();

    let seen = fake.lock().unwrap().token_clients.clone();
    assert!(
        seen.contains(&("authorization_code".into(), "client-web".into())),
        "{seen:?}"
    );
    let refreshes: Vec<_> = seen
        .iter()
        .filter(|(g, _)| g == "refresh_token")
        .map(|(_, c)| c.as_str())
        .collect();
    assert!(!refreshes.is_empty(), "{seen:?}");
    assert!(
        refreshes.iter().all(|c| *c == "client-web"),
        "every refresh uses the client the credential was issued to: {seen:?}"
    );
}

/// The clients OpenVTC publishes, standing in for the shipped table (empty until registered).
const TEST_BUILTINS: vta_config::BuiltinClients = vta_config::BuiltinClients::new(
    &[vta_config::BuiltinClient::new("builtin-desk", &[REDIRECT])],
    &[],
);

/// VTI-CAL-102, 106, 107: with no client of the operator's, a provider is offered through the
/// built-in client the VTA ships; the connector records that client and every refresh uses it.
/// The operator turning built-ins off strands it (it needs connecting again through the
/// operator's client), and with neither, `create` is `providerUnavailable`.
#[tokio::test]
async fn vti_cal_107_a_built_in_client_is_offered_and_kept_until_turned_off() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.google = None;
        cfg.calendar.connectors.builtin = vta_config::BuiltinClients::NONE;
    }
    // Neither the operator's nor a built-in client.
    let out = create_google_at(&state, "http://127.0.0.1:53124/callback").await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:providerUnavailable"
    );

    // The built-in client: offered, chosen by its loopback redirect, recorded.
    state.config.write().await.calendar.connectors.builtin = TEST_BUILTINS;
    let made = ok(&create_google_at(&state, "http://127.0.0.1:53124/callback").await);
    let url = made["authorization"]["url"].as_str().unwrap();
    assert!(url.contains("client_id=builtin-desk"), "{url}");
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    let st = made["authorization"]["state"].as_str().unwrap().to_string();
    ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    let c = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    assert_eq!(c.client_id.as_deref(), Some("builtin-desk"));
    assert!(c.client_builtin);

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    conn::forget_access(&id).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let seen = fake.lock().unwrap().token_clients.clone();
    let refreshes: Vec<_> = seen
        .iter()
        .filter(|(g, _)| g == "refresh_token")
        .map(|(_, c)| c.as_str())
        .collect();
    assert!(!refreshes.is_empty(), "{seen:?}");
    assert!(refreshes.iter().all(|c| *c == "builtin-desk"), "{seen:?}");

    // Turned off: the connector's client is no longer offered, so nothing is refreshed with it.
    state
        .config
        .write()
        .await
        .calendar
        .connectors
        .builtin_clients = false;
    let before = fake.lock().unwrap().token_clients.len();
    conn::forget_access(&id).await;
    let _ = conn::settle_one(&state, &id, crate::clock::now()).await;
    assert_eq!(fake.lock().unwrap().token_clients.len(), before);
    let out = create_google_at(&state, "http://127.0.0.1:53124/callback").await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:providerUnavailable"
    );
}

// ─── Microsoft, and creation remote first ────────────────────────────────

async fn with_microsoft(state: &AppState) {
    let mut c = vta_config::OAuthClientConfig::new("ms-client", vec![REDIRECT.into()]);
    c.tenant = Some("contoso".into());
    state.config.write().await.calendar.connectors.microsoft = Some(c.into());
}

async fn create_microsoft(state: &AppState, write: &str) -> (String, String, String) {
    let out = handle_create(
        state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_1,
            json!({ "contextId": CTX, "provider": "microsoft", "label": "Outlook",
                    "coverage": [{ "contextId": CTX, "write": write }],
                    "busy": { "enabled": true },
                    "redirectUri": "http://127.0.0.1:53124/callback" }),
        ),
    )
    .await;
    let p = ok(&out);
    (
        p["connector"]["connectorId"].as_str().unwrap().to_string(),
        p["authorization"]["state"].as_str().unwrap().to_string(),
        p["authorization"]["url"].as_str().unwrap().to_string(),
    )
}

fn ms_events(fake: &Shared) -> Vec<Value> {
    fake.lock()
        .unwrap()
        .ms_events
        .values()
        .map(|(_, e)| e.clone())
        .collect()
}

/// VTI-CAL-101, 103 – 105, 108 – 110, 112, 116: a Microsoft connector end to end — the grant
/// at the tenant the operator named, the VTA's own calendar, each entry created once under its
/// transaction id and then changed in place, busy time read from every calendar but its own,
/// the rotated refresh token kept each time, and removal with no revocation to ask for.
#[tokio::test]
async fn vti_cal_105_a_microsoft_connector_grants_writes_and_reads_back() {
    let _g = SERIAL.lock().await;
    let (fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    with_microsoft(&state).await;
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;

    let (id, st, url) = create_microsoft(&state, "busy").await;
    assert!(
        url.starts_with(&format!(
            "{}/ms/contoso/oauth2/v2.0/authorize?",
            https(&base)
        )),
        "{url}"
    );
    assert!(url.contains("code_challenge_method=S256"));
    assert!(
        url.contains("scope=offline_access+Calendars.ReadWrite"),
        "the narrowest Graph offers, and nothing of mail or identity: {url}"
    );
    assert!(!url.contains("Mail") && !url.contains("User.Read"));

    // Scopes short of what the connector needs.
    fake.lock().unwrap().ms_scope = "https://graph.microsoft.com/User.Read".into();
    let out = complete(&state, &id, &st, json!({ "code": "good" })).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/authorize/complete:scopeInsufficient"
    );
    fake.lock().unwrap().ms_scope = "https://graph.microsoft.com/Calendars.ReadWrite".into();

    let (id, st, _) = create_microsoft(&state, "busy").await;
    // Every access token lapses at once, so every pass refreshes — and rotates.
    fake.lock().unwrap().ms_expires_in = 0;
    let active = ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    assert_eq!(active["connector"]["state"], "active");
    // Its calendar is made by the pass, before anything is written into it (VTI-CAL-128).
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let own: Vec<String> = fake
        .lock()
        .unwrap()
        .ms_calendars
        .iter()
        .filter(|(_, n)| n.starts_with("VTI "))
        .map(|(id, _)| id.clone())
        .collect();
    assert_eq!(own.len(), 1, "one calendar of its own");

    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let e = ms_events(&fake);
    assert_eq!(e.len(), 1, "{e:#?}");
    assert_eq!(e[0]["subject"], "", "busy carries no title");
    assert_eq!(e[0]["showAs"], "busy");
    assert_eq!(e[0]["isReminderOn"], false);
    assert!(e[0].get("attendees").is_none() && e[0].get("body").is_none());
    assert_eq!(
        e[0]["transactionId"],
        conn::entry_uid(&id, &did_for_seed(51).0, "evt_AAAAAAAAAAAAAAAA")
    );

    // Titles: the same event changed in place, never a second one (VTI-CAL-108, 109).
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "titles" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let e = ms_events(&fake);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0]["subject"], "Soldering night");

    // Busy time from the work calendar, never the VTA's own, free time not at all.
    let counted = conn::busy_counted(&state, CTX).await.unwrap();
    assert_eq!(counted.len(), 1, "{counted:?}");
    assert_eq!(crate::clock::utc_layout(counted[0].0, "%H:%M"), "09:00");
    assert_eq!(crate::clock::utc_layout(counted[0].1, "%H:%M"), "10:00");

    // Off removes what was written.
    ok(&handle_update(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_1,
            json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "off" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(ms_events(&fake).is_empty());

    // Each refresh presented the token the one before it answered (VTI-CAL-106).
    let seen = fake.lock().unwrap().ms_refreshes.clone();
    assert!(seen.len() >= 2, "{seen:?}");
    for (i, rt) in seen.iter().enumerate() {
        assert_eq!(
            rt,
            &format!("ms-rt-{}", i + 2),
            "rotated and kept: {seen:?}"
        );
    }

    // Removed: its calendar deleted; Microsoft has no revocation of one grant.
    ok(&handle_remove(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(
        fake.lock().unwrap().calendars_deleted.contains(&own[0]),
        "the VTA's calendar is gone"
    );
    assert!(fake.lock().unwrap().revoked.is_empty());
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_none());
}

/// VTI-CAL-103, 108: a Google calendar made by an attempt whose answer was lost is found by
/// its marker and used, never made twice.
#[tokio::test]
async fn vti_cal_108_a_google_calendar_is_found_again_not_made_twice() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let (id, st) = create_google(&state, "busy", false).await;
    {
        let mut f = fake.lock().unwrap();
        f.google.insert("made-before".into(), BTreeMap::new());
        f.google_desc
            .insert("made-before".into(), conn::context_marker(&id, CTX));
    }
    ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().google_created, 0, "none made");
    let rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    assert_eq!(rec.calendars.len(), 1);
    assert_eq!(rec.calendars[0].provider_id.as_deref(), Some("made-before"));
    assert_eq!(rec.calendars[0].state, conn::CalendarState::Active);
}

/// VTI-CAL-108: a CalDAV connector is recorded before its calendar is made, so a creation
/// that does not finish is undone — the calendar deleted at its fixed address, the record
/// forgotten — rather than leaving a calendar nothing knows of.
#[tokio::test]
async fn vti_cal_108_a_caldav_creation_that_does_not_finish_is_undone() {
    let _g = SERIAL.lock().await;
    let (fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    let endpoint = format!("{}/dav/", https(&base));

    // The server makes the calendar but its answer is lost.
    fake.lock().unwrap().mkcalendar_lost = true;
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let out = handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:providerUnreachable"
    );
    fake.lock().unwrap().mkcalendar_lost = false;
    // Nothing is answered of it meanwhile.
    let listed = ok(&handle_list(
        &state,
        &alice(),
        task(uris::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1, json!({})),
    )
    .await);
    assert_eq!(listed["connectors"], json!([]));
    for c in conn::all(&state.calendar_ks).await.unwrap() {
        conn::settle_one(&state, &c.connector_id, crate::clock::now())
            .await
            .unwrap();
    }
    assert!(conn::all(&state.calendar_ks).await.unwrap().is_empty());
    assert!(
        fake.lock().unwrap().dav.keys().all(|k| !k.contains("vti-")),
        "the calendar made is deleted: {:?}",
        fake.lock().unwrap().dav.keys().collect::<Vec<_>>()
    );

    // The process stops between making the calendar and marking the connector active.
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let created = ok(&handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await);
    let id = created["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    // Let the pass the creation started finish, so it cannot mark the record active again.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let mut rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    rec.provisioning = true;
    rec.state = conn::ConnectorState::Authorizing;
    conn::put(&state.calendar_ks, &rec).await.unwrap();
    // Within the time a creation takes it is left alone, and answered to no one.
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_some());
    let shown = handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&shown), "vta/calendar/connectors/show:notFound");
    // After it, undone.
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_mins(11),
    )
    .await
    .unwrap();
    let left = conn::get(&state.calendar_ks, &id).await.unwrap();
    assert!(left.is_none(), "{left:#?}");
    assert!(fake.lock().unwrap().dav.keys().all(|k| !k.contains("vti-")));
}

// ─── ways in (VTI-CAL-119 – 126) ─────────────────────────────────────────

/// A Microsoft client whose app allows public client flows, beside the redirect one.
async fn with_microsoft_device(state: &AppState) {
    let mut c = vta_config::OAuthClientConfig::new("ms-client", vec![REDIRECT.into()]);
    c.tenant = Some("contoso".into());
    state.config.write().await.calendar.connectors.microsoft = Some(c.with_device_code().into());
}

fn create_v2(p: Value) -> TrustTask<Value> {
    task(uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_2, p)
}

fn update_v2(p: Value) -> TrustTask<Value> {
    task(uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_2, p)
}

async fn show_v2(state: &AppState, id: &str) -> Value {
    ok(&handle_show_v2(
        state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2,
            json!({ "connectorId": id }),
        ),
    )
    .await)["connector"]
        .clone()
}

/// A Microsoft connector by a device code: its id and the answer.
async fn create_device(state: &AppState) -> (String, Value) {
    let p = ok(&handle_create_v2(
        state,
        &alice(),
        create_v2(
            json!({ "contextId": CTX, "provider": "microsoft", "label": "Outlook",
                          "coverage": [{ "contextId": CTX, "write": "busy" }],
                          "busy": { "enabled": true }, "flow": "deviceCode" }),
        ),
    )
    .await);
    (
        p["connector"]["connectorId"].as_str().unwrap().to_string(),
        p,
    )
}

/// The record as stored, as text.
async fn stored(state: &AppState, id: &str) -> String {
    serde_json::to_string(&conn::get(&state.calendar_ks, id).await.unwrap().unwrap()).unwrap()
}

/// VTI-CAL-119, 125: the ways in this VTA can complete, recommended first; never a client id
/// or secret; a context without standing is not found.
#[tokio::test]
async fn vti_cal_125_providers_list_answers_the_ways_in() {
    let _g = SERIAL.lock().await;
    let (_fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let list = |ctx: Option<&str>| {
        let state = state.clone();
        let p = ctx.map_or(json!({}), |c| json!({ "contextId": c }));
        async move {
            handle_providers_list(
                &state,
                &alice(),
                task(uris::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1, p),
            )
            .await
        }
    };
    let by = |v: &Value, p: &str| -> Value {
        v["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["provider"] == p)
            .cloned()
            .unwrap()
    };

    // Google only, by an authorization code: Microsoft not configured.
    let v = ok(&list(Some(CTX)).await);
    assert_eq!(v["connectorsHeld"], 0);
    assert_eq!(v["connectorLimit"], 8);
    let google = by(&v, "google");
    assert_eq!(google["available"], true);
    assert_eq!(
        google["flows"],
        json!([{ "flow": "authorizationCode", "redirectKinds": ["loopback"], "builtIn": false }]),
        "never a device code for Google (VTI-CAL-119)"
    );
    let ms = by(&v, "microsoft");
    assert_eq!(ms["available"], false);
    assert_eq!(ms["unavailableBecause"], "notConfigured");
    assert_eq!(by(&v, "caldav")["available"], true);
    let ics = by(&v, "icsBusy");
    assert_eq!(ics["available"], true);
    assert_eq!(ics["writes"], false);
    assert_eq!(ics["readsBusy"], true);

    // Microsoft with a public client: the device code recommended first.
    with_microsoft_device(&state).await;
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.caldav_hosts = vec!["CalDAV.iCloud.com".into()];
        let mut g = vta_config::OAuthClientConfig::new(
            "google-web",
            vec!["https://ext.chromiumapp.org/connectors".into()],
        );
        g.client_secret = Some("web-secret".into());
        cfg.calendar.connectors.google = Some(vta_config::OAuthProviderConfig::from(g));
    }
    let v = ok(&list(None).await);
    let ms = by(&v, "microsoft");
    let flows: Vec<&str> = ms["flows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["flow"].as_str().unwrap())
        .collect();
    assert_eq!(flows, ["deviceCode", "authorizationCode"]);
    assert_eq!(
        by(&v, "google")["flows"][0]["redirectKinds"],
        json!(["extension"])
    );
    assert_eq!(
        by(&v, "caldav")["caldavHosts"],
        json!(["caldav.icloud.com"])
    );
    let text = v.to_string();
    for never in ["ms-client", "google-web", "web-secret", "contoso"] {
        assert!(
            !text.contains(never),
            "{never} is never answered (VTI-CAL-125)"
        );
    }

    // The operator turned CalDAV and iCalendar addresses off.
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.caldav = false;
        cfg.calendar.connectors.ics_busy = false;
    }
    let v = ok(&list(None).await);
    for p in ["caldav", "icsBusy"] {
        assert_eq!(by(&v, p)["available"], false);
        assert_eq!(by(&v, p)["unavailableBecause"], "disabledByOperator");
    }

    // A context the caller has no standing in.
    assert_eq!(
        code(&list(Some(OTHER)).await),
        "vta/calendar/connectors/providers/list:notFound"
    );
}

/// VTI-CAL-119: a way in the VTA cannot complete is refused as `flowUnavailable`; a device
/// code takes no redirect.
#[tokio::test]
async fn vti_cal_119_a_way_in_that_cannot_be_completed_is_refused() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let create = |p: Value| {
        let state = state.clone();
        async move { handle_create_v2(&state, &alice(), create_v2(p)).await }
    };
    let base = json!({ "contextId": CTX, "label": "Cal",
                       "coverage": [{ "contextId": CTX, "write": "busy" }],
                       "busy": { "enabled": true } });
    let with = |extra: Value| {
        let mut p = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            p[k] = v.clone();
        }
        p
    };

    // Google admits no calendar scope by a device code.
    let out = create(with(json!({ "provider": "google", "flow": "deviceCode" }))).await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:flowUnavailable");

    // Microsoft without a client allowing public client flows.
    with_microsoft(&state).await;
    let out = create(with(
        json!({ "provider": "microsoft", "flow": "deviceCode" }),
    ))
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:flowUnavailable");
    assert_eq!(fake.lock().unwrap().ms_device_requests, 0);

    // A device code with a redirect, or no redirect for a code, or no coverage.
    with_microsoft_device(&state).await;
    let out = create(with(json!({ "provider": "microsoft", "flow": "deviceCode",
                                  "redirectUri": "http://127.0.0.1:5/cb" })))
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    let out = create(with(json!({ "provider": "microsoft" }))).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    let mut no_coverage = with(json!({ "provider": "microsoft", "flow": "deviceCode" }));
    no_coverage.as_object_mut().unwrap().remove("coverage");
    let out = create(no_coverage).await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/create:parametersInvalid"
    );

    // Microsoft refuses: the app does not allow public client flows after all.
    fake.lock().unwrap().ms_device_refuse = true;
    let out = create(with(
        json!({ "provider": "microsoft", "flow": "deviceCode" }),
    ))
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/create:flowUnavailable");
    assert!(
        conn::all(&state.calendar_ks).await.unwrap().is_empty(),
        "nothing recorded for an authorization the provider would not open"
    );
}

/// VTI-CAL-120 – 122, 126: the VTA opens a device authorization, answers the user code once,
/// keeps the device code sealed, polls no sooner than asked (slower after `slow_down`) and
/// takes the grant itself.
#[tokio::test]
async fn vti_cal_120_the_vta_takes_a_device_code_grant_itself() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    with_microsoft_device(&state).await;
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;

    let t0 = crate::clock::now();
    let (id, p) = create_device(&state).await;
    let d = &p["deviceAuthorization"];
    assert_eq!(d["userCode"], "FJ3K8PLMN");
    assert_eq!(d["verificationUri"], "https://microsoft.com/devicelogin");
    assert_eq!(d["checkAfterSeconds"], 5);
    assert!(p.get("authorization").is_none());
    assert_eq!(p["connector"]["state"], "awaitingUser");
    assert_eq!(p["connector"]["flow"], "deviceCode");

    // Never recorded, answered again or shown (VTI-CAL-121).
    let rec = stored(&state, &id).await;
    for never in ["FJ3K8PLMN", "dc-secret-device-code"] {
        assert!(!rec.contains(never), "{never} is not in the record");
        assert!(!show_v2(&state, &id).await.to_string().contains(never));
    }
    // 0.1 reads it as authorizing.
    let v1 = ok(&handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(v1["connector"]["state"], "authorizing");
    assert!(v1["connector"].get("flow").is_none());

    // Not before the interval.
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 0);
    // Pending, then slow down: the interval grows by five seconds.
    fake.lock()
        .unwrap()
        .ms_device_answers
        .extend(["pending", "slow_down", "granted"]);
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(6))
        .await
        .unwrap();
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(12))
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 2);
    let c = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    assert_eq!(c.device.as_ref().unwrap().interval_secs, 10);
    // Ten seconds, not five, after the slow-down.
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(18))
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 2);
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(23))
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 3);

    // Granted: active, the device code gone, writing begins.
    let shown = show_v2(&state, &id).await;
    assert_eq!(shown["state"], "active", "{shown:#}");
    assert_eq!(shown["flow"], "deviceCode");
    let c = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    assert!(c.device.is_none());
    assert_eq!(c.client_id.as_deref(), Some("ms-client"));
    assert!(
        state
            .external_secrets_ks
            .get_raw(format!("secret:cconn-device:{id}"))
            .await
            .unwrap()
            .is_none(),
        "the device code is erased once the grant is taken"
    );
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(ms_events(&fake).len(), 1, "written once granted");
    // Polling has stopped (VTI-CAL-122).
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_mins(2),
    )
    .await
    .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 3);
}

/// VTI-CAL-116, 122: removing a connector at `remove/0.2` closes its open device
/// authorization — the device code is erased and never polled again.
#[tokio::test]
async fn vti_cal_116_removing_closes_an_open_device_authorization() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    with_microsoft_device(&state).await;

    let t0 = crate::clock::now();
    let (id, p) = create_device(&state).await;
    assert_eq!(p["connector"]["state"], "awaitingUser");

    let removed = ok(&handle_remove_v2(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(removed["connector"]["state"], "removing");
    assert!(removed["connector"].get("deviceAuthorization").is_none());
    assert!(
        state
            .external_secrets_ks
            .get_raw(format!("secret:cconn-device:{id}"))
            .await
            .unwrap()
            .is_none(),
        "the device code is erased at once"
    );

    // The removal finishes, and the device code is never polled.
    fake.lock().unwrap().ms_device_answers.extend(["granted"]);
    conn::settle_one(&state, &id, t0 + std::time::Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().ms_device_polls, 0);
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_none());
}

/// VTI-CAL-122: a refused renewal leaves the earlier grant in use; a refused or lapsed first
/// grant needs a grant again, with the outcome's class.
#[tokio::test]
async fn vti_cal_122_a_refused_device_authorization_keeps_or_needs_a_grant() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    with_microsoft_device(&state).await;

    // A first grant that lapses.
    let t0 = crate::clock::now();
    let (lapsed, _) = create_device(&state).await;
    conn::settle_one(&state, &lapsed, t0 + std::time::Duration::from_mins(16))
        .await
        .unwrap();
    let shown = show_v2(&state, &lapsed).await;
    assert_eq!(shown["state"], "reauthorizationRequired");
    assert_eq!(shown["lastFault"]["code"], "authorizationExpired");

    // A first grant the principal declines.
    let (declined, _) = create_device(&state).await;
    fake.lock().unwrap().ms_device_answers.push_back("declined");
    conn::settle_one(
        &state,
        &declined,
        crate::clock::now() + std::time::Duration::from_secs(6),
    )
    .await
    .unwrap();
    let shown = show_v2(&state, &declined).await;
    assert_eq!(shown["state"], "reauthorizationRequired");
    assert_eq!(shown["lastFault"]["code"], "authorizationDenied");

    // An active connector renewing by a device code, declined: still active on its grant.
    let (id, st, _) = create_microsoft(&state, "busy").await;
    ok(&complete(&state, &id, &st, json!({ "code": "good" })).await);
    let renew = ok(&handle_update_v2(
        &state,
        &alice(),
        update_v2(json!({ "connectorId": id, "reauthorize": { "flow": "deviceCode" } })),
    )
    .await);
    assert_eq!(renew["connector"]["state"], "awaitingUser");
    assert_eq!(renew["deviceAuthorization"]["userCode"], "FJ3K8PLMN");
    fake.lock().unwrap().ms_device_answers.push_back("declined");
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_secs(6),
    )
    .await
    .unwrap();
    let shown = show_v2(&state, &id).await;
    assert_eq!(shown["state"], "active", "{shown:#}");
    assert_eq!(shown["lastFault"]["code"], "authorizationDenied");
    assert_eq!(shown["flow"], "authorizationCode");
    // 0.1 reads the new class as the nearest it has.
    let v1 = ok(&handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await);
    assert_eq!(v1["connector"]["lastFault"]["code"], "grantRevoked");
    // …and its grant still works.
    put_entry(
        &state,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_mins(1),
    )
    .await
    .unwrap();
    assert_eq!(ms_events(&fake).len(), 1);

    // A device code is never offered for Google, on update either.
    let (gid, _) = create_google(&state, "busy", false).await;
    let out = handle_update_v2(
        &state,
        &alice(),
        update_v2(json!({ "connectorId": gid, "reauthorize": { "flow": "deviceCode" } })),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:flowUnavailable");
}

/// A published calendar from tomorrow: a weekly series of three (the second moved by an
/// override), a free event and a cancelled one, each with what the VTA must not keep.
fn published_calendar() -> String {
    let day = crate::clock::utc_layout(crate::clock::in_days(1), "%Y%m%d");
    let next = crate::clock::utc_layout(crate::clock::in_days(8), "%Y%m%d");
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Example//EN\r\n\
         BEGIN:VEVENT\r\nUID:standup\r\nSUMMARY:Private standup\r\nLOCATION:Room 4\r\n\
         DTSTART:{day}T090000Z\r\nDTEND:{day}T093000Z\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:standup\r\nRECURRENCE-ID:{next}T090000Z\r\n\
         DTSTART:{next}T140000Z\r\nDTEND:{next}T143000Z\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:lunch\r\nDTSTART:{day}T120000Z\r\nDTEND:{day}T130000Z\r\nTRANSP:TRANSPARENT\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:gone\r\nDTSTART:{day}T150000Z\r\nDTEND:{day}T160000Z\r\nSTATUS:CANCELLED\r\nEND:VEVENT\r\n\
         END:VCALENDAR\r\n"
    )
}

async fn sealed_address(state: &AppState, address: &str) -> String {
    let key = state.wrapping_cache.generate().await;
    vta_sdk::sealed_transfer::seal_calendar_ics_address(&key.public_did, None, None, address)
        .await
        .unwrap()
}

/// VTI-CAL-123, 124, 126: busy time from a private iCalendar address — sealed, checked to be a
/// calendar, never answered or recorded, read for times alone, writing nothing.
#[tokio::test]
async fn vti_cal_123_busy_time_from_a_private_ics_address() {
    let _g = SERIAL.lock().await;
    let (fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    fake.lock().unwrap().ics_body = published_calendar();
    let address = format!("{base}/ics/cal.ics");
    let create = |p: Value| {
        let state = state.clone();
        async move { handle_create_v2(&state, &alice(), create_v2(p)).await }
    };
    let ics_create = |sealed: String| {
        json!({ "contextId": CTX, "provider": "icsBusy", "label": "Personal",
                "busy": { "enabled": true }, "ics": { "sealedAddress": sealed } })
    };

    // What an icsBusy connector does not take.
    let sealed = sealed_address(&state, &address).await;
    let mut p = ics_create(sealed.clone());
    p["coverage"] = json!([{ "contextId": CTX, "write": "busy" }]);
    assert_eq!(
        code(&create(p).await),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    let mut p = ics_create(sealed.clone());
    p["busy"] = json!({ "enabled": false });
    assert_eq!(
        code(&create(p).await),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    let mut p = ics_create(sealed.clone());
    p["flow"] = json!("deviceCode");
    assert_eq!(
        code(&create(p).await),
        "vta/calendar/connectors/create:parametersInvalid"
    );
    // Sealed as a password rather than an address; not HTTPS.
    let pw = sealed_password(&state, "https://caldav.example/", "ada", "x").await;
    assert_eq!(
        code(&create(ics_create(pw)).await),
        "vta/calendar/connectors/create:secretInvalid"
    );
    let ftp = sealed_address(&state, "ftp://calendar.example/cal.ics").await;
    assert_eq!(
        code(&create(ics_create(ftp)).await),
        "vta/calendar/connectors/create:endpointInvalid"
    );
    // An address answering a page, not a calendar.
    let page = sealed_address(&state, &format!("{base}/ics/page.html")).await;
    assert_eq!(
        code(&create(ics_create(page)).await),
        "vta/calendar/connectors/create:addressRejected"
    );
    // Turned off by the operator.
    state.config.write().await.calendar.connectors.ics_busy = false;
    assert_eq!(
        code(&create(ics_create(sealed.clone())).await),
        "vta/calendar/connectors/create:providerUnavailable"
    );
    state.config.write().await.calendar.connectors.ics_busy = true;

    // Created, through a redirect the provider answers with.
    let moved = sealed_address(&state, &format!("{base}/ics/moved.ics")).await;
    let made = ok(&create(ics_create(moved)).await);
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(made["connector"]["state"], "active");
    assert_eq!(made["connector"]["provider"], "icsBusy");
    assert_eq!(made["connector"]["coverage"], json!([]));
    assert!(made["connector"].get("flow").is_none());
    for text in [made.to_string(), stored(&state, &id).await] {
        assert!(
            !text.contains("/ics/"),
            "the address is never answered or recorded"
        );
    }

    // Read for times alone: the series (one moved), not the free or cancelled events.
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let counted = conn::busy_counted(&state, CTX).await.unwrap();
    let hours: Vec<String> = counted
        .iter()
        .map(|(s, _)| crate::clock::utc_layout(*s, "%H:%M"))
        .collect();
    assert_eq!(hours, ["09:00", "14:00", "09:00"], "{counted:?}");
    {
        let f = fake.lock().unwrap();
        assert!(
            f.google.is_empty() && f.ms_events.is_empty() && f.dav.is_empty(),
            "writes nothing"
        );
    }
    let read = state
        .calendar_ks
        .get_raw(format!("cconnb:{id}"))
        .await
        .unwrap()
        .unwrap();
    let read = String::from_utf8_lossy(&read).to_string();
    for never in ["standup", "Private", "Room 4"] {
        assert!(!read.contains(never), "only times are kept (VTI-CAL-124)");
    }

    // Not a 0.1 connector: 0.1 neither lists nor shows it.
    let v1 = ok(&handle_list(
        &state,
        &alice(),
        task(uris::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_1, json!({})),
    )
    .await);
    assert!(v1["connectors"].as_array().unwrap().is_empty());
    let v2 = ok(&handle_list_v2(
        &state,
        &alice(),
        task(uris::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_2, json!({})),
    )
    .await);
    assert_eq!(v2["connectors"].as_array().unwrap().len(), 1);
    let out = handle_show(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/show:notFound");

    // Update: what it does not take, and a replaced address.
    let up = |p: Value| {
        let state = state.clone();
        async move { handle_update_v2(&state, &alice(), update_v2(p)).await }
    };
    let out = up(json!({ "connectorId": id,
                         "coverage": [{ "contextId": CTX, "write": "busy" }] }))
    .await;
    assert_eq!(
        code(&out),
        "vta/calendar/connectors/update:parametersInvalid"
    );
    let page = sealed_address(&state, &format!("{base}/ics/page.html")).await;
    let out = up(json!({ "connectorId": id, "icsAddress": page })).await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:addressRejected");
    let ftp = sealed_address(&state, "ftp://calendar.example/cal.ics").await;
    let out = up(json!({ "connectorId": id, "icsAddress": ftp })).await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:endpointInvalid");

    // The address stops answering: a new one is needed.
    fake.lock().unwrap().ics_gone = true;
    conn::settle_one(
        &state,
        &id,
        crate::clock::now() + std::time::Duration::from_mins(61),
    )
    .await
    .unwrap();
    let shown = show_v2(&state, &id).await;
    assert_eq!(shown["state"], "reauthorizationRequired");
    assert_eq!(shown["lastFault"]["code"], "addressRejected");
    assert!(conn::busy_counted(&state, CTX).await.unwrap().is_empty());
    fake.lock().unwrap().ics_gone = false;
    let fresh = sealed_address(&state, &address).await;
    let replaced = ok(&up(json!({ "connectorId": id, "icsAddress": fresh })).await);
    assert_eq!(replaced["connector"]["state"], "active");
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(conn::busy_counted(&state, CTX).await.unwrap().len(), 3);

    // remove/0.1's connector cannot name `icsBusy`: there it is the same `notFound` as at
    // show/0.1, and nothing is removed.
    let at_v1 = handle_remove(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_1,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(code(&at_v1), "vta/calendar/connectors/remove:notFound");
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_some());

    // Removed through remove/0.2, answered in the 0.2 shape, with nothing left behind.
    let removed = handle_remove_v2(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_2,
            json!({ "connectorId": id }),
        ),
    )
    .await;
    assert_eq!(body(&removed)["payload"]["connector"]["state"], "removing");
    assert_eq!(
        body(&removed)["payload"]["connector"]["provider"],
        "icsBusy"
    );
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_none());
    assert!(
        state
            .external_secrets_ks
            .get_raw(format!("secret:cconn:{id}"))
            .await
            .unwrap()
            .is_none(),
        "the address is erased"
    );
}

// ─── 0.3: one connector, several contexts (VTI-CAL-127 – 132) ────────────

/// The configuring party, with standing in both contexts.
fn both() -> crate::auth::AuthClaims {
    crate::auth::AuthClaims {
        allowed_contexts: vec![CTX.to_string(), OTHER.to_string()],
        ..alice()
    }
}

/// Give the configuring party standing in `contexts` (VTI-CAL-100).
async fn standing_in(state: &AppState, contexts: &[&str]) {
    let mut entry = crate::acl::AclEntry::new(&alice().did, crate::acl::Role::Admin, "t");
    entry.allowed_contexts = contexts.iter().map(|c| (*c).to_string()).collect();
    crate::acl::store_acl_entry(&state.acl_ks, &entry)
        .await
        .unwrap();
}

fn v3(uri: &str, p: Value) -> TrustTask<Value> {
    task(uri, p)
}

/// The Google calendars the VTA made, by name, each with its events.
fn google_by_name(fake: &Shared) -> BTreeMap<String, (String, Vec<Value>)> {
    let f = fake.lock().unwrap();
    f.google
        .iter()
        .filter_map(|(id, events)| {
            f.google_names
                .get(id)
                .map(|n| (n.clone(), (id.clone(), events.values().cloned().collect())))
        })
        .collect()
}

async fn show_v3(state: &AppState, who: &crate::auth::AuthClaims, id: &str) -> TrustTaskOutcome {
    handle_show_v3(
        state,
        who,
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_3,
            json!({ "connectorId": id }),
        ),
    )
    .await
}

fn calendars_of(c: &Value) -> Vec<(String, String, String)> {
    c["calendars"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["contextId"].as_str().unwrap().to_string(),
                x["name"].as_str().unwrap().to_string(),
                x["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// A Google connector created at 0.3 for both contexts, granted: its id.
async fn create_shared_google(state: &AppState, coverage: Value) -> (String, Value) {
    let made = ok(&handle_create_v3(
        state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
            json!({ "contextId": CTX, "provider": "google", "label": "Google",
                    "coverage": coverage, "busy": { "enabled": false },
                    "redirectUri": "http://127.0.0.1:53124/callback" }),
        ),
    )
    .await);
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    let st = made["authorization"]["state"].as_str().unwrap().to_string();
    ok(&complete_as(state, &both(), &id, &st, json!({ "code": "good" })).await);
    // The pass the grant started, done before the test drives its own.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    (id, made)
}

/// VTI-CAL-127, 128, 130: one grant serves two contexts, each written only into a calendar of
/// its own, named as the principal chose or from the context; the provider's identifier for a
/// calendar is never answered; listed once across contexts, and not at all to a party without
/// standing in each.
#[tokio::test]
async fn vti_cal_127_one_grant_writes_each_context_into_its_own_calendar() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    put_entry_in(
        &state,
        CTX,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    put_entry_in(
        &state,
        OTHER,
        "evt_BBBBBBBBBBBBBBBB",
        "Board meeting",
        4,
        "going",
    )
    .await;

    let (id, made) = create_shared_google(
        &state,
        json!([{ "contextId": CTX, "write": "busy" },
               { "contextId": OTHER, "write": "titles", "calendarName": "Bob's events" }]),
    )
    .await;
    // Answered `creating` until the grant completes and the pass makes them (VTI-CAL-127).
    assert_eq!(
        calendars_of(&made["connector"]),
        vec![
            (CTX.into(), "VTI \u{2014} Alice".into(), "creating".into()),
            (OTHER.into(), "Bob's events".into(), "creating".into()),
        ]
    );
    assert_eq!(
        made["connector"]["coverage"][1]["calendarName"],
        "Bob's events"
    );

    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let cals = google_by_name(&fake);
    assert_eq!(cals.len(), 2, "{cals:#?}");
    let (alice_cal, alice_events) = &cals["VTI \u{2014} Alice"];
    let (bob_cal, bob_events) = &cals["Bob's events"];
    assert_eq!(alice_events.len(), 1, "{alice_events:#?}");
    assert!(alice_events[0].get("summary").is_none(), "busy in Alice's");
    assert_eq!(bob_events.len(), 1, "{bob_events:#?}");
    assert_eq!(bob_events[0]["summary"], "Board meeting", "titles in Bob's");
    // Each found again by a marker of the connector and the context alone (VTI-CAL-104, 108).
    let desc = fake.lock().unwrap().google_desc.clone();
    assert_eq!(desc[alice_cal], conn::context_marker(&id, CTX));
    assert_eq!(desc[bob_cal], conn::context_marker(&id, OTHER));

    let shown = ok(&show_v3(&state, &both(), &id).await);
    assert_eq!(
        calendars_of(&shown["connector"]),
        vec![
            (CTX.into(), "VTI \u{2014} Alice".into(), "active".into()),
            (OTHER.into(), "Bob's events".into(), "active".into()),
        ]
    );
    let text = shown.to_string();
    for never in [alice_cal.as_str(), bob_cal.as_str(), "vti-cal-"] {
        assert!(!text.contains(never), "{never}: never the provider's id");
    }
    // 0.2 answers neither calendars nor names: its shape has neither.
    let v2 = ok(&handle_show_v2(
        &state,
        &both(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_SHOW_0_2,
            json!({ "connectorId": id }),
        ),
    )
    .await)["connector"]
        .clone();
    assert!(v2.get("calendars").is_none());
    assert!(v2["coverage"][1].get("calendarName").is_none());

    // Listed once, however many contexts it serves (VTI-CAL-130).
    let list = |who: crate::auth::AuthClaims, p: Value| {
        let state = state.clone();
        async move {
            ok(&handle_list_v3(
                &state,
                &who,
                v3(uris::TASK_VTA_CALENDAR_CONNECTORS_LIST_0_3, p),
            )
            .await)
        }
    };
    assert_eq!(
        list(both(), json!({})).await["connectors"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        list(both(), json!({ "contextId": OTHER })).await["connectors"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "0.3 lists a connector serving the context, wherever it is homed"
    );
    // Standing in one of its contexts is not enough to learn anything of it.
    assert_eq!(list(alice(), json!({})).await["connectors"], json!([]));
    assert_eq!(
        code(&show_v3(&state, &alice(), &id).await),
        "vta/calendar/connectors/show:notFound"
    );
}

/// VTI-CAL-127 – 129: a context added gets its calendar before anything is written into it;
/// one dropped stops being written at once, is answered `removing`, and has its calendar and
/// what was written there deleted; a changed `calendarName` is renamed at the provider; adding
/// a context without standing is `permissionDenied` at 0.3 and `coverageInvalid` before it.
#[tokio::test]
async fn vti_cal_128_a_context_added_dropped_or_renamed() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    put_entry_in(
        &state,
        CTX,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    put_entry_in(
        &state,
        OTHER,
        "evt_BBBBBBBBBBBBBBBB",
        "Board meeting",
        4,
        "going",
    )
    .await;
    let (id, _) =
        create_shared_google(&state, json!([{ "contextId": CTX, "write": "busy" }])).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(google_by_name(&fake).len(), 1);

    let update = |who: crate::auth::AuthClaims, p: Value| {
        let state = state.clone();
        async move {
            handle_update_v3(
                &state,
                &who,
                v3(uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3, p),
            )
            .await
        }
    };

    // Without standing in the context added.
    let out = update(
        alice(),
        json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "busy" },
                                                { "contextId": OTHER, "write": "busy" }] }),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");
    let out = handle_update_v2(
        &state,
        &alice(),
        update_v2(
            json!({ "connectorId": id, "coverage": [{ "contextId": OTHER, "write": "busy" }] }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/calendar/connectors/update:coverageInvalid");

    // Added: `creating` in this answer, made before it is written into.
    let added = ok(&update(
        both(),
        json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "busy" },
                                                { "contextId": OTHER, "write": "titles" }] }),
    )
    .await);
    assert_eq!(
        calendars_of(&added["connector"])[1],
        (OTHER.into(), "VTI \u{2014} Bob".into(), "creating".into())
    );
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let cals = google_by_name(&fake);
    assert_eq!(cals["VTI \u{2014} Bob"].1.len(), 1);
    assert_eq!(cals["VTI \u{2014} Alice"].1.len(), 1);

    // Renamed at the provider (VTI-CAL-127).
    ok(&update(
        both(),
        json!({ "connectorId": id, "coverage": [
            { "contextId": CTX, "write": "busy" },
            { "contextId": OTHER, "write": "titles", "calendarName": "Board (VTI)" }] }),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let bob_cal = cals["VTI \u{2014} Bob"].0.clone();
    assert_eq!(
        fake.lock().unwrap().google_renamed,
        vec![(bob_cal.clone(), "Board (VTI)".to_string())]
    );

    // Dropped: `removing` in this very answer, then gone with what was written into it.
    let dropped = ok(&update(
        both(),
        json!({ "connectorId": id, "coverage": [{ "contextId": CTX, "write": "busy" }] }),
    )
    .await);
    assert_eq!(
        calendars_of(&dropped["connector"])[1],
        (OTHER.into(), "Board (VTI)".into(), "removing".into())
    );
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert!(fake.lock().unwrap().calendars_deleted.contains(&bob_cal));
    let shown = ok(&show_v3(&state, &both(), &id).await);
    assert_eq!(
        calendars_of(&shown["connector"]),
        vec![(CTX.into(), "VTI \u{2014} Alice".into(), "active".into())]
    );
    assert!(
        state
            .calendar_ks
            .prefix_keys(format!("cconnc:{id}\0{OTHER}\0"))
            .await
            .unwrap()
            .is_empty(),
        "nothing kept of what was written there"
    );
    assert_eq!(google_by_name(&fake)["VTI \u{2014} Alice"].1.len(), 1);
}

/// VTI-CAL-129: the configuring party losing standing in a context stops the connector writing
/// it, deletes its calendar, and stops its busy time counting there at once.
#[tokio::test]
async fn vti_cal_129_standing_lost_stops_a_context() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    put_entry_in(
        &state,
        OTHER,
        "evt_BBBBBBBBBBBBBBBB",
        "Board meeting",
        4,
        "going",
    )
    .await;
    let made = ok(&handle_create_v3(
        &state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
            json!({ "contextId": CTX, "provider": "google", "label": "Google",
                    "coverage": [{ "contextId": CTX, "write": "busy" },
                                 { "contextId": OTHER, "write": "busy" }],
                    "busy": { "enabled": true, "contextIds": [CTX, OTHER] },
                    "redirectUri": "http://127.0.0.1:53124/callback" }),
        ),
    )
    .await);
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    let st = made["authorization"]["state"].as_str().unwrap().to_string();
    ok(&complete_as(&state, &both(), &id, &st, json!({ "code": "good" })).await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(google_by_name(&fake).len(), 2);
    assert_eq!(conn::busy_counted(&state, OTHER).await.unwrap().len(), 1);

    standing_in(&state, &[CTX]).await;
    assert!(
        conn::busy_counted(&state, OTHER).await.unwrap().is_empty(),
        "busy time stops counting at once"
    );
    assert_eq!(conn::busy_counted(&state, CTX).await.unwrap().len(), 1);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let left = google_by_name(&fake);
    assert_eq!(left.len(), 1, "{left:#?}");
    assert!(left.contains_key("VTI \u{2014} Alice"));
}

/// VTI-CAL-129: removing a connector deletes every context's calendar, one still `removing`
/// included; with `keepCalendar`, none.
#[tokio::test]
async fn vti_cal_129_remove_deletes_every_calendar_unless_kept() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    let coverage = json!([{ "contextId": CTX, "write": "busy" },
                          { "contextId": OTHER, "write": "busy" }]);
    let remove = |id: String, keep: bool| {
        let state = state.clone();
        async move {
            ok(&handle_remove_v3(
                &state,
                &both(),
                v3(
                    uris::TASK_VTA_CALENDAR_CONNECTORS_REMOVE_0_3,
                    json!({ "connectorId": id, "keepCalendar": keep }),
                ),
            )
            .await)
        }
    };

    let (id, _) = create_shared_google(&state, coverage.clone()).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    // One context dropped, its calendar not yet deleted (no pass has run since).
    let mut rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    rec.coverage.retain(|v| v.context_id == CTX);
    for x in &mut rec.calendars {
        if x.context_id == OTHER {
            x.state = conn::CalendarState::Removing;
        }
    }
    conn::put(&state.calendar_ks, &rec).await.unwrap();
    let removing = remove(id.clone(), false).await;
    assert_eq!(removing["connector"]["state"], "removing");
    assert_eq!(
        calendars_of(&removing["connector"])[1],
        (OTHER.into(), "VTI \u{2014} Bob".into(), "removing".into())
    );
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().calendars_deleted.len(), 2);
    assert!(google_by_name(&fake).is_empty());
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_none());

    let (id, _) = create_shared_google(&state, coverage).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    remove(id.clone(), true).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    assert_eq!(fake.lock().unwrap().calendars_deleted.len(), 2, "kept");
    assert_eq!(google_by_name(&fake).len(), 2);
    assert!(conn::get(&state.calendar_ks, &id).await.unwrap().is_none());
}

/// VTI-CAL-127: a connector made before calendars were kept per context — one calendar, its
/// rows under the old prefix — has that calendar adopted as its home context's (renamed to its
/// context's name, nothing written twice) and a calendar made for each other context written.
#[tokio::test]
async fn vti_cal_127_a_single_calendar_connector_is_migrated() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    put_entry_in(
        &state,
        CTX,
        "evt_AAAAAAAAAAAAAAAA",
        "Soldering night",
        3,
        "going",
    )
    .await;
    put_entry_in(
        &state,
        OTHER,
        "evt_BBBBBBBBBBBBBBBB",
        "Board meeting",
        4,
        "going",
    )
    .await;
    let (id, _) =
        create_shared_google(&state, json!([{ "contextId": CTX, "write": "busy" }])).await;
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let ks = &state.calendar_ks;

    // As the earlier release left it: one calendar, its rows under `cconnw:`, coverage of two
    // contexts written into it.
    let mut rec = conn::get(ks, &id).await.unwrap().unwrap();
    let legacy = rec.calendars[0].provider_id.clone().unwrap();
    rec.calendar = Some(legacy.clone());
    rec.calendars.clear();
    rec.coverage.push(conn::Coverage {
        context_id: OTHER.into(),
        write: conn::Mode::Titles,
        communities: Vec::new(),
        calendar_name: None,
    });
    conn::put(ks, &rec).await.unwrap();
    let new_prefix = format!("cconnc:{id}\0{CTX}\0");
    for (k, v) in ks.prefix_iter_raw(new_prefix.clone()).await.unwrap() {
        let uid = String::from_utf8(k.clone()).unwrap()[new_prefix.len()..].to_string();
        ks.insert_raw(format!("cconnw:{id}\0{uid}"), v)
            .await
            .unwrap();
        ks.remove(k).await.unwrap();
    }
    fake.lock()
        .unwrap()
        .google_names
        .insert(legacy.clone(), "VTI".into());
    let created_before = fake.lock().unwrap().google_created;
    let events_before = fake.lock().unwrap().google[&legacy].len();
    assert_eq!(events_before, 1);

    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let rec = conn::get(ks, &id).await.unwrap().unwrap();
    assert!(rec.calendar.is_none(), "adopted");
    let home = rec.calendars.iter().find(|x| x.context_id == CTX).unwrap();
    assert_eq!(home.provider_id.as_deref(), Some(legacy.as_str()));
    assert_eq!(home.state, conn::CalendarState::Active);
    assert_eq!(
        fake.lock().unwrap().google_renamed,
        vec![(legacy.clone(), "VTI \u{2014} Alice".to_string())]
    );
    assert_eq!(
        fake.lock().unwrap().google_created,
        created_before + 1,
        "one more, for the other context"
    );
    let cals = google_by_name(&fake);
    assert_eq!(
        cals["VTI \u{2014} Alice"].1.len(),
        1,
        "nothing written twice"
    );
    assert_eq!(cals["VTI \u{2014} Bob"].1.len(), 1);
    assert!(
        ks.prefix_keys(format!("cconnw:{id}\0"))
            .await
            .unwrap()
            .is_empty(),
        "the old rows moved"
    );
}

/// VTI-CAL-108, 127: at Microsoft a context's calendar carries its marker in an extended
/// property — named as the principal chose — and is found again by it, never made twice;
/// a name changed is renamed there.
#[tokio::test]
async fn vti_cal_127_a_microsoft_calendar_per_context_found_again() {
    let _g = SERIAL.lock().await;
    let (fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    with_microsoft(&state).await;
    let made = ok(&handle_create_v3(
        &state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
            json!({ "contextId": CTX, "provider": "microsoft", "label": "Outlook",
                    "coverage": [{ "contextId": CTX, "write": "busy" },
                                 { "contextId": OTHER, "write": "busy", "calendarName": "Bob & co" }],
                    "busy": { "enabled": false },
                    "redirectUri": "http://127.0.0.1:53124/callback" }),
        ),
    )
    .await);
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    let st = made["authorization"]["state"].as_str().unwrap().to_string();
    // An attempt whose answer was lost already made Bob's.
    {
        let mut f = fake.lock().unwrap();
        f.ms_calendars
            .insert("mscal-lost".into(), "Bob & co".into());
        f.ms_markers
            .insert("mscal-lost".into(), conn::context_marker(&id, OTHER));
    }
    ok(&complete_as(&state, &both(), &id, &st, json!({ "code": "good" })).await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let names: Vec<String> = fake
        .lock()
        .unwrap()
        .ms_calendars
        .values()
        .cloned()
        .collect();
    assert_eq!(
        names.iter().filter(|n| n.as_str() == "Bob & co").count(),
        1,
        "found again, not made twice: {names:?}"
    );
    assert!(names.iter().any(|n| n.as_str() == "VTI \u{2014} Alice"));
    let rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    let bob = rec
        .calendars
        .iter()
        .find(|x| x.context_id == OTHER)
        .unwrap();
    assert_eq!(bob.provider_id.as_deref(), Some("mscal-lost"));

    ok(&handle_update_v3(
        &state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3,
            json!({ "connectorId": id, "coverage": [
                { "contextId": CTX, "write": "busy", "calendarName": "Alice <VTI>" },
                { "contextId": OTHER, "write": "busy", "calendarName": "Bob & co" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let renamed = fake.lock().unwrap().ms_renamed.clone();
    assert_eq!(renamed.len(), 1, "{renamed:?}");
    assert_eq!(renamed[0].1, "Alice <VTI>");
}

/// VTI-CAL-127, 108: a CalDAV connector makes a calendar per written context at an address
/// fixed by the connector and the context — named by the principal, escaped — recorded before
/// it is made; a context added later is made by the pass.
#[tokio::test]
async fn vti_cal_127_a_caldav_calendar_per_context() {
    let _g = SERIAL.lock().await;
    let (fake, base) = start_fake().await;
    let (state, _dir) = state().await;
    standing_in(&state, &[CTX, OTHER]).await;
    put_entry_in(
        &state,
        OTHER,
        "evt_BBBBBBBBBBBBBBBB",
        "Board meeting",
        4,
        "going",
    )
    .await;
    let endpoint = format!("{}/dav/", https(&base));
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let made = ok(&handle_create_v3(
        &state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_CREATE_0_3,
            json!({ "contextId": CTX, "provider": "caldav", "label": "iCloud",
                    "coverage": [{ "contextId": CTX, "write": "busy", "calendarName": "A & B" }],
                    "busy": { "enabled": false },
                    "caldav": { "endpoint": endpoint, "username": "ada", "sealedPassword": sealed } }),
        ),
    )
    .await);
    let id = made["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(made["connector"]["state"], "active");
    assert_eq!(
        calendars_of(&made["connector"]),
        vec![(CTX.into(), "A & B".into(), "active".into())]
    );
    let made_dav = fake.lock().unwrap().dav_made.clone();
    assert_eq!(made_dav.len(), 1);
    assert_eq!(made_dav[0].1, "A &amp; B", "escaped in the XML");
    let slug_tail = id.trim_start_matches("cconn_").to_ascii_lowercase();
    assert!(
        made_dav[0].0.contains(&format!("vti-{slug_tail}-")),
        "{made_dav:?}"
    );

    ok(&handle_update_v3(
        &state,
        &both(),
        v3(
            uris::TASK_VTA_CALENDAR_CONNECTORS_UPDATE_0_3,
            json!({ "connectorId": id, "coverage": [
                { "contextId": CTX, "write": "busy", "calendarName": "A & B" },
                { "contextId": OTHER, "write": "titles" }] }),
        ),
    )
    .await);
    conn::settle_one(&state, &id, crate::clock::now())
        .await
        .unwrap();
    let f = fake.lock().unwrap();
    assert_eq!(f.dav_made.len(), 2);
    let bob_cal = f.dav_made[1].0.clone();
    assert_ne!(bob_cal, f.dav_made[0].0, "an address of its own");
    assert_eq!(f.dav_made[1].1, "VTI \u{2014} Bob");
    assert!(
        f.dav
            .iter()
            .any(|(k, v)| k.starts_with(&bob_cal) && v.contains("SUMMARY:Board meeting")),
        "Bob's entry in Bob's calendar"
    );
    assert!(
        !f.dav
            .iter()
            .any(|(k, _)| k.starts_with(&f.dav_made[0].0) && k.ends_with(".ics")),
        "nothing of Bob's in Alice's"
    );
}

/// A Microsoft client the software ships, standing in for the shipped table.
const TEST_MS_BUILTINS: vta_config::BuiltinClients = vta_config::BuiltinClients::new(
    &[],
    &[vta_config::BuiltinClient::new("builtin-ms", &[REDIRECT])],
);

/// VTI-CAL-132: for what is not offered, the precise reason — computed from the operator's
/// configuration and the built-in table, and nothing more of either.
#[tokio::test]
async fn vti_cal_132_providers_list_answers_why_not() {
    let _g = SERIAL.lock().await;
    let (_fake, _) = start_fake().await;
    let (state, _dir) = state().await;
    let list = || {
        let state = state.clone();
        async move {
            ok(&handle_providers_list_v2(
                &state,
                &alice(),
                task(
                    uris::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_2,
                    json!({}),
                ),
            )
            .await)
        }
    };
    let by = |v: &Value, p: &str| -> Value {
        v["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["provider"] == p)
            .cloned()
            .unwrap()
    };

    // Google by a loopback client only; Microsoft with no client at all, none shipped.
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.builtin = vta_config::BuiltinClients::NONE;
    }
    let v = list().await;
    let google = by(&v, "google");
    assert_eq!(google["available"], true);
    assert!(google.get("reason").is_none());
    assert_eq!(
        google["notOffered"],
        json!([{ "flow": "authorizationCode", "redirectKind": "extension",
                 "reason": "redirectNotRegistered" },
               { "flow": "deviceCode", "reason": "deviceCodeUnsupported" }])
    );
    let ms = by(&v, "microsoft");
    assert_eq!(ms["available"], false);
    assert_eq!(ms["reason"], "noClient");
    assert_eq!(ms["unavailableBecause"], "notConfigured");

    // Built-ins shipped, but the operator turned them off and configured none.
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.builtin = TEST_MS_BUILTINS;
        cfg.calendar.connectors.builtin_clients = false;
    }
    let ms = by(&list().await, "microsoft");
    assert_eq!(ms["reason"], "builtinOff");
    assert_eq!(ms["unavailableBecause"], "builtinOff");
    // 0.1 keeps its own vocabulary.
    let v1 = ok(&handle_providers_list(
        &state,
        &alice(),
        task(
            uris::TASK_VTA_CALENDAR_CONNECTORS_PROVIDERS_LIST_0_1,
            json!({}),
        ),
    )
    .await);
    assert_eq!(by(&v1, "microsoft")["unavailableBecause"], "notConfigured");
    assert!(by(&v1, "microsoft").get("reason").is_none());
    assert!(by(&v1, "google").get("notOffered").is_none());

    // Microsoft by an extension redirect, no device code enabled.
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.microsoft = Some(
            vta_config::OAuthClientConfig::new(
                "ms-web",
                vec!["https://abcdefghijklmnop.chromiumapp.org/connectors".into()],
            )
            .into(),
        );
    }
    let ms = by(&list().await, "microsoft");
    assert_eq!(ms["available"], true);
    assert_eq!(
        ms["notOffered"],
        json!([{ "flow": "authorizationCode", "redirectKind": "loopback",
                 "reason": "redirectNotRegistered" },
               { "flow": "deviceCode", "reason": "deviceCodeDisabled" }])
    );

    // The operator turned CalDAV and iCalendar addresses off.
    {
        let mut cfg = state.config.write().await;
        cfg.calendar.connectors.caldav = false;
        cfg.calendar.connectors.ics_busy = false;
    }
    let v = list().await;
    for p in ["caldav", "icsBusy"] {
        assert_eq!(by(&v, p)["reason"], "disabledByOperator");
    }
    let text = v.to_string();
    for never in [
        "ms-web",
        "client-1",
        "chromiumapp",
        "builtin-ms",
        "127.0.0.1",
    ] {
        assert!(!text.contains(never), "{never} is never answered");
    }
}

/// VTI-CAL-108: what is done to a connector while its provider is asked stands: what was
/// chosen is kept, one being removed is not brought back, and one removed leaves no credential.
#[tokio::test]
async fn vti_cal_108_what_is_done_to_a_connector_meanwhile_stands() {
    let _g = SERIAL.lock().await;
    for updates in [false, true] {
        for does in ["changes it", "is removing it", "removed it"] {
            let (fake, base) = start_fake().await;
            let (state, _dir) = state().await;
            fake.lock().unwrap().ics_body = published_calendar();
            let address = format!("{base}/ics/cal.ics");
            let (id, st) = if updates {
                let sealed = sealed_address(&state, &address).await;
                let p = json!({ "contextId": CTX, "provider": "icsBusy", "label": "Personal",
                                "busy": { "enabled": true }, "ics": { "sealedAddress": sealed } });
                let made = ok(&handle_create_v2(&state, &alice(), create_v2(p)).await);
                let id = made["connector"]["connectorId"].as_str().unwrap();
                // The creation starts a pass of its own, which reads the address too. Read it
                // here, so that the update alone asks for it below.
                conn::settle_one(&state, id, crate::clock::now())
                    .await
                    .unwrap();
                (id.to_string(), String::new())
            } else {
                create_google(&state, "busy", true).await
            };
            let kept = |id: &str| {
                let (state, key) = (state.clone(), format!("secret:cconn:{id}"));
                async move { state.external_secrets_ks.get_raw(key).await.unwrap() }
            };
            let before = kept(&id).await;
            let (ks, of) = (state.calendar_ks.clone(), id.clone());
            let done = async move {
                let _writes = conn::hold_writes().await;
                let mut c = conn::get(&ks, &of).await.unwrap().unwrap();
                match does {
                    "changes it" => {
                        c.label = "Renamed".into();
                        c.busy.context_ids = vec![CTX.into()];
                    }
                    "is removing it" => c.state = conn::ConnectorState::Removing,
                    _ => return ks.remove(format!("cconn:{of}")).await.unwrap(),
                }
                conn::put(&ks, &c).await.unwrap();
            };
            let at = if updates { "/ics/cal.ics" } else { "/token" };
            fake.lock().unwrap().meanwhile = Some((at, Box::pin(done)));
            let out = if updates {
                let sealed = sealed_address(&state, &address).await;
                let p = json!({ "connectorId": id, "icsAddress": sealed });
                handle_update_v2(&state, &alice(), update_v2(p)).await
            } else {
                complete(&state, &id, &st, json!({ "code": "good" })).await
            };
            let case = format!("updates: {updates}, meanwhile somebody {does}");
            assert!(fake.lock().unwrap().meanwhile.is_none(), "{case}");
            let held = conn::get(&state.calendar_ks, &id).await.unwrap();
            if does == "changes it" {
                assert!(out.status.is_success(), "{case}: {}", body(&out));
                let c = held.unwrap();
                assert_eq!(c.state, conn::ConnectorState::Active, "{case}");
                assert_eq!(c.label, "Renamed", "{case}");
                assert_eq!(c.busy.context_ids, [CTX], "{case}");
                assert_ne!(
                    kept(&id).await,
                    before,
                    "{case}: the new credential is kept"
                );
                continue;
            }
            assert!(!out.status.is_success(), "{case}");
            assert_eq!(kept(&id).await, before, "{case}: no credential is kept");
            let state_now = held.map(|c| c.state);
            let expected = (does == "is removing it").then_some(conn::ConnectorState::Removing);
            assert_eq!(state_now, expected, "{case}");
            if !updates {
                assert_eq!(fake.lock().unwrap().revoked, ["rt-1"], "{case}");
            }
        }
    }
}

/// VTI-CAL-116: a removal goes by the connector as it is when it is marked: a calendar noted
/// since the request was read is kept in the record, for the pass that deletes it, and a
/// connector removed since is not brought back.
#[tokio::test]
async fn vti_cal_116_a_removal_keeps_what_was_done_meanwhile() {
    let _g = SERIAL.lock().await;
    let (_fake, _base) = start_fake().await;
    for gone in [false, true] {
        let (state, _dir) = state().await;
        let (id, _) = create_google(&state, "busy", true).await;
        // The removal reads the connector, erases the pending grant, and waits to write.
        let writes = conn::hold_writes().await;
        let removal = {
            let (state, id) = (state.clone(), id.clone());
            tokio::spawn(async move {
                let p = json!({ "connectorId": id });
                conn::begin_remove(&state, &alice(), &p, crate::clock::now()).await
            })
        };
        let pending = format!("secret:cconn-auth:{id}");
        while state
            .external_secrets_ks
            .get_raw(pending.clone())
            .await
            .unwrap()
            .is_some()
        {
            tokio::task::yield_now().await;
        }
        if gone {
            state
                .calendar_ks
                .remove(format!("cconn:{id}"))
                .await
                .unwrap();
        } else {
            let mut c = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
            c.calendars[0].provider_id = Some("made-meanwhile".into());
            conn::put(&state.calendar_ks, &c).await.unwrap();
        }
        drop(writes);
        let answered = removal.await.unwrap();
        if gone {
            assert_eq!(answered.unwrap_err(), conn::Refusal::NotFound);
            let held = conn::get(&state.calendar_ks, &id).await.unwrap();
            assert!(held.is_none(), "it is not brought back");
        } else {
            let c = answered.unwrap();
            assert_eq!(c.state, conn::ConnectorState::Removing);
            assert_eq!(
                c.calendars[0].provider_id.as_deref(),
                Some("made-meanwhile")
            );
        }
    }
}
