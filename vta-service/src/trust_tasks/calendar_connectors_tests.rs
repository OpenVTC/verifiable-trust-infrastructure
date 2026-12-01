//! Calendar connectors through their own handlers (VTI-CAL-100 – 118), against a fake Google
//! Calendar and a fake CalDAV server on a loopback port — no real network. Each declared code
//! is driven and asserted; the grant, the writes per mode, the free/busy read, its counting
//! and the removal are each followed end to end.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use chrono::{Duration, Utc};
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
    freebusy_reads: usize,
}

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
    let mut f = s.lock().unwrap();
    // ── Google ──
    if path == "/token" {
        let p = form_of(&body);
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
            return Json(json!({ "id": id })).into_response();
        }
        if rest == "/freeBusy" {
            f.freebusy_reads += 1;
            let start = (Utc::now() + Duration::days(1))
                .date_naive()
                .and_hms_opt(9, 7, 0)
                .unwrap()
                .and_utc();
            return Json(json!({ "calendars": { "primary": { "busy": [
                { "start": start.to_rfc3339(), "end": (start + Duration::minutes(50)).to_rfc3339() }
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
                StatusCode::CREATED.into_response()
            }
            ("PUT", p) => {
                f.dav.insert(format!("/dav{p}"), text);
                StatusCode::CREATED.into_response()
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
                let day = (Utc::now() + Duration::days(1)).format("%Y%m%d");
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
    let shared: Shared = Arc::new(StdMutex::new(Fake {
        scopes: format!("{APP_CREATED} {FREEBUSY}"),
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
        google_auth: format!("{base}/auth"),
        google_token_endpoint: format!("{base}/token"),
        google_revoke: format!("{base}/revoke"),
        google_api: format!("{base}/calendar/v3"),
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
        cfg.calendar.connectors.google = Some(vta_config::OAuthClientConfig::new(
            "client-1",
            vec![REDIRECT.into()],
        ));
    }
    (state, dir)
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
    let start = (Utc::now() + Duration::days(days))
        .naive_utc()
        .format("%Y-%m-%dT%H:00:00")
        .to_string();
    let e = Entry {
        context_id: CTX.into(),
        community: did_for_seed(51).0,
        identifier: "did:key:z6Mkalicemember".into(),
        event_id: event_id.into(),
        event: json!({
            "eventId": event_id, "title": title,
            "when": { "start": start, "timeZone": "Etc/UTC", "duration": "PT2H" },
            "status": "published", "sequence": 1,
        }),
        registration: json!({ "status": status }),
        read_at: Utc::now(),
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
    let mut p = json!({ "connectorId": id, "state": st });
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    handle_authorize_complete(
        state,
        &alice(),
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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    let counted = conn::busy_counted(&state.calendar_ks, CTX).await.unwrap();
    assert_eq!(counted.len(), 1);
    assert_eq!(
        counted[0].0.format("%M").to_string(),
        "00",
        "widened to a quarter hour"
    );
    assert_eq!(counted[0].1.format("%M").to_string(), "00");
    assert!(
        conn::busy_counted(&state.calendar_ks, OTHER)
            .await
            .unwrap()
            .is_empty(),
        "nowhere else"
    );
    let hosting = crate::operations::poll_answering::hosting(&state.calendar_ks, CTX)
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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    assert!(
        conn::busy_counted(&state.calendar_ks, CTX)
            .await
            .unwrap()
            .is_empty()
    );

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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    let endpoint = format!("{base}/dav/");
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
    let closed = "http://127.0.0.1:1/dav/";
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

    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    let counted = conn::busy_counted(&state.calendar_ks, CTX).await.unwrap();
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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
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
    conn::settle_one(&state, &id, Utc::now() + Duration::hours(2))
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
    let endpoint = format!("{base}/dav/");
    let sealed = sealed_password(&state, &endpoint, "ada", PASSWORD).await;
    let created = ok(&handle_create(&state, &alice(), caldav_create(&endpoint, &sealed)).await);
    let id = created["connector"]["connectorId"]
        .as_str()
        .unwrap()
        .to_string();
    // Let the pass the creation started finish first.
    conn::settle_one(&state, &id, Utc::now()).await.unwrap();
    // The server moves out of reach.
    let mut rec = conn::get(&state.calendar_ks, &id).await.unwrap().unwrap();
    rec.caldav_endpoint = Some("http://127.0.0.1:1/dav/".into());
    conn::put(&state.calendar_ks, &rec).await.unwrap();
    let sealed = sealed_password(&state, "http://127.0.0.1:1/dav/", "ada", PASSWORD).await;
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
