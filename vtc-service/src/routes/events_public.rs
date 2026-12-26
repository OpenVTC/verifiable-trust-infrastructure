//! The community's public event pages (VTI-EVT-280 – 282): the events made public with
//! `vtc/events/publication/set`, as a public calendar feed (iCalendar, RFC 5545) and as
//! schema.org `Event` data for the community's website.
//!
//! Read without a Trust Task (VTI-EVT-282): a calendar application and a search engine sign
//! nothing. Unauthenticated, so on the governed chain — the per-IP limiter and the small body
//! cap. The projection is computed on every read ([`crate::community_events::publication`]),
//! so an event that stops being public is gone from the next one, and it carries only what
//! VTI-EVT-281 permits.

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::time::SystemTime;

use crate::community_events::publication;
use crate::server::AppState;

/// Short, so a withdrawn event leaves caches soon after its next projection (VTI-EVT-282).
const CACHE: &str = "public, max-age=300";

/// The community's name and identifier, for the feed's name and its events' UIDs.
async fn community(state: &AppState) -> (String, String) {
    match crate::community::load_profile(&state.community_ks).await {
        Ok(Some(p)) => (p.name, p.community_did),
        _ => ("Community events".into(), "vtc".into()),
    }
}

fn answer(content_type: &'static str, body: String) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(CACHE));
    r
}

fn unavailable() -> Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "public events unavailable",
    )
        .into_response()
}

/// `GET /v1/events/public.ics` — the public calendar feed (VTI-EVT-280).
#[utoipa::path(
    get, path = "/events/public.ics", tag = "events",
    responses(
        (status = 200, description = "The community's public events as an iCalendar object (RFC 5545)", content_type = "text/calendar", body = String),
    ),
)]
pub async fn public_ics(State(state): State<AppState>) -> Response {
    let now = SystemTime::now();
    let items = match publication::projection(&state, now).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "could not project the public events");
            return unavailable();
        }
    };
    let (name, did) = community(&state).await;
    answer(
        "text/calendar; charset=utf-8",
        publication::to_ics(&items, &name, &did, now),
    )
}

/// `GET /v1/events/public.jsonld` — the public events as schema.org `Event` data, for the
/// community's website (VTI-EVT-280).
#[utoipa::path(
    get, path = "/events/public.jsonld", tag = "events",
    responses(
        (status = 200, description = "The community's public events as schema.org Event data (JSON-LD)", content_type = "application/ld+json", body = Object),
    ),
)]
pub async fn public_json_ld(State(state): State<AppState>) -> Response {
    let items = match publication::projection(&state, SystemTime::now()).await {
        Ok(i) => i,
        Err(e) => {
            tracing::warn!(error = %e, "could not project the public events");
            return unavailable();
        }
    };
    answer(
        "application/ld+json",
        publication::to_json_ld(&items).to_string(),
    )
}
