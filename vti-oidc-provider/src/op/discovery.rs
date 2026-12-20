//! Discovery (`/.well-known/openid-configuration`) and the JWKS (`/jwks.json`).
//!
//! The metadata says what the provider does and no more: no RS256 (note
//! §3.13), `response_types_supported = ["code"]`, no `implicit` grant (the
//! Discovery default would wrongly include it), `request_parameter_supported`
//! and `request_uri_parameter_supported` false (Discovery's default for the
//! latter is `true`), and `authorization_response_iss_parameter_supported`
//! (RFC 9207). Back-channel logout is advertised (plan step 5), with the session
//! flag: every ID token carries `sid`. An empty list is omitted (Discovery §4.2).

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use vti_common::auth::session::now_epoch;

use super::OpState;
use crate::signer::SIGNING_ALGS;

/// The discovery document for the configured clients.
pub fn document(state: &OpState) -> Value {
    let issuer = state.issuer();
    let clients = state.clients();
    let mut grants = vec!["authorization_code"];
    if clients.iter().any(|c| c.refresh_tokens) {
        grants.push("refresh_token");
    }
    let mut methods: Vec<&str> = Vec::new();
    for c in clients {
        let m = c.token_endpoint_auth_method.as_str();
        if !methods.contains(&m) {
            methods.push(m);
        }
    }
    let mut claims = vec!["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce"];
    if clients.iter().any(|c| c.groups) {
        claims.push("groups");
    }
    if clients.iter().any(|c| c.email == "synthetic") {
        claims.push("email");
    }
    let mut doc = json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "userinfo_endpoint": format!("{issuer}/userinfo"),
        "jwks_uri": format!("{issuer}/jwks.json"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": grants,
        "subject_types_supported": ["pairwise"],
        "id_token_signing_alg_values_supported": SIGNING_ALGS,
        "token_endpoint_auth_methods_supported": methods,
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "email"],
        "claims_supported": claims,
        "claims_parameter_supported": false,
        "request_parameter_supported": false,
        "request_uri_parameter_supported": false,
        "authorization_response_iss_parameter_supported": true,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
    });
    // An empty list is omitted (Discovery §4.2).
    if let Value::Object(map) = &mut doc {
        map.retain(|_, v| !v.as_array().is_some_and(Vec::is_empty));
    }
    doc
}

fn json_response(body: Value, cache: &'static str) -> Response {
    let mut response = (StatusCode::OK, axum::Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

/// `GET /.well-known/openid-configuration`.
pub async fn discovery(State(state): State<Arc<OpState>>) -> Response {
    json_response(document(&state), "public, max-age=300")
}

/// `GET /jwks.json`: the public keys, current and retired.
pub async fn jwks(State(state): State<Arc<OpState>>) -> Response {
    // A rotation must reach relying parties quickly; the retired key stays
    // listed meanwhile.
    json_response(state.keys().jwks(now_epoch()), "public, max-age=300")
}
