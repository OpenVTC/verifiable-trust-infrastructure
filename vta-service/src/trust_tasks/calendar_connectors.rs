// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Calendar connectors (`vta/calendar/connectors/*/0.1`, VTI-CAL-100 – 118;
//! trust-tasks-tf #1457). The domain logic is [`crate::operations::calendar_connectors`]; here
//! each task's refusals become its own declared codes.

use serde_json::{Value, json};
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask};
use vti_specs::vta::calendar::connectors as spec;

use crate::auth::AuthClaims;
use crate::operations::calendar_connectors::{self as cc, Refusal};
use crate::server::AppState;

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared, reject_with,
    success_response,
};

type Doc = TrustTask<Value>;

fn respond<R: serde::de::DeserializeOwned + serde::Serialize>(
    doc: &Doc,
    value: Value,
) -> TrustTaskOutcome {
    match serde_json::from_value::<R>(value) {
        Ok(r) => success_response(doc, r),
        Err(e) => reject_with(
            doc,
            RejectReason::InternalError {
                reason: format!("{} response does not match its schema: {e}", doc.type_uri),
            },
        ),
    }
}

/// The codes one task declares, by the refusal they answer. `None`: the task declares none,
/// and the refusal is answered with the framework's own.
#[derive(Default)]
struct Codes {
    not_found: Option<DeclaredErrorCode>,
    provider_unavailable: Option<DeclaredErrorCode>,
    parameters_invalid: Option<DeclaredErrorCode>,
    redirect_invalid: Option<DeclaredErrorCode>,
    coverage_invalid: Option<DeclaredErrorCode>,
    endpoint_invalid: Option<DeclaredErrorCode>,
    secret_invalid: Option<DeclaredErrorCode>,
    credential_rejected: Option<DeclaredErrorCode>,
    provider_unreachable: Option<DeclaredErrorCode>,
    provider_refused: Option<DeclaredErrorCode>,
    limit_reached: Option<DeclaredErrorCode>,
    removing: Option<DeclaredErrorCode>,
    state_mismatch: Option<DeclaredErrorCode>,
    authorization_expired: Option<DeclaredErrorCode>,
    authorization_denied: Option<DeclaredErrorCode>,
    scope_insufficient: Option<DeclaredErrorCode>,
}

fn refuse(doc: &Doc, codes: &Codes, r: Refusal) -> TrustTaskOutcome {
    let declared = |c: Option<DeclaredErrorCode>, why: String| match c {
        Some(c) => reject_declared(doc, c, why),
        None => app_error_to_reject(doc, vti_common::error::AppError::Validation(why)),
    };
    match r {
        Refusal::NotFound => declared(
            codes.not_found,
            "no connector you may see has this identifier".into(),
        ),
        Refusal::PermissionDenied(why) => {
            reject_with(doc, RejectReason::PermissionDenied { reason: why })
        }
        Refusal::ProviderUnavailable => declared(
            codes.provider_unavailable,
            "this VTA does not offer this provider: it ships no built-in client for it (or its \
             operator turned them off) and its operator registered none — the operator must \
             configure one under [calendar.connectors.<provider>]"
                .into(),
        ),
        Refusal::ParametersInvalid(why) => declared(codes.parameters_invalid, why),
        Refusal::RedirectInvalid => declared(
            codes.redirect_invalid,
            "the redirect address is not one this VTA's client is registered with (VTI-CAL-102)"
                .into(),
        ),
        Refusal::CoverageInvalid(why) => declared(codes.coverage_invalid, why),
        Refusal::EndpointInvalid => declared(
            codes.endpoint_invalid,
            "the CalDAV server is not an HTTPS address this VTA may reach (VTI-CAL-107)".into(),
        ),
        Refusal::SecretInvalid(why) => declared(codes.secret_invalid, why),
        Refusal::CredentialRejected => declared(
            codes.credential_rejected,
            "the CalDAV server refused the user name and password".into(),
        ),
        Refusal::ProviderUnreachable => declared(
            codes.provider_unreachable,
            "the provider did not answer; try again".into(),
        ),
        Refusal::ProviderRefused => declared(
            codes.provider_refused,
            "the provider refused to redeem the code".into(),
        ),
        Refusal::LimitReached(n) => declared(
            codes.limit_reached,
            format!("this VTA holds at most {n} connectors; remove one first"),
        ),
        Refusal::Removing => declared(codes.removing, "the connector is being removed".into()),
        Refusal::StateMismatch => declared(
            codes.state_mismatch,
            "this is not the state issued for this connector, or it was already used".into(),
        ),
        Refusal::AuthorizationExpired => declared(
            codes.authorization_expired,
            "the authorization request expired; ask for a new one with vta/calendar/connectors/update".into(),
        ),
        Refusal::AuthorizationDenied => declared(
            codes.authorization_denied,
            "the provider reported that access was not granted".into(),
        ),
        Refusal::ScopeInsufficient => declared(
            codes.scope_insufficient,
            "the access granted is less than the connector needs (VTI-CAL-105)".into(),
        ),
        Refusal::Store(why) => {
            app_error_to_reject(doc, vti_common::error::AppError::Internal(why))
        }
    }
}

/// `vta/calendar/connectors/create/0.1`.
pub(super) async fn handle_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::create::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        provider_unavailable: Some(t::error_codes::PROVIDER_UNAVAILABLE),
        parameters_invalid: Some(t::error_codes::PARAMETERS_INVALID),
        redirect_invalid: Some(t::error_codes::REDIRECT_INVALID),
        coverage_invalid: Some(t::error_codes::COVERAGE_INVALID),
        endpoint_invalid: Some(t::error_codes::ENDPOINT_INVALID),
        secret_invalid: Some(t::error_codes::SECRET_INVALID),
        credential_rejected: Some(t::error_codes::CREDENTIAL_REJECTED),
        provider_unreachable: Some(t::error_codes::PROVIDER_UNREACHABLE),
        limit_reached: Some(t::error_codes::LIMIT_REACHED),
        ..Codes::default()
    };
    match cc::create(state, auth, &doc.payload, cc::now()).await {
        Ok((c, a)) => {
            let mut body = json!({ "connector": c.to_wire() });
            if let Some(a) = a {
                body["authorization"] = a.to_wire();
            }
            respond::<t::Response>(&doc, body)
        }
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/authorize/complete/0.1`.
pub(super) async fn handle_authorize_complete(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::authorize::complete::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        state_mismatch: Some(t::error_codes::STATE_MISMATCH),
        authorization_expired: Some(t::error_codes::AUTHORIZATION_EXPIRED),
        authorization_denied: Some(t::error_codes::AUTHORIZATION_DENIED),
        scope_insufficient: Some(t::error_codes::SCOPE_INSUFFICIENT),
        provider_refused: Some(t::error_codes::PROVIDER_REFUSED),
        provider_unreachable: Some(t::error_codes::PROVIDER_UNREACHABLE),
        ..Codes::default()
    };
    match cc::complete(state, auth, &doc.payload, cc::now()).await {
        Ok(c) => respond::<t::Response>(&doc, json!({ "connector": c.to_wire() })),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/list/0.1`: the connectors the caller may see, newest first.
pub(super) async fn handle_list(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let only = doc.payload.get("contextId").and_then(Value::as_str);
    match cc::all(&state.calendar_ks).await {
        Ok(cs) => {
            let items: Vec<Value> = cs
                .iter()
                .filter(|c| cc::visible(auth, c))
                .filter(|c| only.is_none_or(|ctx| c.context_id == ctx))
                .take(64)
                .map(cc::Connector::to_wire)
                .collect();
            respond::<t::Response>(&doc, json!({ "connectors": items }))
        }
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `vta/calendar/connectors/show/0.1`.
pub(super) async fn handle_show(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::show::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let id = doc
        .payload
        .get("connectorId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        ..Codes::default()
    };
    match cc::visible_one(state, auth, id).await {
        Ok(c) => respond::<t::Response>(&doc, json!({ "connector": c.to_wire() })),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/update/0.1`.
pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::update::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        removing: Some(t::error_codes::REMOVING),
        parameters_invalid: Some(t::error_codes::PARAMETERS_INVALID),
        redirect_invalid: Some(t::error_codes::REDIRECT_INVALID),
        coverage_invalid: Some(t::error_codes::COVERAGE_INVALID),
        secret_invalid: Some(t::error_codes::SECRET_INVALID),
        credential_rejected: Some(t::error_codes::CREDENTIAL_REJECTED),
        provider_unreachable: Some(t::error_codes::PROVIDER_UNREACHABLE),
        ..Codes::default()
    };
    match cc::update(state, auth, &doc.payload, cc::now()).await {
        Ok((c, a)) => {
            let mut body = json!({ "connector": c.to_wire() });
            if let Some(a) = a {
                body["authorization"] = a.to_wire();
            }
            respond::<t::Response>(&doc, body)
        }
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/remove/0.1`.
pub(super) async fn handle_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::remove::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        ..Codes::default()
    };
    match cc::begin_remove(state, auth, &doc.payload, cc::now()).await {
        Ok(c) => respond::<t::Response>(&doc, json!({ "connector": c.to_wire() })),
        Err(r) => refuse(&doc, &codes, r),
    }
}

#[cfg(test)]
#[path = "calendar_connectors_tests.rs"]
mod tests;
