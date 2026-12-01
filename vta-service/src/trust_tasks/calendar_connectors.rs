// Handlers share the `Result<_, Response>` shape via `parse_payload`.
#![allow(clippy::result_large_err)]

//! Calendar connectors (`vta/calendar/connectors/*`, VTI-CAL-100 – 126). The domain logic is
//! [`crate::operations::calendar_connectors`]; here each task's refusals become its own
//! declared codes.
//!
//! `create`, `list`, `show` and `update` are served at 0.1 (the browser extension's) and 0.2
//! (the ways in: a device code, an `icsBusy` connector, `providers/list`). A 0.1 caller never
//! sees an `icsBusy` connector — 0.1 cannot name one — and reads an open device authorization
//! as `authorizing` ([`cc::Connector::to_wire_v1`]).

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
    flow_unavailable: Option<DeclaredErrorCode>,
    address_rejected: Option<DeclaredErrorCode>,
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
        Refusal::FlowUnavailable => declared(
            codes.flow_unavailable,
            "this VTA cannot take a grant from this provider that way (VTI-CAL-119): Google \
             admits no device code for calendars, and a Microsoft device code needs a client \
             whose app registration allows public client flows — ask \
             vta/calendar/connectors/providers/list which ways in it offers"
                .into(),
        ),
        Refusal::AddressRejected => declared(
            codes.address_rejected,
            "the address did not answer with an iCalendar object (VTI-CAL-124): copy the \
             calendar's private address in iCal format again"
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

/// The body a create or update answers: the connector and what was begun at the provider.
fn grant_body(c: &cc::Connector, g: Option<cc::Grant>, v1: bool) -> Value {
    let mut body = json!({ "connector": if v1 { c.to_wire_v1() } else { c.to_wire() } });
    match g {
        Some(cc::Grant::Code(a)) => body["authorization"] = a.to_wire(),
        // Answered once, to this caller (VTI-CAL-121); a 0.1 caller never opens one.
        Some(cc::Grant::Device(d)) if !v1 => body["deviceAuthorization"] = d.to_wire(),
        _ => {}
    }
    body
}

/// A connector a 0.1 task may name: one it can represent (not `icsBusy`).
async fn v1_visible(state: &AppState, auth: &AuthClaims, doc: &Doc) -> Result<(), Refusal> {
    let id = doc
        .payload
        .get("connectorId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match cc::visible_one(state, auth, id).await? {
        c if c.provider == cc::Provider::IcsBusy => Err(Refusal::NotFound),
        _ => Ok(()),
    }
}

/// `vta/calendar/connectors/create/0.1`.
#[allow(deprecated)] // superseded by 0.2, still served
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
        Ok((c, g)) => respond::<t::Response>(&doc, grant_body(&c, g, true)),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/create/0.2`: also a Microsoft device code and an `icsBusy`
/// connector (VTI-CAL-119 – 124).
pub(super) async fn handle_create_v2(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::create::v0_2 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        provider_unavailable: Some(t::error_codes::PROVIDER_UNAVAILABLE),
        flow_unavailable: Some(t::error_codes::FLOW_UNAVAILABLE),
        parameters_invalid: Some(t::error_codes::PARAMETERS_INVALID),
        redirect_invalid: Some(t::error_codes::REDIRECT_INVALID),
        coverage_invalid: Some(t::error_codes::COVERAGE_INVALID),
        endpoint_invalid: Some(t::error_codes::ENDPOINT_INVALID),
        secret_invalid: Some(t::error_codes::SECRET_INVALID),
        credential_rejected: Some(t::error_codes::CREDENTIAL_REJECTED),
        address_rejected: Some(t::error_codes::ADDRESS_REJECTED),
        provider_unreachable: Some(t::error_codes::PROVIDER_UNREACHABLE),
        limit_reached: Some(t::error_codes::LIMIT_REACHED),
        ..Codes::default()
    };
    match cc::create(state, auth, &doc.payload, cc::now()).await {
        Ok((c, g)) => respond::<t::Response>(&doc, grant_body(&c, g, false)),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/providers/list/0.1` (VTI-CAL-125).
pub(super) async fn handle_providers_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::providers::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        ..Codes::default()
    };
    match cc::providers(state, auth, &doc.payload).await {
        Ok(body) => respond::<t::Response>(&doc, body),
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
    if let Err(r) = v1_visible(state, auth, &doc).await {
        return refuse(&doc, &codes, r);
    }
    match cc::complete(state, auth, &doc.payload, cc::now()).await {
        Ok(c) => respond::<t::Response>(&doc, json!({ "connector": c.to_wire_v1() })),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// The connectors the caller may see, newest first, as `v1` or 0.2 answers them.
async fn listed(
    state: &AppState,
    auth: &AuthClaims,
    doc: &Doc,
    v1: bool,
) -> Result<Value, TrustTaskOutcome> {
    let only = doc.payload.get("contextId").and_then(Value::as_str);
    let cs = cc::all(&state.calendar_ks)
        .await
        .map_err(|e| app_error_to_reject(doc, e))?;
    let items: Vec<Value> = cs
        .iter()
        .filter(|c| cc::visible(auth, c))
        .filter(|c| only.is_none_or(|ctx| c.context_id == ctx))
        .filter(|c| !v1 || c.provider != cc::Provider::IcsBusy)
        .take(64)
        .map(|c| if v1 { c.to_wire_v1() } else { c.to_wire() })
        .collect();
    Ok(json!({ "connectors": items }))
}

/// `vta/calendar/connectors/list/0.1`: the connectors the caller may see, newest first.
#[allow(deprecated)] // superseded by 0.2, still served
pub(super) async fn handle_list(state: &AppState, auth: &AuthClaims, doc: Doc) -> TrustTaskOutcome {
    use spec::list::v0_1 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    match listed(state, auth, &doc, true).await {
        Ok(body) => respond::<t::Response>(&doc, body),
        Err(r) => r,
    }
}

/// `vta/calendar/connectors/list/0.2`.
pub(super) async fn handle_list_v2(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::list::v0_2 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    match listed(state, auth, &doc, false).await {
        Ok(body) => respond::<t::Response>(&doc, body),
        Err(r) => r,
    }
}

/// `vta/calendar/connectors/show/0.1`.
#[allow(deprecated)] // superseded by 0.2, still served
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
        Ok(c) if c.provider != cc::Provider::IcsBusy => {
            respond::<t::Response>(&doc, json!({ "connector": c.to_wire_v1() }))
        }
        Ok(_) => refuse(&doc, &codes, Refusal::NotFound),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/show/0.2`.
pub(super) async fn handle_show_v2(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::show::v0_2 as t;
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
#[allow(deprecated)] // superseded by 0.2, still served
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
    if let Err(r) = v1_visible(state, auth, &doc).await {
        return refuse(&doc, &codes, r);
    }
    match cc::update(state, auth, &doc.payload, cc::now()).await {
        Ok((c, g)) => respond::<t::Response>(&doc, grant_body(&c, g, true)),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/update/0.2`: also a new grant by a device code, and a replaced
/// iCalendar address.
pub(super) async fn handle_update_v2(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::update::v0_2 as t;
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let codes = Codes {
        not_found: Some(t::error_codes::NOT_FOUND),
        removing: Some(t::error_codes::REMOVING),
        parameters_invalid: Some(t::error_codes::PARAMETERS_INVALID),
        flow_unavailable: Some(t::error_codes::FLOW_UNAVAILABLE),
        endpoint_invalid: Some(t::error_codes::ENDPOINT_INVALID),
        address_rejected: Some(t::error_codes::ADDRESS_REJECTED),
        redirect_invalid: Some(t::error_codes::REDIRECT_INVALID),
        coverage_invalid: Some(t::error_codes::COVERAGE_INVALID),
        secret_invalid: Some(t::error_codes::SECRET_INVALID),
        credential_rejected: Some(t::error_codes::CREDENTIAL_REJECTED),
        provider_unreachable: Some(t::error_codes::PROVIDER_UNREACHABLE),
        ..Codes::default()
    };
    match cc::update(state, auth, &doc.payload, cc::now()).await {
        Ok((c, g)) => respond::<t::Response>(&doc, grant_body(&c, g, false)),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/remove/0.1`. Its connector cannot name `icsBusy`, so such a
/// connector is the same `notFound` as at `show/0.1` and is removed only at 0.2.
#[allow(deprecated)] // superseded by 0.2, still served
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
    if let Err(r) = v1_visible(state, auth, &doc).await {
        return refuse(&doc, &codes, r);
    }
    match cc::begin_remove(state, auth, &doc.payload, cc::now()).await {
        Ok(c) => respond::<t::Response>(&doc, json!({ "connector": c.to_wire_v1() })),
        Err(r) => refuse(&doc, &codes, r),
    }
}

/// `vta/calendar/connectors/remove/0.2`: any connector, an `icsBusy` one included, answered
/// in the 0.2 shape (VTI-CAL-116). Removing also closes an open device authorization
/// (VTI-CAL-122).
pub(super) async fn handle_remove_v2(
    state: &AppState,
    auth: &AuthClaims,
    doc: Doc,
) -> TrustTaskOutcome {
    use spec::remove::v0_2 as t;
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
