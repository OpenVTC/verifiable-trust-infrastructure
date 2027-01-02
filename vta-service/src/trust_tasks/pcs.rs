//! Hidden-vetting PCS engine (`vta/pcs/*/0.1`, trust-tasks-tf #756) — the VTA holds its
//! principal's PCS keys and runs every member-side hidden-vetting operation, so the client that
//! carries the messages (a wallet with no PCS implementation) never holds one.
//!
//! The engine is [`crate::operations::pcs`]; this slice is the dispatch surface over it:
//!
//! - **Capability-gated**, before anything is read: `pcs-vetter` for the vetter tasks,
//!   `pcs-applicant` for the applicant tasks (registered upstream as `pcsVetter` /
//!   `pcsApplicant`). Neither is `sign`, and neither confers it (VTI-VTA-007).
//! - **Context-gated**: a vetter task, and `applications/create`, name the context; the caller
//!   must be able to act in it. An application handle in a context the caller cannot act in
//!   reads as `notFound`, so a refusal does not confirm that it exists.
//! - **Audited** without pairing a vetter with an applicant (the family's conventions §6): the
//!   action, the caller, the context, the community or the application — never an applicant
//!   identifier, a tag or statement metadata.
//!
//! Payloads are validated by parsing into the generated `vti_specs::vta::pcs`
//! types, and responses are rendered through the generated response type, so a response that
//! drifted from its schema fails here rather than at a consumer.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask};
use vti_specs::vta::pcs as spec;

use vti_common::acl::Capability;

use crate::auth::AuthClaims;
use crate::operations::pcs::{self as engine, Caller, PcsError, TaskVersion};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared,
    reject_with, require_capability, success_response,
};

// ─── Shared plumbing ─────────────────────────────────────────────────────────

/// Answer with `value` rendered through the task's generated response type `R`.
fn respond<R: DeserializeOwned + Serialize>(
    doc: &TrustTask<Value>,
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

/// Refuse with the code the task declares for `e`, or as an internal error when it declares
/// none (which is a defect: every engine refusal a task can reach has a declared code).
fn refuse(
    doc: &TrustTask<Value>,
    e: PcsError,
    code: impl Fn(&PcsError) -> Option<DeclaredErrorCode>,
) -> TrustTaskOutcome {
    match e {
        PcsError::App(a) => app_error_to_reject(doc, a),
        other => match code(&other) {
            Some(c) => reject_declared(doc, c, other.to_string()),
            // The community's parameters are the caller's to pass, so a task
            // that declares no code for bad ones still refuses the request:
            // `vta/pcs/vote-encrypted` before 0.6 is one, where 0.6 and
            // `vta/pcs/vote` have `parametersInvalid`.
            None if matches!(
                other,
                PcsError::ParametersInvalid(_)
                    | PcsError::UnsupportedSuite(_)
                    | PcsError::UnsupportedSecrecy(_)
            ) =>
            {
                reject_with(
                    doc,
                    RejectReason::TaskFailed {
                        reason: other.to_string(),
                        details: None,
                    },
                )
            }
            None => reject_with(
                doc,
                RejectReason::InternalError {
                    reason: other.to_string(),
                },
            ),
        },
    }
}

/// Whether the request names `P`'s version of its task.
fn names<P: trust_tasks_rs::Payload>(doc: &TrustTask<Value>) -> bool {
    let named = doc.type_uri.to_string();
    named.strip_suffix("#request").unwrap_or(&named) == P::TYPE_URI
}

/// [`TaskVersion::V0_5`] where the request names `P`'s version, the one made with
/// `voting/_shared/0.5`; any other served is an earlier one.
fn version_of<P: trust_tasks_rs::Payload>(doc: &TrustTask<Value>) -> TaskVersion {
    if names::<P>(doc) {
        TaskVersion::V0_5
    } else {
        TaskVersion::Earlier
    }
}

fn str_of<'a>(doc: &'a TrustTask<Value>, key: &str) -> &'a str {
    doc.payload
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

fn value_of(doc: &TrustTask<Value>, key: &str) -> Value {
    doc.payload.get(key).cloned().unwrap_or(Value::Null)
}

/// The caller may act in `context`, or the request is refused `permissionDenied`.
fn require_context(
    doc: &TrustTask<Value>,
    auth: &AuthClaims,
    context: &str,
) -> Result<(), TrustTaskOutcome> {
    auth.require_context(context)
        .map_err(|e| app_error_to_reject(doc, e))
}

async fn audit(
    state: &AppState,
    action: &str,
    auth: &AuthClaims,
    resource: &str,
    context: &str,
    detail: Option<&str>,
) {
    if let Err(e) = crate::audit::record_with_detail(
        &state.audit_sink,
        action,
        &auth.did,
        Some(resource),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        Some(context),
        detail,
    )
    .await
    {
        tracing::warn!(error = %e, action, "audit record failed for a PCS engine task");
    }
}

fn caller(auth: &AuthClaims) -> Caller<'_> {
    Caller {
        auth,
        did: &auth.did,
        channel: TRANSPORT_TRUST_TASK,
    }
}

/// The application named by `applicationId`, if the caller may see it.
async fn application(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    not_found: DeclaredErrorCode,
) -> Result<engine::ApplicationRecord, TrustTaskOutcome> {
    let id = str_of(doc, "applicationId");
    engine::application_record(&engine::PcsDeps::of(state), id, |ctx| {
        auth.has_context_access(ctx)
    })
    .await
    .map_err(|e| {
        refuse(doc, e, |e| {
            matches!(e, PcsError::NotFound).then_some(not_found)
        })
    })
}

// ─── Applicant ───────────────────────────────────────────────────────────────

/// `vta/pcs/applications/create/0.1`.
pub(super) async fn handle_applications_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::applications::create::v0_1 as t;
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::PcsApplicant, "pcs applicant").await
    {
        return r;
    }
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let context = str_of(&doc, "contextId").to_string();
    if let Err(r) = require_context(&doc, auth, &context) {
        return r;
    }
    let community = str_of(&doc, "community").to_string();
    match engine::create_application(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        str_of(&doc, "joinDid"),
        &value_of(&doc, "parameters"),
    )
    .await
    {
        Ok(app) => {
            let id = app["applicationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            audit(
                state,
                "pcs.application.create",
                auth,
                &id,
                &context,
                Some(&community),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "application": app }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/applications/show/0.1`.
pub(super) async fn handle_applications_show(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::applications::show::v0_1 as t;
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::PcsApplicant, "pcs applicant").await
    {
        return r;
    }
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let record = match application(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match engine::show_application(&engine::PcsDeps::of(state), &record).await {
        Ok(app) => respond::<t::Response>(&doc, json!({ "application": app })),
        Err(e) => refuse(&doc, e, |_| None),
    }
}

/// `vta/pcs/applications/delete/0.1`.
pub(super) async fn handle_applications_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::applications::delete::v0_1 as t;
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::PcsApplicant, "pcs applicant").await
    {
        return r;
    }
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let record = match application(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    // Its wrapped state goes for good, so it is on record first.
    let removal = crate::audit::Removal {
        sink: &state.audit_sink,
        action: "pcs.application.delete",
        actor: &auth.did,
        resource: &record.application_id,
        channel: super::helpers::TRANSPORT_TRUST_TASK,
        context_id: Some(&record.context_id),
        detail: None,
    };
    if let Err(e) = removal.requested().await {
        return app_error_to_reject(&doc, e);
    }
    let deleted = engine::delete_application(&engine::PcsDeps::of(state), &record).await;
    removal.ended(deleted.is_ok()).await;
    match deleted {
        Ok(()) => respond::<t::Response>(
            &doc,
            json!({ "applicationId": record.application_id, "deleted": true }),
        ),
        Err(e) => refuse(&doc, e, |_| None),
    }
}

/// `vta/pcs/verify-attestation/0.1`.
pub(super) async fn handle_verify_attestation(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::verify_attestation::v0_1 as t;
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::PcsApplicant, "pcs applicant").await
    {
        return r;
    }
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let record = match application(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match engine::verify_attestation(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &record,
        &value_of(&doc, "parameters"),
        &value_of(&doc, "attestation"),
    )
    .await
    {
        Ok((app, accepted)) => {
            audit(
                state,
                "pcs.attestation.receive",
                auth,
                &record.application_id,
                &record.context_id,
                None,
            )
            .await;
            respond::<t::Response>(&doc, json!({ "application": app, "accepted": accepted }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::AttestationInvalid(_) => Some(t::error_codes::ATTESTATION_INVALID),
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            _ => None,
        }),
    }
}

/// `vta/pcs/prove/0.1`.
pub(super) async fn handle_prove(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::prove::v0_1 as t;
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::PcsApplicant, "pcs applicant").await
    {
        return r;
    }
    if let Err(r) = parse_payload::<t::Payload>(&doc) {
        return r;
    }
    let record = match application(state, auth, &doc, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(r) => return r,
    };
    match engine::prove(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &record,
        &value_of(&doc, "parameters"),
        str_of(&doc, "requirementsDigest"),
        str_of(&doc, "challenge"),
    )
    .await
    {
        Ok(proof) => {
            audit(
                state,
                "pcs.prove",
                auth,
                &record.application_id,
                &record.context_id,
                None,
            )
            .await;
            respond::<t::Response>(&doc, json!({ "hiddenVetting": proof }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::NoUsableAttestation => Some(t::error_codes::NO_USABLE_ATTESTATION),
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            _ => None,
        }),
    }
}

// ─── Vetter ──────────────────────────────────────────────────────────────────

/// The vetter-task preamble: the capability, the payload against its schema, the context.
/// Returns the context and community.
async fn vetter_preamble<P: DeserializeOwned>(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<(String, String), TrustTaskOutcome> {
    require_capability(state, auth, doc, Capability::PcsVetter, "pcs vetter").await?;
    parse_payload::<P>(doc)?;
    let context = str_of(doc, "contextId").to_string();
    require_context(doc, auth, &context)?;
    Ok((context, str_of(doc, "community").to_string()))
}

/// `vta/pcs/root-request/0.1`.
pub(super) async fn handle_root_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::root_request::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let label = str_of(&doc, "label").to_string();
    match engine::root_request(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        str_of(&doc, "memberDid"),
        &value_of(&doc, "parameters"),
        &label,
    )
    .await
    {
        Ok(request) => {
            audit(
                state,
                "pcs.vetter.root_request",
                auth,
                &community,
                &context,
                Some(&label),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "request": request }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::MemberMismatch => Some(t::error_codes::MEMBER_MISMATCH),
            PcsError::LabelNotLive(_) => Some(t::error_codes::LABEL_NOT_LIVE),
            _ => None,
        }),
    }
}

/// `vta/pcs/root-accept/0.1`.
pub(super) async fn handle_root_accept(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::root_accept::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let answer = value_of(&doc, "response");
    let label = answer["label"].as_str().unwrap_or_default().to_string();
    match engine::root_accept(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        &label,
        answer["preCredential"].as_str().unwrap_or_default(),
    )
    .await
    {
        Ok(vetter) => {
            audit(
                state,
                "pcs.vetter.root_accept",
                auth,
                &community,
                &context,
                Some(&label),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "vetter": vetter }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::NoRequestInFlight => Some(t::error_codes::NO_REQUEST_IN_FLIGHT),
            PcsError::CredentialInvalid(_) => Some(t::error_codes::CREDENTIAL_INVALID),
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/tokens/request/0.1`.
pub(super) async fn handle_tokens_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::tokens::request::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let label = str_of(&doc, "label").to_string();
    let tick = doc.payload["tick"].as_u64().unwrap_or_default();
    let Ok(tick) = u32::try_from(tick) else {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "tick is out of range".into(),
            },
        );
    };
    let count = doc.payload["count"].as_u64().unwrap_or_default() as usize;
    match engine::tokens_request(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        &label,
        tick,
        count,
    )
    .await
    {
        Ok(request) => {
            let detail = format!("{label} tick {tick}");
            audit(
                state,
                "pcs.vetter.tokens_request",
                auth,
                &community,
                &context,
                Some(&detail),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "request": request }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::LabelNotLive(_) => Some(t::error_codes::LABEL_NOT_LIVE),
            PcsError::CountExceedsDrip { .. } => Some(t::error_codes::COUNT_EXCEEDS_DRIP),
            PcsError::AlreadyInFlight => Some(t::error_codes::ALREADY_IN_FLIGHT),
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/tokens/accept/0.1`.
pub(super) async fn handle_tokens_accept(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::tokens::accept::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let answer: vti_vetting_pcs::issuer::TokenBatchWire =
        match serde_json::from_value(value_of(&doc, "response")) {
            Ok(a) => a,
            Err(e) => {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: format!("response: {e}"),
                    },
                );
            }
        };
    let detail = format!("{} tick {}", answer.label, answer.tick);
    match engine::tokens_accept(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        answer,
    )
    .await
    {
        Ok((received, vetter)) => {
            audit(
                state,
                "pcs.vetter.tokens_accept",
                auth,
                &community,
                &context,
                Some(&detail),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "received": received, "vetter": vetter }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::NoDrawInFlight => Some(t::error_codes::NO_DRAW_IN_FLIGHT),
            PcsError::TokensInvalid(_) => Some(t::error_codes::TOKENS_INVALID),
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/tokens/abandon/0.1`.
pub(super) async fn handle_tokens_abandon(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::tokens::abandon::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let label = doc.payload["draw"]["label"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let Ok(tick) = u32::try_from(doc.payload["draw"]["tick"].as_u64().unwrap_or_default()) else {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "tick is out of range".into(),
            },
        );
    };
    match engine::tokens_abandon(
        &engine::PcsDeps::of(state),
        &context,
        &community,
        &label,
        tick,
    )
    .await
    {
        Ok(vetter) => {
            let detail = format!("{label} tick {tick}");
            audit(
                state,
                "pcs.vetter.tokens_abandon",
                auth,
                &community,
                &context,
                Some(&detail),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "vetter": vetter }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::NoDrawInFlight => Some(t::error_codes::NO_DRAW_IN_FLIGHT),
            _ => None,
        }),
    }
}

/// `vta/pcs/attest/0.1`.
pub(super) async fn handle_attest(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::attest::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    // The engine fills the token members from the token it spends.
    let mut meta = value_of(&doc, "meta");
    if let Some(m) = meta.as_object_mut() {
        m.insert("tokenLabel".into(), Value::String(String::new()));
        m.insert("tokenSerial".into(), Value::String(String::new()));
    }
    let meta = match serde_json::from_value(meta) {
        Ok(m) => m,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("meta: {e}"),
                },
            );
        }
    };
    let prefer = doc.payload.get("preferLabel").and_then(Value::as_str);
    match engine::attest(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        str_of(&doc, "applicantId"),
        meta,
        prefer,
    )
    .await
    {
        Ok(attestation) => {
            // The token label, and nothing that names the applicant (conventions §6).
            let label = attestation["token"]["label"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            audit(
                state,
                "pcs.vetter.attest",
                auth,
                &community,
                &context,
                Some(&label),
            )
            .await;
            respond::<t::Response>(&doc, json!({ "attestation": attestation }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::NotEnrolled => Some(t::error_codes::NOT_ENROLLED),
            PcsError::NoToken => Some(t::error_codes::NO_TOKEN),
            PcsError::ApplicantInvalid => Some(t::error_codes::APPLICANT_INVALID),
            PcsError::CommunityMismatch => Some(t::error_codes::COMMUNITY_MISMATCH),
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/vetter/show/0.1`.
pub(super) async fn handle_vetter_show(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::vetter::show::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match engine::vetter_show(&engine::PcsDeps::of(state), &context, &community).await {
        Ok(vetter) => respond::<t::Response>(&doc, json!({ "vetter": vetter })),
        Err(e) => refuse(&doc, e, |e| {
            matches!(e, PcsError::NotFound).then_some(t::error_codes::NOT_FOUND)
        }),
    }
}

/// `vta/pcs/vetter/recover/0.1`: restore the key the community bound the member to.
///
/// Audited as `pcs.vetter.recover` with the community and whether the key changed — never the
/// identifier, the key, the seed or the path (rule 8). The search itself is audited once by key
/// custody (`key.pcs_search`).
pub(super) async fn handle_vetter_recover(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::vetter::recover::v0_1 as t;
    let (context, community) = match vetter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match engine::vetter_recover(
        &engine::PcsDeps::of(state),
        &caller(auth),
        &context,
        &community,
        str_of(&doc, "memberDid"),
        str_of(&doc, "boundId"),
        |ctx| auth.has_context_access(ctx),
    )
    .await
    {
        Ok((recovered, vetter)) => {
            if recovered {
                audit(
                    state,
                    "pcs.vetter.recover",
                    auth,
                    &community,
                    &context,
                    Some("key restored"),
                )
                .await;
            }
            respond::<t::Response>(&doc, json!({ "recovered": recovered, "vetter": vetter }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::BoundKeyNotFound(_) => Some(t::error_codes::NOT_FOUND),
            PcsError::HeldInAnotherContext(_) => Some(t::error_codes::HELD_IN_ANOTHER_CONTEXT),
            PcsError::MemberMismatch => Some(t::error_codes::MEMBER_MISMATCH),
            PcsError::EngineEnrolled => Some(t::error_codes::ENGINE_ENROLLED),
            _ => None,
        }),
    }
}

// ─── Voter ───────────────────────────────────────────────────────────────────
//
// `vta/pcs/voter/*` and `vta/pcs/vote` (trust-tasks-tf #834, VTI-VOT-020 – 053). Audit names the
// election and never a tag, a cast, a ballot or a receipt (VTI-VOT-100): the record pairs the
// caller with an election they took part in, which their community already knows, and nothing
// that could link them to what they voted.

/// The voter-task preamble: the capability, the payload against its schema, the context.
async fn voter_preamble<P: DeserializeOwned>(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<(String, String), TrustTaskOutcome> {
    require_capability(state, auth, doc, Capability::PcsVoter, "pcs voter").await?;
    parse_payload::<P>(doc)?;
    let context = str_of(doc, "contextId").to_string();
    require_context(doc, auth, &context)?;
    Ok((context, str_of(doc, "community").to_string()))
}

/// `vta/pcs/voter/read/0.9`: `vtc/elections/list/0.5`, `vtc/elections/show/0.9` or
/// `vtc/elections/tombstones/show/0.1`, signed as the member (items 3 – 8), the `show` carrying the
/// member's presentation of `membershipCredential` where the request names one, issued by
/// `memberOf` where it names that (VTI-VOT-016); 0.8, which signs `show/0.8`; 0.7 and 0.6, which
/// sign `show/0.6`, and of which only 0.7 signs a tombstone read; 0.3, which signs `list/0.3` or
/// `show/0.3`; and 0.2, which signs `list/0.3` or `show/0.2`. The version the request names picks
/// the reads signed.
#[allow(deprecated)] // vta/pcs/voter/read/0.2 – 0.8 and the reads they sign: still served
pub(super) async fn handle_voter_read(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::voter::read::v0_9 as t;
    use vti_specs::vtc::elections::{
        list::v0_3 as list_0_3, list::v0_5 as list, show::v0_2 as show_0_2, show::v0_3 as show_0_3,
        show::v0_6 as show_0_6, show::v0_8 as show_0_8, show::v0_9 as show,
        tombstones::show::v0_1 as tombstone,
    };
    let (_context, community) = match voter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let version: u8 = if names::<spec::voter::read::v0_2::Payload>(&doc) {
        2
    } else if names::<spec::voter::read::v0_3::Payload>(&doc) {
        3
    } else if names::<spec::voter::read::v0_6::Payload>(&doc) {
        6
    } else if names::<spec::voter::read::v0_7::Payload>(&doc) {
        7
    } else if names::<spec::voter::read::v0_8::Payload>(&doc) {
        8
    } else {
        9
    };
    let read = doc.payload["read"].as_str().unwrap_or_default();
    let payload = value_of(&doc, "payload");
    // Item 3: only the engine builds a presentation, bound to the document it signs.
    if payload.get("presentation").is_some() {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "payload carries a presentation; name membershipCredential and the \
                         engine presents it"
                    .into(),
            },
        );
    }
    // Item 3: the read's own payload, against its own schema.
    let (type_uri, checked) = match (read, version) {
        ("list", 6..) => (
            <list::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<list::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("list", _) => (
            <list_0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<list_0_3::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("show", 2) => (
            <show_0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<show_0_2::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("show", 3) => (
            <show_0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<show_0_3::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("show", 6 | 7) => (
            <show_0_6::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<show_0_6::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("show", 8) => (
            <show_0_8::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<show_0_8::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        ("show", _) => (
            <show::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<show::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        // From 0.7 alone (VTI-BRD-009); its schema keeps a presentation out.
        ("tombstone", 7..) => (
            <tombstone::Payload as trust_tasks_rs::Payload>::TYPE_URI,
            vta_sdk::schema_cache::check_payload::<tombstone::Payload>(&payload)
                .map_err(|e| e.to_string()),
        ),
        (other, _) => ("", Err(format!("`{other}` is not a read this task signs"))),
    };
    if let Err(reason) = checked {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: format!("payload: {reason}"),
            },
        );
    }
    let member = doc.payload["member"].as_str().unwrap_or_default();
    let codes = |e: &PcsError| match e {
        PcsError::MemberNotHeld(_) => Some(t::error_codes::MEMBER_NOT_HELD),
        PcsError::MembershipCredentialUnusable => {
            Some(t::error_codes::MEMBERSHIP_CREDENTIAL_UNUSABLE)
        }
        PcsError::MembershipCredentialMismatch => {
            Some(t::error_codes::MEMBERSHIP_CREDENTIAL_MISMATCH)
        }
        _ => None,
    };
    // Item 4 before items 5 – 6: an unheld member is refused before its vault is read.
    if let Err(e) =
        crate::operations::pcs_voter::PersonaTicketSigner::for_member(state, auth, member).await
    {
        return refuse(&doc, e, codes);
    }
    // Items 5 – 6 (VTI-VOT-016): the schema admits both only from 0.6, and only with `show`.
    let presenter = match doc
        .payload
        .get("membershipCredential")
        .and_then(Value::as_str)
    {
        None => None,
        Some(id) => match crate::operations::pcs_voter::MembershipPresenter::check(
            state,
            auth,
            id,
            member,
            doc.payload.get("memberOf").and_then(Value::as_str),
            PcsError::MembershipCredentialMismatch,
        )
        .await
        {
            Ok(p) => Some(p),
            Err(e) => return refuse(&doc, e, codes),
        },
    };
    match crate::operations::pcs_voter::sign_read(
        state,
        auth,
        member,
        &community,
        type_uri,
        payload,
        presenter.as_ref(),
    )
    .await
    {
        // Each version answers through its own response type, naming the reads it signs.
        Ok(document) if version == 2 => {
            respond::<spec::voter::read::v0_2::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if version == 3 => {
            respond::<spec::voter::read::v0_3::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if version == 6 => {
            respond::<spec::voter::read::v0_6::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if version == 7 => {
            respond::<spec::voter::read::v0_7::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if version == 8 => {
            respond::<spec::voter::read::v0_8::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) => respond::<t::Response>(&doc, json!({ "document": document })),
        Err(e) => refuse(&doc, e, codes),
    }
}

/// `vta/pcs/voter/register/0.7` and 0.6, which record the rule their manifest's digest is taken by,
/// and refuse a manifest without its texts (VTI-VOT-014) and a small group vote the member has not
/// confirmed (items 4 and 6, VTI-VOT-067); 0.5, whose `ticketDocument` is, as theirs, a
/// `vtc/elections/tickets/issue/0.3` request carrying, under a credential roll, the member's
/// presentation of `membershipCredential` (item 9, VTI-VOT-025); and 0.3 and 0.2, whose manifest
/// has no credential roll and whose `ticketDocument` is a `tickets/issue/0.1` request. The spine
/// holds each to its own version's schema; each answers through its own response type.
#[allow(deprecated)] // vta/pcs/voter/register/0.2 – 0.6: still served
pub(super) async fn handle_voter_register(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_voter::{MembershipPresenter, Registration, TicketVersion};
    use spec::voter::register::{v0_5, v0_6, v0_7 as t};
    let latest = names::<t::Payload>(&doc);
    // 0.7 follows the rules of `voting/_shared/0.5`, as 0.6 does.
    let served = if latest {
        TaskVersion::V0_5
    } else {
        version_of::<v0_6::Payload>(&doc)
    };
    let preamble = match served {
        TaskVersion::Earlier => voter_preamble::<v0_5::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 if latest => voter_preamble::<t::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => voter_preamble::<v0_6::Payload>(state, auth, &doc).await,
    };
    let (context, community) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let manifest = value_of(&doc, "manifest");
    let registration = match served {
        TaskVersion::Earlier => Registration::Earlier,
        TaskVersion::V0_5 => Registration::V0_6 {
            manifest_digest: doc.payload.get("manifestDigest").and_then(Value::as_str),
            small_group_confirmed: doc.payload["smallGroupConfirmed"] == true,
            shown_crowd_floor:
                doc.payload["ext"][crate::operations::pcs_voter::ELECTIONS_EXT]["crowdFloor"]
                    .as_u64(),
        },
    };
    let version = if names::<spec::voter::register::v0_3::Payload>(&doc)
        || names::<spec::voter::register::v0_2::Payload>(&doc)
    {
        TicketVersion::V0_1
    } else {
        TicketVersion::V0_3
    };
    let codes = |e: &PcsError| match e {
        PcsError::ElectionChanged => Some(t::error_codes::ELECTION_CHANGED),
        PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
        PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
        PcsError::UnsupportedSecrecy(_) => Some(t::error_codes::UNSUPPORTED_SECRECY),
        PcsError::TicketHeld => Some(t::error_codes::TICKET_HELD),
        PcsError::ManifestMismatch => Some(t::error_codes::MANIFEST_MISMATCH),
        PcsError::SmallGroupNotConfirmed => Some(t::error_codes::SMALL_GROUP_NOT_CONFIRMED),
        PcsError::MemberNotHeld(_) => Some(t::error_codes::MEMBER_NOT_HELD),
        PcsError::MembershipCredentialRequired => {
            Some(t::error_codes::MEMBERSHIP_CREDENTIAL_REQUIRED)
        }
        PcsError::MembershipCredentialUnusable => {
            Some(t::error_codes::MEMBERSHIP_CREDENTIAL_UNUSABLE)
        }
        _ => None,
    };
    // Item 9: the member's key is found, and the caller's standing to act as it checked, before
    // anything is allocated.
    let member_did = doc.payload.get("member").and_then(Value::as_str);
    let member = match member_did {
        None => None,
        Some(did) => {
            match crate::operations::pcs_voter::PersonaTicketSigner::for_member(state, auth, did)
                .await
            {
                Ok(s) => Some(s),
                Err(e) => return refuse(&doc, e, codes),
            }
        }
    };
    // Item 9 (VTI-VOT-025): under a credential roll the member presents the membership
    // credential for `roll.memberOf` that they chose; under any other rule, and without
    // `member`, none is presented. Checked before anything is allocated.
    let credential = doc
        .payload
        .get("membershipCredential")
        .and_then(Value::as_str);
    let member_of = manifest["roll"]["memberOf"].as_str();
    let credential_roll = manifest["roll"]["rule"].as_str() == Some("credential");
    let presenter = match (credential_roll, member_did, credential) {
        (true, Some(m), Some(id)) => match MembershipPresenter::check(
            state,
            auth,
            id,
            m,
            member_of,
            PcsError::MembershipCredentialUnusable,
        )
        .await
        {
            Ok(p) => Some(p),
            Err(e) => return refuse(&doc, e, codes),
        },
        (true, Some(_), None) | (_, None, Some(_)) | (false, _, Some(_)) => {
            return refuse(&doc, PcsError::MembershipCredentialRequired, codes);
        }
        _ => None,
    };
    match crate::operations::pcs_voter::register(
        state,
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        &manifest,
        registration,
        member
            .as_ref()
            .map(|s| s as &dyn crate::operations::pcs_voter::TicketSigner),
        version,
        presenter.as_ref(),
    )
    .await
    {
        Ok(answer) => {
            let election = manifest["electionId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            audit(
                state,
                "pcs.voter.register",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            // Each version answers through its own response type: 0.3's and 0.2's
            // `ticketDocument` is a tickets/issue/0.1 request.
            match (served, version) {
                (TaskVersion::V0_5, _) if latest => respond::<t::Response>(&doc, answer),
                (TaskVersion::V0_5, _) => respond::<v0_6::Response>(&doc, answer),
                (_, TicketVersion::V0_3) => respond::<v0_5::Response>(&doc, answer),
                (_, TicketVersion::V0_1) => {
                    respond::<spec::voter::register::v0_3::Response>(&doc, answer)
                }
            }
        }
        Err(e) => refuse(&doc, e, codes),
    }
}

/// `vta/pcs/voter/accept/0.1`.
pub(super) async fn handle_voter_accept(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::voter::accept::v0_1 as t;
    let (context, community) = match voter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let election = str_of(&doc, "electionId").to_string();
    match crate::operations::pcs_voter::accept(
        state,
        &caller(auth),
        &context,
        &community,
        &election,
        &value_of(&doc, "parameters"),
        &value_of(&doc, "response"),
    )
    .await
    {
        Ok(answer) => {
            audit(
                state,
                "pcs.voter.accept",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            respond::<t::Response>(&doc, answer)
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::NoRequestInFlight => Some(t::error_codes::NO_REQUEST_IN_FLIGHT),
            PcsError::CredentialInvalid(_) => Some(t::error_codes::CREDENTIAL_INVALID),
            PcsError::ParametersInvalid(_) | PcsError::UnsupportedSuite(_) => {
                Some(t::error_codes::PARAMETERS_INVALID)
            }
            _ => None,
        }),
    }
}

/// `vta/pcs/vote/0.7` and 0.6, whose cast is a `voting/ballot/cast/0.2` request, whose manifest's
/// digest is taken by the rule recorded for the election, and which refuse a manifest without its
/// texts (VTI-VOT-014); and 0.4, 0.3 and 0.2 (a manifest without the
/// credential roll; under 0.2 a threshold of at least 10), read and answered as 0.4's types once
/// the spine has held the payload to its own version's schema.
#[allow(deprecated)] // vta/pcs/vote/0.2 – 0.6: still served
pub(super) async fn handle_vote(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::vote::{v0_4, v0_6, v0_7 as t};
    let latest = names::<t::Payload>(&doc);
    // 0.7 follows the rules of `voting/_shared/0.5`, as 0.6 does.
    let version = if latest {
        TaskVersion::V0_5
    } else {
        version_of::<v0_6::Payload>(&doc)
    };
    let preamble = match version {
        TaskVersion::Earlier => voter_preamble::<v0_4::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 if latest => voter_preamble::<t::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => voter_preamble::<v0_6::Payload>(state, auth, &doc).await,
    };
    let (context, community) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let manifest = value_of(&doc, "manifest");
    match crate::operations::pcs_voter::vote(
        state,
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        &manifest,
        &value_of(&doc, "ballot"),
        version,
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            // The election, and nothing that names the cast (VTI-VOT-100).
            let election = manifest["electionId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            audit(
                state,
                "pcs.vote",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            match version {
                TaskVersion::Earlier => respond::<v0_4::Response>(&doc, answer),
                TaskVersion::V0_5 if latest => respond::<t::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<v0_6::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::ManifestMismatch => Some(t::error_codes::MANIFEST_MISMATCH),
            PcsError::BallotInvalid(_) => Some(t::error_codes::BALLOT_INVALID),
            PcsError::NotOpen => Some(t::error_codes::NOT_OPEN),
            PcsError::ParametersInvalid(_) | PcsError::UnsupportedSuite(_) => {
                Some(t::error_codes::PARAMETERS_INVALID)
            }
            _ => None,
        }),
    }
}

/// `vta/pcs/voter/receipts/list/0.1`.
pub(super) async fn handle_voter_receipts_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::voter::receipts::list::v0_1 as t;
    let (context, community) = match voter_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let election = str_of(&doc, "electionId").to_string();
    match crate::operations::pcs_voter::receipts(state, auth, &context, &community, &election).await
    {
        Ok(answer) => {
            audit(
                state,
                "pcs.voter.receipts.list",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            respond::<t::Response>(&doc, answer)
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            _ => None,
        }),
    }
}

/// Refuse `doc` with `code`, and what else is `known` under the elections' namespace of `details`.
fn refuse_telling(
    doc: &TrustTask<Value>,
    code: &trust_tasks_rs::DeclaredErrorCode,
    why: String,
    known: Option<Value>,
) -> TrustTaskOutcome {
    let code = trust_tasks_rs::TrustTaskCode::Extended {
        slug: code.namespace().to_string(),
        local: code.local().to_string(),
    };
    let details = known.map(|known| json!({ crate::operations::pcs_voter::ELECTIONS_EXT: known }));
    super::helpers::reject_with_code(doc, code, why, details)
}

/// `vta/pcs/voter/receipt/0.2`, which recognises a committed cast by its board `entry` and checks its
/// `reveal`; and 0.1, whose schema admits neither.
#[allow(deprecated)] // vta/pcs/voter/receipt/0.1: still served
pub(super) async fn handle_voter_receipt(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_voter::ReceiptEvidence;
    use spec::voter::receipt::{v0_1, v0_2 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => voter_preamble::<v0_1::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => voter_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let election = str_of(&doc, "electionId").to_string();
    match crate::operations::pcs_voter::receipt(
        state,
        &context,
        &community,
        &election,
        ReceiptEvidence {
            receipt: &value_of(&doc, "receipt"),
            checkpoint: doc.payload.get("checkpoint"),
            inclusion: doc.payload.get("inclusion"),
            entry: doc.payload.get("entry"),
            reveal: doc.payload.get("reveal"),
            reveal_inclusion: doc.payload.get("revealInclusion"),
        },
        version,
    )
    .await
    {
        Ok(answer) => {
            audit(
                state,
                "pcs.voter.receipt",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            match version {
                TaskVersion::Earlier => respond::<v0_1::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(PcsError::ReceiptUnchecked {
            why,
            stored,
            status,
        }) => {
            let mut known = json!({ "stored": stored });
            if let Some(status) = status {
                known["onBoard"] = json!(matches!(status, "included" | "revealed"));
                known["status"] = json!(status);
            }
            refuse_telling(&doc, &t::error_codes::RECEIPT_INVALID, why, Some(known))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::ReceiptInvalid(_) => Some(t::error_codes::RECEIPT_INVALID),
            PcsError::EvidenceInvalid(_) => Some(t::error_codes::EVIDENCE_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/vote-encrypted/0.7` and 0.6, whose manifest's digest is taken by the rule recorded for
/// the election; and 0.5, 0.4 and 0.3 (a manifest without the credential roll; under 0.3 a
/// threshold of at least 10), read and answered as 0.5's types. 0.7's manifest is the whole one
/// only: a digest in place of a text is no member of its type (VTI-VOT-014). The key is formed
/// here, from the trustees' signed steps.
#[allow(deprecated)] // vta/pcs/vote-encrypted/0.3 – 0.6: still served
pub(super) async fn handle_vote_encrypted(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::vote_encrypted::{v0_5, v0_6, v0_7 as t};
    let latest = names::<t::Payload>(&doc);
    // 0.7 follows the rules of `voting/_shared/0.5`, as 0.6 does.
    let version = if latest {
        TaskVersion::V0_5
    } else {
        version_of::<v0_6::Payload>(&doc)
    };
    let preamble = match version {
        TaskVersion::Earlier => voter_preamble::<v0_5::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 if latest => voter_preamble::<t::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => voter_preamble::<v0_6::Payload>(state, auth, &doc).await,
    };
    let (context, community) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let manifest = value_of(&doc, "manifest");
    match crate::operations::pcs_voter::vote_encrypted(
        state,
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "parameters"),
        &manifest,
        &value_of(&doc, "ceremony"),
        &value_of(&doc, "ballot"),
        version,
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            // The election, and nothing that names the cast (VTI-VOT-100).
            let election = manifest["electionId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            audit(
                state,
                "pcs.vote",
                auth,
                &community,
                &context,
                Some(&election),
            )
            .await;
            match version {
                TaskVersion::Earlier => respond::<v0_5::Response>(&doc, answer),
                TaskVersion::V0_5 if latest => respond::<t::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<v0_6::Response>(&doc, answer),
            }
        }
        Err(PcsError::TrusteeReadAgain { why, vote_from }) => {
            let known = vote_from.map(|from| json!({ "voteFrom": from }));
            refuse_telling(&doc, &t::error_codes::ELECTION_KEY_INVALID, why, known)
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::NotFound => Some(t::error_codes::NOT_FOUND),
            PcsError::WrongLevel => Some(t::error_codes::WRONG_LEVEL),
            PcsError::ElectionKeyInvalid(_) => Some(t::error_codes::ELECTION_KEY_INVALID),
            // 0.5 and before have no code of their own for these two.
            PcsError::ManifestMismatch if version == TaskVersion::V0_5 => {
                Some(t::error_codes::MANIFEST_MISMATCH)
            }
            PcsError::ParametersInvalid(_) if version == TaskVersion::V0_5 => {
                Some(t::error_codes::PARAMETERS_INVALID)
            }
            PcsError::BallotInvalid(_) | PcsError::ManifestMismatch => {
                Some(t::error_codes::BALLOT_INVALID)
            }
            PcsError::NotOpen => Some(t::error_codes::NOT_OPEN),
            _ => None,
        }),
    }
}

/// The trustee tasks' common preamble: the capability, the payload against its schema, and
/// standing over the context (`vta/pcs/trustee/*` items 1 – 2).
async fn trustee_preamble<P: DeserializeOwned>(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<(String, String, String), TrustTaskOutcome> {
    require_capability(state, auth, doc, Capability::PcsTrustee, "pcs trustee").await?;
    parse_payload::<P>(doc)?;
    let context = str_of(doc, "contextId").to_string();
    require_context(doc, auth, &context)?;
    Ok((
        context,
        str_of(doc, "community").to_string(),
        str_of(doc, "trustee").to_string(),
    ))
}

/// The election a deal, keys or justify request is for. Before 0.6 it is the manifest's own; from
/// 0.6 the request's, which the manifest must agree with (item 4).
fn election_manifest<'a>(
    doc: &'a TrustTask<Value>,
    manifest: &'a Value,
    version: TaskVersion,
) -> crate::operations::pcs_trustee::ElectionManifest<'a> {
    crate::operations::pcs_trustee::ElectionManifest {
        election_id: match version {
            TaskVersion::Earlier => manifest["electionId"].as_str().unwrap_or_default(),
            TaskVersion::V0_5 => str_of(doc, "electionId"),
        },
        manifest,
        version,
    }
}

async fn trustee_audit(
    state: &AppState,
    action: &str,
    auth: &AuthClaims,
    community: &str,
    context: &str,
    doc: &TrustTask<Value>,
) {
    let election = str_of(doc, "electionId").to_string();
    audit(state, action, auth, community, context, Some(&election)).await;
}

/// `vta/pcs/trustee/enrol/0.5`, which records the rules the election runs under (item 4); and 0.4,
/// 0.3 and 0.2, which enrol in an election registered before `voting/election/register/0.5` (0.3
/// and 0.2 with a manifest without the credential roll), read and answered as 0.4's types.
#[allow(deprecated)] // vta/pcs/trustee/enrol/0.2 – 0.4: still served
pub(super) async fn handle_trustee_enrol(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_trustee::Enrolment;
    use spec::trustee::enrol::{v0_4, v0_5 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => trustee_preamble::<v0_4::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => trustee_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community, trustee) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let manifest = value_of(&doc, "manifest");
    let enrolment = match version {
        TaskVersion::Earlier => Enrolment::Earlier,
        TaskVersion::V0_5 => Enrolment::V0_5 {
            election_id: str_of(&doc, "electionId"),
            manifest_digest: doc.payload.get("manifestDigest").and_then(Value::as_str),
            crowd_floor: doc.payload.get("crowdFloor").and_then(Value::as_u64),
        },
    };
    match crate::operations::pcs_trustee::enrol(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        &caller(auth),
        auth,
        &context,
        &community,
        &trustee,
        &manifest,
        enrolment,
    )
    .await
    {
        Ok(answer) => {
            trustee_audit(state, "pcs.trustee.enrol", auth, &community, &context, &doc).await;
            match version {
                TaskVersion::Earlier => respond::<v0_4::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            PcsError::NotTrustee => Some(t::error_codes::NOT_TRUSTEE),
            PcsError::ManifestMismatch => Some(t::error_codes::MANIFEST_MISMATCH),
            PcsError::RulesNotStated => Some(t::error_codes::RULES_NOT_STATED),
            _ => None,
        }),
    }
}

/// `vta/pcs/trustee/deal/0.6`, whose manifest's digest is taken by the rule recorded at enrolment;
/// and 0.5, 0.4 and 0.3 (a manifest without the credential roll), read and answered as 0.5's
/// types.
#[allow(deprecated)] // vta/pcs/trustee/deal/0.3 – 0.5: still served
pub(super) async fn handle_trustee_deal(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::trustee::deal::{v0_5, v0_6 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => trustee_preamble::<v0_5::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => trustee_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community, trustee) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::operations::pcs_trustee::deal_task(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        &caller(auth),
        auth,
        &context,
        &community,
        &trustee,
        election_manifest(&doc, &value_of(&doc, "manifest"), version),
        &value_of(&doc, "ceremony"),
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            trustee_audit(state, "pcs.trustee.deal", auth, &community, &context, &doc).await;
            match version {
                TaskVersion::Earlier => respond::<v0_5::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            PcsError::ElectionChanged if version == TaskVersion::V0_5 => {
                Some(t::error_codes::MANIFEST_MISMATCH)
            }
            PcsError::NotEnrolled | PcsError::ElectionChanged => Some(t::error_codes::NOT_ENROLLED),
            PcsError::CeremonyInvalid(_) => Some(t::error_codes::CEREMONY_INVALID),
            PcsError::CeremonyChanged => Some(t::error_codes::CEREMONY_CHANGED),
            _ => None,
        }),
    }
}

/// `vta/pcs/trustee/keys/0.6`, whose manifest's digest is taken by the rule recorded at enrolment;
/// and 0.5, 0.4 and 0.3 (a manifest without the credential roll), read and answered as 0.5's
/// types.
#[allow(deprecated)] // vta/pcs/trustee/keys/0.3 – 0.5: still served
pub(super) async fn handle_trustee_keys(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::trustee::keys::{v0_5, v0_6 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => trustee_preamble::<v0_5::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => trustee_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community, trustee) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::operations::pcs_trustee::keys(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        &caller(auth),
        auth,
        &context,
        &community,
        &trustee,
        election_manifest(&doc, &value_of(&doc, "manifest"), version),
        &value_of(&doc, "ceremony"),
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            trustee_audit(state, "pcs.trustee.keys", auth, &community, &context, &doc).await;
            match version {
                TaskVersion::Earlier => respond::<v0_5::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            PcsError::ElectionChanged if version == TaskVersion::V0_5 => {
                Some(t::error_codes::MANIFEST_MISMATCH)
            }
            PcsError::NotEnrolled | PcsError::ElectionChanged => Some(t::error_codes::NOT_ENROLLED),
            PcsError::KeyMismatch => Some(t::error_codes::KEY_MISMATCH),
            PcsError::CeremonyInvalid(_) => Some(t::error_codes::CEREMONY_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/trustee/justify/0.6`, whose manifest's digest is taken by the rule recorded at enrolment;
/// and 0.5, 0.4 and 0.3 (a manifest without the credential roll), read and answered as 0.5's
/// types.
#[allow(deprecated)] // vta/pcs/trustee/justify/0.3 – 0.5: still served
pub(super) async fn handle_trustee_justify(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::trustee::justify::{v0_5, v0_6 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => trustee_preamble::<v0_5::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => trustee_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community, trustee) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    let recipient = doc.payload["recipient"].as_u64().unwrap_or_default() as u32;
    match crate::operations::pcs_trustee::justify(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        &caller(auth),
        auth,
        &context,
        &community,
        &trustee,
        election_manifest(&doc, &value_of(&doc, "manifest"), version),
        &value_of(&doc, "ceremony"),
        recipient,
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            trustee_audit(
                state,
                "pcs.trustee.justify",
                auth,
                &community,
                &context,
                &doc,
            )
            .await;
            match version {
                TaskVersion::Earlier => respond::<v0_5::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            PcsError::NoDealing | PcsError::NotEnrolled => Some(t::error_codes::NO_DEALING),
            PcsError::ElectionChanged if version == TaskVersion::V0_5 => {
                Some(t::error_codes::MANIFEST_MISMATCH)
            }
            PcsError::CeremonyInvalid(_) => Some(t::error_codes::CEREMONY_INVALID),
            PcsError::NoComplaint => Some(t::error_codes::NO_COMPLAINT),
            _ => None,
        }),
    }
}

/// `vta/pcs/trustee/read/0.5`: `voting/trustees/status/0.2` or `voting/election/show/0.5`,
/// signed as the trustee (items 3 – 5); 0.4, which signs `voting/trustees/status/0.1`, as those
/// before it do, or `voting/election/show/0.4`; 0.3, which signs `voting/election/show/0.3`; and 0.2,
/// which signs `voting/election/show/0.2` — the one difference between them. Keeps nothing, so
/// it is not audited, as `voter/read` is not.
#[allow(deprecated)] // vta/pcs/trustee/read/0.2 – 0.4 and the reads they sign: still served
pub(super) async fn handle_trustee_read(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::trustee::read::v0_5 as t;
    use vti_specs::voting::{
        election::show::{v0_2 as show_0_2, v0_3 as show_0_3, v0_4 as show_0_4, v0_5 as show},
        trustees::status::{v0_1 as status_0_1, v0_2 as status},
    };
    let (_context, community, trustee) =
        match trustee_preamble::<t::Payload>(state, auth, &doc).await {
            Ok(v) => v,
            Err(r) => return r,
        };
    let signs_show_0_2 = names::<spec::trustee::read::v0_2::Payload>(&doc);
    let signs_show_0_3 = names::<spec::trustee::read::v0_3::Payload>(&doc);
    let signs_show_0_4 = names::<spec::trustee::read::v0_4::Payload>(&doc);
    let election_show = if signs_show_0_2 {
        <show_0_2::Payload as trust_tasks_rs::Payload>::TYPE_URI
    } else if signs_show_0_3 {
        <show_0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI
    } else if signs_show_0_4 {
        <show_0_4::Payload as trust_tasks_rs::Payload>::TYPE_URI
    } else {
        <show::Payload as trust_tasks_rs::Payload>::TYPE_URI
    };
    let trustees_status = if signs_show_0_2 || signs_show_0_3 || signs_show_0_4 {
        <status_0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI
    } else {
        <status::Payload as trust_tasks_rs::Payload>::TYPE_URI
    };
    match crate::operations::pcs_trustee::sign_read(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        auth,
        &trustee,
        &community,
        str_of(&doc, "electionId"),
        str_of(&doc, "ballotBox"),
        str_of(&doc, "read"),
        trustees_status,
        election_show,
    )
    .await
    {
        // Each version answers through its own response type, naming the show it signs.
        Ok(document) if signs_show_0_2 => {
            respond::<spec::trustee::read::v0_2::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if signs_show_0_3 => {
            respond::<spec::trustee::read::v0_3::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) if signs_show_0_4 => {
            respond::<spec::trustee::read::v0_4::Response>(&doc, json!({ "document": document }))
        }
        Ok(document) => respond::<t::Response>(&doc, json!({ "document": document })),
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            _ => None,
        }),
    }
}

/// `vta/pcs/trustee/decrypt/0.3`: only the targets the community authorized, once, and only with its
/// signed count of the tickets it issued at or above the crowd floor; and 0.2, for an election
/// enrolled in as registered before `voting/election/register/0.5` and for no other.
#[allow(deprecated)] // vta/pcs/trustee/decrypt/0.2: still served
pub(super) async fn handle_trustee_decrypt(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_trustee::TicketCount;
    use spec::trustee::decrypt::{v0_2, v0_3 as t};
    let version = version_of::<t::Payload>(&doc);
    let preamble = match version {
        TaskVersion::Earlier => trustee_preamble::<v0_2::Payload>(state, auth, &doc).await,
        TaskVersion::V0_5 => trustee_preamble::<t::Payload>(state, auth, &doc).await,
    };
    let (context, community, trustee) = match preamble {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::operations::pcs_trustee::decrypt(
        &crate::operations::pcs_trustee::TrusteeDeps::of(state),
        auth,
        &context,
        &community,
        str_of(&doc, "electionId"),
        &trustee,
        &value_of(&doc, "targets"),
        &value_of(&doc, "authorization"),
        match version {
            TaskVersion::Earlier => TicketCount::NotAsked,
            TaskVersion::V0_5 => TicketCount::Given(doc.payload.get("ticketCount")),
        },
        crate::clock::now(),
    )
    .await
    {
        Ok(answer) => {
            trustee_audit(
                state,
                "pcs.trustee.decrypt",
                auth,
                &community,
                &context,
                &doc,
            )
            .await;
            match version {
                TaskVersion::Earlier => respond::<v0_2::Response>(&doc, answer),
                TaskVersion::V0_5 => respond::<t::Response>(&doc, answer),
            }
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::TrusteeNotHeld(_) => Some(t::error_codes::TRUSTEE_NOT_HELD),
            PcsError::KeyNotHeld => Some(t::error_codes::KEY_NOT_HELD),
            PcsError::AuthorizationInvalid(_) => Some(t::error_codes::AUTHORIZATION_INVALID),
            PcsError::AlreadyDecrypted => Some(t::error_codes::ALREADY_DECRYPTED),
            PcsError::BelowCrowdFloor(_) => Some(t::error_codes::BELOW_CROWD_FLOOR),
            PcsError::BelowTextThreshold(_) => Some(t::error_codes::BELOW_TEXT_THRESHOLD),
            _ => None,
        }),
    }
}

#[cfg(test)]
#[path = "pcs_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "pcs_voter_tests.rs"]
mod voter_tests;

#[cfg(test)]
#[path = "pcs_trustee_tests.rs"]
mod trustee_tests;

#[cfg(test)]
#[path = "pcs_election_0_5_tests.rs"]
mod election_0_5_tests;

// ─── The member's events engine (`vta/pcs/member/*`, VTI-EVT-212 – 215, 230) ────────────────

/// Capability, payload and context for a member events task. The engine holds a key the member
/// takes part anonymously with, as the voter role does, so it is gated on `pcs-voter`.
async fn member_preamble<P: DeserializeOwned>(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
) -> Result<(String, String), TrustTaskOutcome> {
    require_capability(state, auth, doc, Capability::PcsVoter, "pcs voter").await?;
    parse_payload::<P>(doc)?;
    let context = str_of(doc, "contextId").to_string();
    require_context(doc, auth, &context)?;
    Ok((context, str_of(doc, "community").to_string()))
}

/// `vta/pcs/member/enrol-request/0.1`: the blinded class requests, as a signed
/// `vtc/events/classes/enrol` request for the client to send unchanged. Superseded by 0.2,
/// still served.
#[allow(deprecated)]
pub(super) async fn handle_member_enrol_request(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::member::enrol_request::v0_1 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let classes: Vec<String> = doc.payload["classes"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    match crate::operations::pcs_member::enrol_request(
        state,
        &caller(auth),
        auth,
        &context,
        &community,
        str_of(&doc, "memberDid"),
        &value_of(&doc, "parameters"),
        &classes,
    )
    .await
    {
        Ok(document) => {
            audit(
                state,
                "pcs.member.enrol_request",
                auth,
                &community,
                &context,
                None,
            )
            .await;
            respond::<t::Response>(&doc, json!({ "document": document }))
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::MemberUnknown(_) => Some(t::error_codes::MEMBER_UNKNOWN),
            PcsError::ClassNotOffered(_) => Some(t::error_codes::CLASS_NOT_OFFERED),
            _ => None,
        }),
    }
}

/// `vta/pcs/member/enrol-request/0.2`: as 0.1 given `classes`; given `form`, the blinded request
/// for an anonymous feedback form's class, as a signed `vtc/events/feedback/enrol` request —
/// as `signAs` or the member, or on an anonymous event by a key made for it alone with an
/// attestation under the registration's tag (VTI-EVT-295). Audited by community alone.
pub(super) async fn handle_member_enrol_request_v0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::member::enrol_request::v0_2 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let codes = |e: &PcsError| match e {
        PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
        PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
        PcsError::MemberUnknown(_) => Some(t::error_codes::MEMBER_UNKNOWN),
        PcsError::ClassNotOffered(_) => Some(t::error_codes::CLASS_NOT_OFFERED),
        PcsError::NotAnonymousForm => Some(t::error_codes::NOT_ANONYMOUS_FORM),
        PcsError::PersonaUnknown(_) => Some(t::error_codes::PERSONA_UNKNOWN),
        PcsError::NoCredential => Some(t::error_codes::NO_CREDENTIAL),
        _ => None,
    };
    let made = match doc.payload.get("form").filter(|f| !f.is_null()) {
        Some(form) => {
            crate::operations::pcs_member::enrol_request_form(
                state,
                &caller(auth),
                auth,
                &context,
                &community,
                str_of(&doc, "memberDid"),
                &value_of(&doc, "parameters"),
                form,
                doc.payload.get("signAs").and_then(Value::as_str),
                doc.payload.get("event").filter(|e| !e.is_null()),
            )
            .await
        }
        None => {
            let classes: Vec<String> = doc.payload["classes"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            crate::operations::pcs_member::enrol_request(
                state,
                &caller(auth),
                auth,
                &context,
                &community,
                str_of(&doc, "memberDid"),
                &value_of(&doc, "parameters"),
                &classes,
            )
            .await
        }
    };
    match made {
        Ok(document) => {
            audit(
                state,
                "pcs.member.enrol_request",
                auth,
                &community,
                &context,
                None,
            )
            .await;
            respond::<t::Response>(&doc, json!({ "document": document }))
        }
        Err(e) => refuse(&doc, e, codes),
    }
}

/// `vta/pcs/member/enrol-accept/0.2`: as 0.1, or the answer to `vtc/events/feedback/enrol` —
/// the form's credential, kept until the form closes (VTI-EVT-295).
pub(super) async fn handle_member_enrol_accept_v0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::member::enrol_accept::v0_2 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    match crate::operations::pcs_member::enrol_accept(
        state,
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "response"),
    )
    .await
    {
        Ok(held) => {
            audit(
                state,
                "pcs.member.enrol_accept",
                auth,
                &community,
                &context,
                None,
            )
            .await;
            respond::<t::Response>(&doc, held)
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::NoEnrolmentPending => Some(t::error_codes::NO_ENROLMENT_PENDING),
            PcsError::PreCredentialInvalid(_) => Some(t::error_codes::PRE_CREDENTIAL_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/member/enrol-accept/0.1`: unblind the community's answer into class credentials.
/// Superseded by 0.2, still served; a feedback form's answer is 0.2's alone.
#[allow(deprecated)]
pub(super) async fn handle_member_enrol_accept(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::member::enrol_accept::v0_1 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if doc.payload.pointer("/response/formId").is_some() {
        return refuse(
            &doc,
            PcsError::ParametersInvalid(
                "a feedback form's credential is accepted with vta/pcs/member/enrol-accept/0.2"
                    .into(),
            ),
            |e| match e {
                PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
                _ => None,
            },
        );
    }
    match crate::operations::pcs_member::enrol_accept(
        state,
        &caller(auth),
        &context,
        &community,
        &value_of(&doc, "response"),
    )
    .await
    {
        Ok(held) => {
            audit(
                state,
                "pcs.member.enrol_accept",
                auth,
                &community,
                &context,
                None,
            )
            .await;
            respond::<t::Response>(&doc, held)
        }
        Err(e) => refuse(&doc, e, |e| match e {
            PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
            PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
            PcsError::NoEnrolmentPending => Some(t::error_codes::NO_ENROLMENT_PENDING),
            PcsError::PreCredentialInvalid(_) => Some(t::error_codes::PRE_CREDENTIAL_INVALID),
            _ => None,
        }),
    }
}

/// `vta/pcs/member/attest/0.1`: the anonymous or persona document, with its attestation to the
/// event's identity. Audited without the event, the tag or the persona: the row says only that
/// the member's engine attested for this community. Superseded by 0.2, still served for the
/// clients that send it; it declares no board operation.
#[allow(deprecated)] // 0.1 is still served beside 0.2
pub(super) async fn handle_member_attest(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_member::Operation;
    use spec::member::attest::v0_1 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let codes = |e: &PcsError| match e {
        PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
        PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
        PcsError::NoCredential => Some(t::error_codes::NO_CREDENTIAL),
        PcsError::PersonaUnknown(_) => Some(t::error_codes::PERSONA_UNKNOWN),
        PcsError::OperationInvalid(_) => Some(t::error_codes::OPERATION_INVALID),
        _ => None,
    };
    let Some(operation) = Operation::parse(str_of(&doc, "operation")) else {
        return refuse(
            &doc,
            PcsError::OperationInvalid("unknown operation".into()),
            codes,
        );
    };
    member_attest(
        state,
        auth,
        &doc,
        context,
        community,
        operation,
        |o| respond::<t::Response>(&doc, o),
        codes,
    )
    .await
}

/// `vta/pcs/member/attest/0.2`: as 0.1, and the attestation for a post to an anonymous event's
/// board — `vtc/boards/anonymous/{propose,note,withdraw}` (VTI-EVT-253) — bound to the board
/// operation, the document's `id` and a key made for that document alone. Refused
/// `notAnonymous` for a board whose event's roster is not `anonymous`. The engine never sends
/// the document: the client carries it, as it does an anonymous registration (VTI-EVT-214).
pub(super) async fn handle_member_attest_v0_2(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::operations::pcs_member::Operation;
    use spec::member::attest::v0_2 as t;
    let (context, community) = match member_preamble::<t::Payload>(state, auth, &doc).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let codes = |e: &PcsError| match e {
        PcsError::UnsupportedSuite(_) => Some(t::error_codes::UNSUPPORTED_SUITE),
        PcsError::ParametersInvalid(_) => Some(t::error_codes::PARAMETERS_INVALID),
        PcsError::NoCredential => Some(t::error_codes::NO_CREDENTIAL),
        PcsError::PersonaUnknown(_) => Some(t::error_codes::PERSONA_UNKNOWN),
        PcsError::OperationInvalid(_) => Some(t::error_codes::OPERATION_INVALID),
        PcsError::NotAnonymous => Some(t::error_codes::NOT_ANONYMOUS),
        PcsError::NotAnonymousForm => Some(t::error_codes::NOT_ANONYMOUS_FORM),
        _ => None,
    };
    let named = str_of(&doc, "operation");
    // Processing item 2: a `feedbackAnswer` for a form that is not `anonymous` is answered by
    // the form's own task, whatever this engine makes — said before anything else.
    if named == "feedbackAnswer"
        && doc
            .payload
            .pointer("/form/mode")
            .and_then(Value::as_str)
            .is_some_and(|m| m != "anonymous")
    {
        return refuse(&doc, PcsError::NotAnonymousForm, codes);
    }
    // An anonymous feedback answer (VTI-EVT-295): attested to the form's identity under the
    // form's class credential, never the event's.
    if named == "feedbackAnswer" {
        let Some(form) = doc.payload.get("form").filter(|f| !f.is_null()) else {
            return refuse(
                &doc,
                PcsError::OperationInvalid("`feedbackAnswer` names the form".into()),
                codes,
            );
        };
        return match crate::operations::pcs_member::attest_feedback(
            state,
            &caller(auth),
            &context,
            &community,
            form,
            &value_of(&doc, "payload"),
        )
        .await
        {
            Ok((document, tag)) => {
                audit(state, "pcs.member.attest", auth, &community, &context, None).await;
                respond::<t::Response>(&doc, json!({ "document": document, "tag": tag }))
            }
            Err(e) => refuse(&doc, e, codes),
        };
    }
    let Some(operation) = Operation::parse_v0_2(named) else {
        return refuse(
            &doc,
            PcsError::OperationInvalid("unknown operation".into()),
            codes,
        );
    };
    // Processing item 1: every operation but `feedbackAnswer` names the event.
    if doc.payload.get("event").is_none_or(Value::is_null) {
        return refuse(
            &doc,
            PcsError::OperationInvalid(format!("`{named}` names the event")),
            codes,
        );
    }
    member_attest(
        state,
        auth,
        &doc,
        context,
        community,
        operation,
        |o| respond::<t::Response>(&doc, o),
        codes,
    )
    .await
}

/// The body both attest versions share: build, attest, sign, audit by community alone.
#[allow(clippy::too_many_arguments)]
async fn member_attest(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    context: String,
    community: String,
    operation: crate::operations::pcs_member::Operation,
    answer: impl FnOnce(Value) -> TrustTaskOutcome,
    codes: impl Fn(&PcsError) -> Option<DeclaredErrorCode>,
) -> TrustTaskOutcome {
    match crate::operations::pcs_member::attest(
        state,
        &caller(auth),
        auth,
        &context,
        &community,
        &value_of(doc, "event"),
        operation,
        &value_of(doc, "payload"),
        doc.payload.get("personaDid").and_then(Value::as_str),
    )
    .await
    {
        Ok((document, tag)) => {
            audit(state, "pcs.member.attest", auth, &community, &context, None).await;
            answer(json!({ "document": document, "tag": tag }))
        }
        Err(e) => refuse(doc, e, codes),
    }
}

#[cfg(test)]
#[path = "pcs_member_tests.rs"]
mod member_tests;
