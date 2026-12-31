//! The community schema store (Phase 2 §8), served on the spine as
//! `vtc/schemas/{register,list,show,delete}/0.1`,
//! `vtc/schemas/accepts/{register,list,show}/0.2` and
//! `vtc/schemas/accepts/delete/0.1`
//! (`trust_tasks::surface_tasks`). There is no REST route; these are the
//! operations the spine calls.
//!
//! CRUD over two registries living in the `schemas` keyspace:
//!
//! - **Per-type schemas** (`/v1/schemas`) — the Issues / Accepts
//!   [`SchemaEntry`] registry: each credential type the community mints or
//!   recognises, bound to a DTG catalog type + an optional JSON Schema.
//! - **Accepts criteria** — the community's join criteria
//!   ([`AcceptsCriterion`]): each an admission mode and the requirements it
//!   states, a DCQL query over the per-type registry among them.
//!
//! Every task is an administrator's (the old routes' `AdminAuth`). Registering a per-type schema with
//! a `credentialSchema` validates that the schema is itself a well-formed JSON
//! Schema; registering an Accepts criterion validates the DCQL query and that
//! every type it references is registered (in [`store_accepts`]).

use serde_json::Value as JsonValue;
use std::time::SystemTime;
use tracing::info;
use vtc_audit::{AuditEvent, SchemaChangeData};
use vti_common::error::AppError;

use crate::schemas::{
    AcceptsCriterion, SchemaEntry, SchemaKind, TYPE_URI_MAX_BYTES, delete_accepts, delete_schema,
    get_accepts, get_schema, store_accepts, store_schema,
};
use crate::server::AppState;

// ─── Per-type schema registry (Issues / Accepts) ─────────

/// `vtc/schemas/register/0.1` — register (or update) a per-type schema entry.
pub(crate) async fn register_inner(
    state: &AppState,
    actor: &str,
    body: vti_specs::vtc::schemas::register::v0_1::Payload,
) -> Result<SchemaEntry, AppError> {
    let kind: SchemaKind = crate::wire::read_as("kind", &body.kind)?;
    let credential_schema = body.credential_schema.map(|s| JsonValue::Object(s.0));
    let uri = body.type_uri.trim();
    if uri.is_empty() {
        return Err(AppError::Validation("type_uri cannot be empty".into()));
    }
    if uri.len() > TYPE_URI_MAX_BYTES {
        return Err(AppError::Validation(format!(
            "type_uri exceeds {TYPE_URI_MAX_BYTES} bytes"
        )));
    }
    // A credentialSchema, when present, must be a well-formed JSON Schema.
    if let Some(schema) = &credential_schema {
        jsonschema::validator_for(schema)
            .map_err(|e| AppError::Validation(format!("invalid credentialSchema: {e}")))?;
    }

    let entry = SchemaEntry {
        type_uri: uri.to_string(),
        dtg_type: body.dtg_type.map(String::from),
        credential_schema,
        kind,
        description: body.description.map(String::from),
        created_at: SystemTime::now(),
        created_by_did: actor.to_string(),
    };
    store_schema(&state.schemas_ks, &entry).await?;
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                None,
                AuditEvent::SchemaRegistered(SchemaChangeData {
                    id: uri.to_string(),
                    kind: "schema".into(),
                    admission: None,
                }),
            )
            .await?;
    }
    info!(type_uri = %uri, kind = ?entry.kind, by = %actor, "schema registered");
    Ok(entry)
}

/// `DELETE /v1/schemas/{type_uri}` — remove a registered schema.
pub(crate) async fn delete_inner(
    state: &AppState,
    actor: &str,
    type_uri: &str,
) -> Result<String, AppError> {
    if get_schema(&state.schemas_ks, type_uri).await?.is_none() {
        return Err(AppError::NotFound(format!("schema `{type_uri}` not found")));
    }
    delete_schema(&state.schemas_ks, type_uri).await?;
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                None,
                AuditEvent::SchemaDeleted(SchemaChangeData {
                    id: type_uri.to_string(),
                    kind: "schema".into(),
                    admission: None,
                }),
            )
            .await?;
    }
    info!(type_uri = %type_uri, by = %actor, "schema deleted");
    Ok(type_uri.to_string())
}

// ─── Accepts criteria (the join criteria) ────────────────

/// Register (or replace) an Accepts criterion, already shaped by the
/// `vtc/schemas/accepts/register/0.2` handler. Its query is validated and every
/// referenced type checked against the registry by [`store_accepts`].
///
/// Stored as given — no requirement added, none dropped, its `admission`
/// unchanged — with the caller and the time recorded.
pub(crate) async fn register_accepts_inner(
    state: &AppState,
    actor: &str,
    mut criterion: AcceptsCriterion,
) -> Result<AcceptsCriterion, AppError> {
    let id = criterion.id.trim().to_string();
    if id.is_empty() {
        return Err(AppError::Validation(
            "accepts criterion id cannot be empty".into(),
        ));
    }
    // A criterion that counts statements of a type the community does not
    // recognise could never be satisfied — refuse it here, where the operator
    // can act on the error, rather than at an applicant's submit.
    if let Some(vetting) = &criterion.vetting
        && !crate::endorsement_types::storage::type_exists(
            &state.endorsement_types_ks,
            &vetting.statement_type,
        )
        .await?
    {
        return Err(AppError::Validation(format!(
            "vetting.statementType `{}` is not a registered endorsement type — register it \
             with vtc/endorsement-types/register first",
            vetting.statement_type.as_str()
        )));
    }
    criterion.id = id.clone();
    criterion.created_at = SystemTime::now();
    criterion.created_by_did = actor.to_string();
    // The register payload has no member for the hidden-vetting parameters —
    // they are written by `vtc/vetting/hidden/publish` and removed by
    // withdrawing them — so a replacement built from it always arrives without
    // them. Kept, like `position`, or every edit made in the console would
    // silently turn hidden vetting off. Dropped only when the replacement asks
    // for no vetting, since the parameters qualify a criterion's vetting and
    // publish refuses a criterion without it (`hidden/publish:noVetting`).
    if criterion.hidden_vetting.is_none()
        && let Some(existing) = crate::schemas::accepts::get_accepts(&state.schemas_ks, &id).await?
        && let Some(hidden) = existing.hidden_vetting
    {
        if criterion.vetting.is_some() {
            criterion.hidden_vetting = Some(hidden);
        } else {
            info!(
                id = %id,
                by = %actor,
                "accepts criterion no longer asks for vetting; its hidden-vetting parameters are dropped with it"
            );
        }
    }
    let criterion = store_accepts(&state.schemas_ks, &criterion).await?;
    match crate::credentials::statement_rule::StatementRule::load(state).await {
        Ok(rule) => {
            crate::schemas::warn_about_criterion(&criterion, &rule);
        }
        Err(e) => tracing::warn!(id = %id, error = %e,
            "could not check what an accepts criterion asks for"),
    }
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                None,
                AuditEvent::SchemaRegistered(SchemaChangeData {
                    id: id.clone(),
                    kind: "accepts".into(),
                    admission: Some(criterion.admission.as_str().into()),
                }),
            )
            .await?;
    }
    info!(
        id = %id,
        admission = criterion.admission.as_str(),
        by = %actor,
        "accepts criterion registered"
    );
    Ok(criterion)
}

/// Remove an Accepts criterion.
pub(crate) async fn delete_accepts_inner(
    state: &AppState,
    actor: &str,
    id: &str,
) -> Result<String, AppError> {
    if get_accepts(&state.schemas_ks, id).await?.is_none() {
        return Err(AppError::NotFound(format!(
            "accepts criterion `{id}` not found"
        )));
    }
    delete_accepts(&state.schemas_ks, id).await?;
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                actor,
                None,
                AuditEvent::SchemaDeleted(SchemaChangeData {
                    id: id.to_string(),
                    kind: "accepts".into(),
                    admission: None,
                }),
            )
            .await?;
    }
    info!(id = %id, by = %actor, "accepts criterion deleted");
    Ok(id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::{Admission, CredentialIssuers};
    use crate::test_support::{CapturedWarnings, build_test_vtc};
    use serde_json::json;

    /// Registering a criterion, and replacing it, says what it asks for that the
    /// community has not registered.
    #[tokio::test]
    async fn registering_a_criterion_warns_about_an_unregistered_predicate() {
        let vtc = build_test_vtc().await;
        let own = "https://community.example/predicates/at-registration/1";
        crate::endorsement_types::seed_defaults(&vtc.state.endorsement_types_ks)
            .await
            .unwrap();
        crate::schemas::seed_default_issues(&vtc.state.schemas_ks)
            .await
            .unwrap();
        for (asked, warned) in [
            (own, true),
            (dtg_credentials::ENDORSES_V1, false),
            (own, true),
        ] {
            let mut c = AcceptsCriterion::new("residents", Admission::Automatic, "did:key:zAdmin");
            c.query = Some(json!({ "credentials": [{
                "id": "s", "format": "dc+sd-jwt", "meta": { "vct_values": ["MembershipCredential"] },
                "claims": [{ "path": ["predicate"], "values": [asked] }]
            }] }));
            c.credential_issuers = Some(CredentialIssuers::Any);
            let logs = CapturedWarnings::start();
            register_accepts_inner(&vtc.state, "did:key:zAdmin", c)
                .await
                .unwrap();
            let logs = logs.text();
            assert_eq!(logs.contains(own), warned, "{asked}: {logs}");
            let bbs = cfg!(feature = "bbs");
            assert_eq!(logs.contains("pseudonym proof"), bbs, "{logs}");
        }
    }
}
