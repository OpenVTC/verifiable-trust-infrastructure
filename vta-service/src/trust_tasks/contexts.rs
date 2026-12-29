//! Contexts slice trust-task handlers.
//!
//! Mirrors the legacy REST `/contexts/*` routes. Auth: any
//! authenticated caller for list/get; admin for update-did;
//! super-admin for create/update/preview-delete/delete.

use super::helpers::TrustTaskOutcome;
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vta_sdk::protocols::context_management::create::CreateContextBody;
use vta_sdk::protocols::context_management::delete::DeleteContextPreviewBody;
use vta_sdk::protocols::context_management::get::GetContextBody;
use vta_sdk::protocols::context_management::list::ListContextsBody;
use vta_sdk::protocols::context_management::update::UpdateContextBody;
use vti_specs::vta::contexts::delete::v1_2::Payload as DeletePayload;
use vti_specs::vta::contexts::update_did::v1_2::Payload as UpdateDidPayload;

use crate::auth::AuthClaims;
use crate::operations;
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, app_error_to_reject, parse_payload, reject_with_code, success_response,
};

/// The task's own slug, read off the document rather than written down, so an
/// extended code can only ever name the task that emitted it.
fn slug_from_doc(doc: &TrustTask<Value>) -> String {
    doc.type_uri
        .to_string()
        .strip_prefix("https://trusttasks.org/spec/")
        .and_then(|rest| rest.rsplit_once('/'))
        .map(|(slug, _ver)| slug.to_string())
        .unwrap_or_else(|| "vta/contexts/delete".to_string())
}

fn ext(slug: &str, local: &str) -> trust_tasks_rs::TrustTaskCode {
    trust_tasks_rs::TrustTaskCode::new_extended(slug, local)
        .expect("contexts extended code is grammar-valid")
}

/// Reject a context operation with the error code its own specification
/// declares.
///
/// One function for the whole family, because the slug is read off the
/// document: the same match answers `vta/contexts/get:notFound`,
/// `vta/contexts/update:notFound`, `vta/contexts/create:parentNotFound` and
/// `vta/contexts/delete:notEmpty` depending only on which task is being
/// served. A per-handler mapping would be six copies of this, and the sixth
/// would be the one that drifts.
fn reject_context_error(
    doc: &TrustTask<Value>,
    e: operations::contexts::ContextError,
) -> TrustTaskOutcome {
    use operations::contexts::ContextError;
    let slug = slug_from_doc(doc);
    match e {
        // Deliberately says nothing about whether the id exists. That is the
        // point of the code: `vta/contexts/get` states that it "does not
        // distinguish 'does not exist' from 'exists but not yours'", and a
        // message that distinguished them would put back exactly what the
        // conflation removes.
        ContextError::Unreachable => reject_with_code(
            doc,
            ext(&slug, "notFound"),
            "no context with that id is reachable by this caller",
            None,
        ),
        ContextError::ParentUnreachable => reject_with_code(
            doc,
            ext(&slug, "parentNotFound"),
            "no context with that parent id is reachable by this caller",
            None,
        ),
        ContextError::NotEmpty(holds) => reject_with_code(
            doc,
            ext(&slug, "notEmpty"),
            format!(
                "context holds {}; retry with force to delete the whole subtree, or preview it \
                 first",
                holds.summary()
            ),
            // The counts machine-readably, so a consumer can decide without
            // parsing the sentence above. `subContexts` is the one that
            // changes what the operator is agreeing to.
            Some(serde_json::json!({
                "subContexts": holds.sub_contexts,
                "keys": holds.keys,
                "dids": holds.dids,
                "aclEntries": holds.acl_entries,
                "didTemplates": holds.did_templates,
            })),
        ),
        // Only 1.1 asks for this refusal, so only `vta/contexts/delete` emits
        // it; the details are the shape its `detailsSchema` pins, so a
        // consumer can show the DIDs and ask before abandoning them.
        ContextError::NotHeld(message) => {
            reject_with_code(doc, ext(&slug, "notHeld"), message, None)
        }
        ContextError::DidClassConflict {
            message,
            required_class,
        } => reject_with_code(
            doc,
            ext(&slug, "didClassConflict"),
            message,
            required_class.map(|c| serde_json::json!({ "requiredClass": c })),
        ),
        ContextError::HostCleanupFailed(failures) => reject_with_code(
            doc,
            ext(&slug, "hostCleanupFailed"),
            operations::contexts::host_cleanup_summary(&failures),
            Some(serde_json::json!({
                "hostCleanupFailures": failures
                    .iter()
                    .map(|f| {
                        let mut entry = serde_json::json!({ "did": f.did, "reason": f.reason });
                        if let Some(server) = &f.server {
                            entry["server"] = server.clone().into();
                        }
                        entry
                    })
                    .collect::<Vec<_>>(),
            })),
        ),
        ContextError::Other(e) => app_error_to_reject(doc, e),
    }
}

/// Handler for `spec/vta/contexts/list/1.0`.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _req: ListContextsBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::contexts::list_contexts(&state.contexts_ks, auth, TRANSPORT_TRUST_TASK).await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for `spec/vta/contexts/create/1.0`. Super-admin only.
pub(super) async fn handle_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // The gate — admin role, or the narrow `context-create` capability, then
    // super-admin for a top-level context and reach-the-parent for a
    // sub-context — lives in `create_context`, so every transport meets it.
    let req: CreateContextBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let audit_id = req.id.clone();
    match operations::contexts::create_context(
        &state.contexts_ks,
        &state.acl_ks,
        auth,
        &req.id,
        req.name,
        req.description,
        req.parent,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => {
            // A context is the isolation boundary every key, DID and app-state
            // record hangs off. Creating one is creating a new compartment, and
            // "when did this appear, and who made it" is a question the trail
            // has to answer.
            if let Err(e) = crate::audit::record_with_detail(
                &state.audit_sink,
                "contexts.create",
                &auth.did,
                Some(&audit_id),
                "success",
                Some(TRANSPORT_TRUST_TASK),
                Some(&audit_id),
                None,
            )
            .await
            {
                tracing::warn!(error = %e, "audit record failed for contexts.create");
            }
            success_response(&doc, body)
        }
        Err(e) => reject_context_error(&doc, e),
    }
}

/// Handler for `spec/vta/contexts/get/1.0`.
pub(super) async fn handle_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: GetContextBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::contexts::get_context_op(
        &state.contexts_ks,
        auth,
        &req.id,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => reject_context_error(&doc, e),
    }
}

/// What `vta/contexts/secrets` reads, every version: the key, context, ACL
/// and DID-log keyspaces, the audit sink and the key engine.
pub(super) fn export_deps(state: &AppState) -> operations::export::ExportDeps<'_> {
    operations::export::ExportDeps {
        approvers: Some(&state.approvers),
        keys_ks: &state.keys_ks,
        contexts_ks: &state.contexts_ks,
        imported_ks: &state.imported_ks,
        audit: &state.audit_sink,
        acl_ks: &state.acl_ks,
        plans_ks: &state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &state.webvh_ks,
        webs_ks: &state.webs_ks,
        engine: &state.key_engine,
    }
}

/// Handler for `spec/vta/contexts/secrets/1.0` — the private keys of a context's own DID.
///
/// **`KeyExport`, and only for a context the caller may act in** (VTI-VTA-003). Releasing a
/// DID's keys is an export, so it is gated on the capability `keys/export-secret` also
/// requires, which only `admin` derives — the operator of a context's DID is an admin scoped
/// to that context. The scope check still applies on top: an admin of one context reaches
/// no other context's keys.
///
/// Both checks live in [`operations::export::get_context_secrets`] rather than here, so a
/// second entry point cannot acquire a different set of them. A refusal rides out as
/// `permissionDenied` carrying the command that fixes it, which the SDK surfaces as
/// `VtaError::Forbidden` on every transport.
pub(super) async fn handle_secrets(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: vta_sdk::protocols::context_management::secrets::GetContextSecretsBody =
        match parse_payload(&doc) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
    let deps = export_deps(state);
    let channel = super::keys::export_channel();
    match operations::export::get_context_secrets(&deps, auth, &req.id, channel).await {
        // The spec's response is lowerCamelCase (SPEC §4.10); `DidSecretsBundle` is the
        // internal snake_case form, shared with the on-disk export. The conversion is the
        // boundary between them.
        Ok(bundle) => success_response(
            &doc,
            vta_sdk::protocols::context_management::secrets::ContextSecretsResultBody::from(bundle),
        ),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for `spec/vta/contexts/update/1.0`. Super-admin only.
pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let req: UpdateContextBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let id = req.id.clone();
    let did_requested = req.did.is_some();
    let previous = if did_requested {
        previous_primary_did(state, &id).await
    } else {
        None
    };
    let config = state.config.read().await;
    let result = operations::contexts::update_context_held(
        operations::dids::DidStores::from_state(state),
        &config,
        auth,
        &req.id,
        operations::contexts::UpdateContextParams {
            name: req.name,
            did: req.did,
            description: req.description,
            context_policy: req.context_policy,
        },
        TRANSPORT_TRUST_TASK,
    )
    .await;
    drop(config);
    if did_requested {
        audit_primary_did_change(state, auth, &id, previous.as_deref(), &result).await;
    }
    match result {
        Ok(body) => success_response(&doc, body),
        // 1.0 declares only `notFound`, so these ride out as standard codes.
        Err(
            e @ (operations::contexts::ContextError::NotHeld(_)
            | operations::contexts::ContextError::DidClassConflict { .. }),
        ) => app_error_to_reject(&doc, e.into()),
        Err(e) => reject_context_error(&doc, e),
    }
}

/// Handler for `spec/vta/contexts/update-did/1.1`.
///
/// `did` may be `null` (clear it) and must otherwise be a DID; the generated
/// `PayloadDid` holds the pattern. The member is REQUIRED — serde would read a
/// missing `Option` as `None`, i.e. as a clear, but the dispatch spine has
/// already refused a document without it against the schema.
///
/// The gate lives in the operation, not here: admin **or** a provisioner
/// naming a context that has no DID yet. Pre-gating on admin would make the
/// provisioning path unreachable through this surface.
pub(super) async fn handle_update_did(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: UpdateDidPayload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (id, did) = (req.id.to_string(), req.did.map(String::from));
    let previous = previous_primary_did(state, &id).await;
    let config = state.config.read().await;
    let result = operations::contexts::update_context_did_held(
        operations::dids::DidStores::from_state(state),
        &state.acl_ks,
        &config,
        auth,
        &id,
        did,
        TRANSPORT_TRUST_TASK,
    )
    .await;
    drop(config);
    audit_primary_did_change(state, auth, &id, previous.as_deref(), &result).await;
    match result {
        Ok(body) => success_response(&doc, body),
        Err(e) => reject_context_error(&doc, e),
    }
}

/// The context's primary DID before a change, for the audit event. Read
/// without an authority check: it is used only to label the event, never
/// returned to the caller.
async fn previous_primary_did(state: &AppState, id: &str) -> Option<String> {
    crate::contexts::get_context(&state.contexts_ks, id)
        .await
        .ok()
        .flatten()
        .and_then(|c| c.did)
}

/// The audit action and detail for a change of a context's primary DID from
/// `previous` to `new`, or `None` when it did not change (VTI-AUD-001).
fn primary_did_change(previous: Option<&str>, new: Option<&str>) -> Option<(&'static str, String)> {
    match (previous, new) {
        (None, Some(d)) => Some(("context.primary_did.set", format!("primary DID set to {d}"))),
        (Some(p), Some(d)) if p != d => Some((
            "context.primary_did.replaced",
            format!("primary DID {p} replaced by {d}"),
        )),
        (Some(p), None) => Some((
            "context.primary_did.cleared",
            format!("primary DID {p} cleared"),
        )),
        _ => None,
    }
}

/// VTI-AUD-001 (and VTI-CTX-028): the setting, replacement and clearing of a
/// context's primary DID are audit events, and so is a refused attempt
/// (VTI-AUD-003). Before this they were only `info!` lines.
async fn audit_primary_did_change(
    state: &AppState,
    auth: &AuthClaims,
    id: &str,
    previous: Option<&str>,
    result: &Result<
        vta_sdk::protocols::context_management::create::CreateContextResultBody,
        operations::contexts::ContextError,
    >,
) {
    let (action, outcome, detail) = match result {
        Ok(body) => match primary_did_change(previous, body.did.as_deref()) {
            Some((action, detail)) => (action, "success", detail),
            None => return,
        },
        Err(e) => (
            "context.primary_did.update",
            "denied",
            format!("primary DID change refused: {e}"),
        ),
    };
    // The detail can carry a caller-supplied DID: escaped and bounded.
    let detail = vta_sdk::untrusted_text::sanitize_display_bounded(&detail, 512).to_string();
    crate::audit::record_with_detail_best_effort(
        &state.audit_sink,
        action,
        &auth.did,
        Some(id),
        outcome,
        Some(TRANSPORT_TRUST_TASK),
        Some(id),
        Some(&detail),
    )
    .await;
}

/// Handler for `spec/vta/contexts/preview-delete/1.0`. Super-admin only.
pub(super) async fn handle_preview_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // Admin role; the operation enforces access to the context or an ancestor.
    if let Err(e) = auth.require_admin() {
        return app_error_to_reject(&doc, e);
    }
    let req: DeleteContextPreviewBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::contexts::preview_delete_context(
        &state.contexts_ks,
        &state.keys_ks,
        &state.acl_ks,
        &state.did_templates_ks,
        #[cfg(feature = "webvh")]
        &state.webvh_ks,
        &state.webs_ks,
        auth,
        &req.id,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => reject_context_error(&doc, e),
    }
}

/// Handler for `spec/vta/contexts/delete/1.1`. Admin role; the operation
/// enforces access to the context or an ancestor (folder authority) and
/// cascades the subtree with `force`.
///
/// A host copy that cannot be confirmed removed stops the deletion before
/// anything local goes, unless the caller set `abandonHostCopies`. 1.0, which
/// reported such a copy only after the fact, is no longer served.
pub(super) async fn handle_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_admin() {
        return app_error_to_reject(&doc, e);
    }
    // Step-up (context/delete floor) is enforced centrally by the PDP gate.
    let req: DeletePayload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let req_id = req.id.to_string();
    let force = req.force;
    #[cfg(feature = "webvh")]
    let host_copies = if req.abandon_host_copies {
        operations::contexts::HostCopies::Abandon
    } else {
        operations::contexts::HostCopies::RequireRemoved
    };
    let ks = operations::keyspaces_from_app_state(state);
    // The person's HCP entries go only by the Management Client: the guard
    // `delete_context` checks over the whole subtree.
    #[cfg(feature = "hcp")]
    let configured_mc = state.config.read().await.hcp.management_client.clone();
    #[cfg(feature = "hcp")]
    let hcp = operations::contexts::HcpContextGuard::new(
        operations::hcp::one_store(state),
        &state.hcp.stores,
        configured_mc.as_deref(),
    );
    // A context's DIDs are deleted through the full webvh path, which needs a
    // resolver to reach their hosting servers. Without one the deletion is
    // *refused* for a context that holds DIDs rather than dropping their local
    // records — see `ContextDidCleanup`.
    #[cfg(feature = "webvh")]
    let outcome = {
        let vta_did = state.config.read().await.vta_did.clone();
        match state.did_resolver.as_ref() {
            Some(did_resolver) => {
                let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
                #[cfg(feature = "webs")]
                let webs = super::webs::ContextWebsSettler {
                    state,
                    resolver: did_resolver,
                };
                let cleanup = operations::contexts::ContextDidCleanup {
                    deps: &deps,
                    vta_did: vta_did.as_deref(),
                    host_copies,
                    #[cfg(feature = "webs")]
                    webs: Some(&webs),
                };
                operations::contexts::delete_context_reporting(
                    &ks,
                    auth,
                    &req_id,
                    force,
                    TRANSPORT_TRUST_TASK,
                    Some(&cleanup),
                    #[cfg(feature = "hcp")]
                    &hcp,
                )
                .await
            }
            None => {
                operations::contexts::delete_context_reporting(
                    &ks,
                    auth,
                    &req_id,
                    force,
                    TRANSPORT_TRUST_TASK,
                    None,
                    #[cfg(feature = "hcp")]
                    &hcp,
                )
                .await
            }
        }
    };
    #[cfg(not(feature = "webvh"))]
    let outcome = operations::contexts::delete_context_reporting(
        &ks,
        auth,
        &req_id,
        force,
        TRANSPORT_TRUST_TASK,
        #[cfg(feature = "hcp")]
        &hcp,
    )
    .await;

    match outcome {
        Ok(deletion) => {
            let mut reply = serde_json::json!(deletion.body);
            if !deletion.secrets_left.is_empty() {
                reply["ext"] = vta_sdk::protocols::key_management::revoke::secrets_left_ext(
                    &deletion.secrets_left,
                );
            }
            success_response(&doc, reply)
        }
        Err(e) => reject_context_error(&doc, e),
    }
}

#[cfg(test)]
mod primary_did_audit_tests {
    use super::*;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use serde_json::json;
    use trust_tasks_rs::TypeUri;

    #[test]
    fn vti_aud_001_names_setting_replacement_and_clearing() {
        assert_eq!(
            primary_did_change(None, Some("did:key:zA")).map(|c| c.0),
            Some("context.primary_did.set")
        );
        assert_eq!(
            primary_did_change(Some("did:key:zA"), Some("did:key:zB")).map(|c| c.0),
            Some("context.primary_did.replaced")
        );
        assert_eq!(
            primary_did_change(Some("did:key:zA"), None).map(|c| c.0),
            Some("context.primary_did.cleared")
        );
        assert_eq!(
            primary_did_change(Some("did:key:zA"), Some("did:key:zA")),
            None
        );
        assert_eq!(primary_did_change(None, None), None);
    }

    async fn audit_text(state: &AppState) -> String {
        state
            .audit_ks
            .prefix_iter_raw("")
            .await
            .unwrap()
            .iter()
            .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
            .collect()
    }

    fn update_did(did: Value) -> TrustTask<Value> {
        TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            vta_sdk::trust_tasks::TASK_CONTEXTS_UPDATE_DID_1_2
                .parse::<TypeUri>()
                .unwrap(),
            json!({ "id": "acme", "did": did }),
        )
    }

    /// VTI-AUD-001: clearing a context's primary DID is audited, and so is a
    /// refused change (VTI-AUD-003).
    #[tokio::test]
    async fn vti_aud_001_a_primary_did_change_and_its_refusal_are_audited() {
        let (state, _dir) = build_signing_test_app_state().await;
        let auth = super_admin_claims();
        let mut ctx = crate::contexts::create_context(&state.contexts_ks, "acme", "Acme")
            .await
            .unwrap();
        ctx.did = Some("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into());
        crate::contexts::store_context(&state.contexts_ks, &ctx)
            .await
            .unwrap();

        // Not held in the context: refused, and the refusal is audited.
        let _ = handle_update_did(
            &state,
            &auth,
            update_did(json!(
                "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"
            )),
        )
        .await;
        let text = audit_text(&state).await;
        assert!(text.contains("context.primary_did.update"), "{text}");

        let _ = handle_update_did(&state, &auth, update_did(Value::Null)).await;
        let text = audit_text(&state).await;
        assert!(text.contains("context.primary_did.cleared"), "{text}");
    }
}

#[cfg(test)]
mod secrets_gate_tests {
    use super::*;
    use crate::acl::Role;
    use crate::test_support::build_signing_test_app_state;
    use serde_json::json;
    use trust_tasks_rs::TypeUri;
    use vti_common::acl::{AclEntry, store_acl_entry};

    /// VTI-VTA-003 over the Trust Task transport — which REST, DIDComm and TSP
    /// all dispatch into: the refusal is `permissionDenied` (the SDK maps it to
    /// `VtaError::Forbidden`), and the fix command survives in the message.
    #[tokio::test]
    async fn vti_vta_003_refusal_is_permission_denied_and_names_the_fix() {
        let (state, _dir) = build_signing_test_app_state().await;
        let did = "did:key:zRoomHost";
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(did, Role::Application, "did:key:zRoot")
                .with_contexts(vec!["rooms".to_string()]),
        )
        .await
        .expect("store the caller's entry");
        let auth = AuthClaims {
            did: did.into(),
            role: Role::Application,
            allowed_contexts: vec!["rooms".to_string()],
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        };
        let uri: TypeUri = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0
            .parse()
            .expect("contexts/secrets uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri,
            json!({ "id": "rooms" }),
        );

        let out = handle_secrets(&state, &auth, doc).await;
        let body: Value = serde_json::from_slice(&out.body).expect("response is JSON");
        assert_eq!(
            body.pointer("/payload/code").and_then(Value::as_str),
            Some("permissionDenied"),
            "{body}"
        );
        let message = body.to_string();
        assert!(
            message.contains(
                "pnm acl change-role --did did:key:zRoomHost --from application --to admin"
            ),
            "the fix command must reach the caller: {message}"
        );
    }
}
