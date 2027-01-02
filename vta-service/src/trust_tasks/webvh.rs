//! WebVH-DID-lifecycle slice trust-task handlers.
//!
//! **Feature-gated** — requires `webvh` (the entire op layer for
//! WebVH DID-doc creation, update, deletion, and host registration
//! lives under `cfg(feature = "webvh")`). The whole module is
//! `#![cfg(feature = "webvh")]` at the top; mod.rs's `mod webvh;`
//! declaration carries the same gate. URIs are declared in vta-sdk
//! unconditionally — the parity harness uses
//! `KNOWN_FEATURE_GATED_URIS` to recognise them when this module
//! isn't compiled.
//!
//! Auth requirements per URI (enforced by the operation function or
//! by the admin / super-admin role checks the REST handlers made —
//! replicated here at the slice boundary since
//! trust-task handlers take `AuthClaims` directly):
//!
//! | URI                                         | Auth        |
//! |---------------------------------------------|-------------|
//! | `webvh/servers/list/1.0`                    | any authed  |
//! | `webvh/servers/register/1.0`                | super-admin |
//! | `webvh/servers/remove/1.0`                  | super-admin |
//! | `webvh/servers/domains/0.1`                 | any authed  |
//! | `webvh/servers/reconcile/0.1`               | super-admin |
//! | `webvh/servers/retire-orphan/0.1`           | super-admin |
//! | `webvh/dids/list/1.0`                       | any authed  |
//! | `webvh/dids/create/1.2`                     | `key-mint`  |
//! | `webvh/dids/get/1.0` (log via `includeLog`) | any authed  |
//! | `webvh/dids/delete/1.0`                     | admin       |
//! | `webvh/dids/update/1.0`, `1.1`, `1.4`, `1.5`| admin       |
//! | `webvh/dids/rotate-keys/1.0`, `1.1`         | admin       |
//! | `webvh/dids/realign-keys/1.0`               | admin       |
//! | `webvh/dids/register-with-server/1.0`       | super-admin |
//! | `webvh/agent-name/*` (list 1.1, others 1.0) | the DID's context |

#![cfg(feature = "webvh")]

use super::helpers::TrustTaskOutcome;
use didwebvh_rs::witness::Witnesses;
use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask, TrustTaskCode};
use vti_specs::vta::webvh::dids::update::v1_4 as update_v1_4;

use vta_sdk::protocols::did_management::{
    agent_name::{
        AgentNameBody, AgentNameCheckBody, AgentNameCheckResultBody, AgentNameResultBody,
    },
    create::CreateDidWebvhBody,
    delete::DeleteDidWebvhBody,
    get::GetDidWebvhBody,
    realign::RealignDidKeysBody,
    servers::{
        ListWebvhServerDomainsBody, ListWebvhServersBody, ReconcileWebvhServerDidsBody,
        RegisterDidWithServerBody, RegisterDidWithServerResultBody, RegisterWebvhServerBody,
        RemoveWebvhServerBody, WARNINGS_EXT,
    },
    update::{RotateDidWebvhKeysBody, UpdateDidWebvhBody},
};

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations;
use crate::operations::did_webvh::holder_guard::AcknowledgedBreak;
use crate::operations::did_webvh::{
    AgentNameVerb, RegisterDidWithServerError, RegisterDidWithServerParams,
    RotateDidWebvhKeysOptions, UpdateDidWebvhOptions, register_did_with_server,
};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, app_error_to_reject, parse_payload, reject_declared, reject_with,
    reject_with_code, success_response,
};

// ─── Server CRUD ────────────────────────────────────────────────────────

/// Refuse a syntactically invalid `did` before it reaches a store lookup.
///
/// [`vti_common::identifier::validate_did`] has always existed and names the
/// offending character and its position. Nothing on this surface called it, so
/// a malformed DID fell through to `webvh_store::get_did`, missed, and came
/// back as `not found`.
///
/// That is the wrong answer, not merely a worse one. "Not found" is a claim
/// about the world — it says the DID does not exist here — and it sends the
/// operator looking for something that was deleted instead of at the argument
/// they passed. The case that produced this: a DID copy-pasted out of the
/// `dids list` table, which elides the middle of the SCID, so the argument
/// carried a literal `…` (U+2026). The store answered honestly and the answer
/// was misleading. It cost two people an hour and a wrong diagnosis each.
fn reject_malformed_did(doc: &TrustTask<Value>, did: &str) -> Option<TrustTaskOutcome> {
    vti_common::identifier::validate_did("did", did)
        .err()
        .map(|e| app_error_to_reject(doc, e))
}

/// The did:webvh DID of the log a `webvh/dids` request names. The family takes
/// either form of a log this VTA created (`vta/webvh/dids/create/1.2`): its
/// did:webvh DID, or its did:scid DID, with or without `src`, which names the
/// same log (VTI-KEY-160). A did:scid this VTA holds no log for is not found.
async fn log_did_of(
    state: &AppState,
    doc: &TrustTask<Value>,
    did: &str,
) -> Result<String, TrustTaskOutcome> {
    if let Some(reject) = reject_malformed_did(doc, did) {
        return Err(reject);
    }
    match vta_webvh::webvh_store::log_did_for(&state.webvh_ks, did).await {
        Ok(Some(log_did)) => Ok(log_did),
        // The same words as a DID held in a context the caller cannot reach
        // (`DID_NOT_REACHABLE`), so this lookup is no cross-context
        // existence oracle.
        Ok(None) => Err(app_error_to_reject(
            doc,
            AppError::NotFound(operations::did_webvh::DID_NOT_REACHABLE.into()),
        )),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

/// The level-1 line (vta/dids/_shared/0.1 CONVENTIONS §3.1): `update/1.x` and
/// `rotate-keys/1.0` change one key without the others, so they are served
/// for a level-1 identity only and answer `unsupportedVersion` for a key-role
/// identity — or any document that claims roles, so that none is "repaired"
/// back to a single key. `None` lets the request through.
///
/// Asked only of a caller that could change the DID: for any other the
/// operation answers as it always has, not found, so this is no oracle for
/// which DIDs in a context the caller cannot reach carry roles. A log that
/// cannot be read is left to the operation, which reads the same log and
/// refuses it.
async fn refuse_key_role_identity(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    log_did: &str,
) -> Option<TrustTaskOutcome> {
    let record = vta_webvh::webvh_store::get_did(&state.webvh_ks, log_did)
        .await
        .ok()
        .flatten()?;
    if auth.require_admin().is_err() || !auth.has_context_access(&record.context_id) {
        return None;
    }
    let log = vta_webvh::webvh_store::get_did_log(&state.webvh_ks, &record.did)
        .await
        .ok()
        .flatten()?;
    let document = current_document(&log)?;
    if vta_key_roles::is_single_key_identity(&document) {
        return None;
    }
    let type_uri = doc.type_uri.to_string();
    Some(reject_with_code(
        doc,
        trust_tasks_rs::TrustTaskCode::Standard(trust_tasks_rs::StandardCode::UnsupportedVersion),
        format!(
            "unsupported version: {type_uri} changes a single-key (level-1) identity, and \
             {} is a key-role identity; change its keys with the vta/dids/* tasks \
             (vta/dids/_shared/0.1 CONVENTIONS §3.1)",
            record.did
        ),
        Some(serde_json::json!({
            vta_sdk::protocols::trust_task_reject_details::REQUESTED_TYPE: type_uri,
        })),
    ))
}

/// What a request does to a DID's keys, for [`refuse_held_key_change`].
enum HeldKeyChange {
    /// The same whatever the document lists.
    Every(operations::did_webvh::holder_guard::Break),
    /// Read from the documents.
    Update(operations::did_webvh::holder_guard::KeyChange),
}

/// The held-key guard for the `vta/webvh/dids/*` key changes
/// (VTI-KEY-231, VTI-KEY-233; `operations::did_webvh::holder_guard`).
/// `change` reads the change against the DID's current document. Run only for a
/// caller with standing over the DID — any other is refused by the operation
/// itself, and must not learn from this refusal what holds the DID — and never
/// for the VTA's own identity, which is its own holder. A store error, or a log
/// whose last entry cannot be read, refuses (fail closed). An acknowledged
/// break is the caller's to record with the change.
async fn refuse_held_key_change(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    log_did: &str,
    change: impl FnOnce(&Value) -> HeldKeyChange,
) -> Result<Option<AcknowledgedBreak>, TrustTaskOutcome> {
    use operations::did_webvh::holder_guard::{self, Family, GuardStores};
    let record = match vta_webvh::webvh_store::get_did(&state.webvh_ks, log_did).await {
        Ok(Some(r)) => r,
        Ok(None) => return Ok(None),
        Err(e) => return Err(app_error_to_reject(doc, e)),
    };
    if auth.require_admin().is_err() || !auth.has_context_access(&record.context_id) {
        return Ok(None);
    }
    let (vta_did, mediator_did) = {
        let config = state.config.read().await;
        (
            config.vta_did.clone(),
            holder_guard::mediator_did(&config).map(str::to_owned),
        )
    };
    // Its own log alone, which its did:scid names too: a match skips the guard,
    // so another log of the same identity is no match.
    if let Some(own) = &vta_did {
        match vta_webvh::webvh_store::log_did_for(&state.webvh_ks, own).await {
            Ok(own_log) if own_log.as_deref() == Some(log_did) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(app_error_to_reject(doc, e)),
        }
    }
    // Before what holds it: an acknowledgement must not be asked for, or
    // audited, for a change another party's ownership refuses anyway.
    if let Err(e) =
        operations::dids::holder_record::refuse_other_owner(&state.webvh_ks, &record.did).await
    {
        return Err(app_error_to_reject(doc, e));
    }
    let log = match vta_webvh::webvh_store::get_did_log(&state.webvh_ks, &record.did).await {
        Ok(Some(log)) => log,
        Ok(None) => return Ok(None),
        Err(e) => return Err(app_error_to_reject(doc, e)),
    };
    let Some(document) = current_document(&log) else {
        return Err(app_error_to_reject(
            doc,
            AppError::Internal(format!(
                "the last entry of {}'s stored log cannot be read, so it cannot be told what \
                 this change does to its keys",
                record.did
            )),
        ));
    };
    let brk = match change(&document) {
        HeldKeyChange::Every(brk) => brk,
        HeldKeyChange::Update(change) => {
            let own = match holder_guard::not_held_here(&state.keys_ks, &change.added).await {
                Ok(own) => own,
                Err(e) => return Err(app_error_to_reject(doc, e)),
            };
            match change.into_break(&own) {
                Some(brk) => brk,
                None => return Ok(None),
            }
        }
    };
    holder_guard::check(
        GuardStores::from_app_state(state, mediator_did.as_deref()),
        Family::Webvh,
        &auth.did,
        &record.did,
        log_did,
        &doc.type_uri.to_string(),
        &doc.payload,
        brk,
    )
    .await
    .map_err(|e| match e {
        // A §22 version (`update/1.5`, `rotate-keys/1.1`) declares the code.
        holder_guard::CheckError::Refused(r) if r.declared => {
            let (slug, local) = r.code.split_once(':').unwrap_or((r.code, ""));
            reject_with_code(
                doc,
                TrustTaskCode::Extended {
                    slug: slug.to_string(),
                    local: local.to_string(),
                },
                r.message,
                Some(r.details),
            )
        }
        e => app_error_to_reject(doc, e.into()),
    })
}

/// Record that an acknowledged change was refused before anything was
/// committed; once it began, the update itself records its outcome.
async fn note_refused_break(
    state: &AppState,
    holder_break: &Option<AcknowledgedBreak>,
    why: &operations::did_webvh::UpdateDidWebvhError,
) {
    if let Some(brk) = holder_break {
        let audit = &state.audit_sink;
        brk.refused(audit, "none", &why.to_string(), TRANSPORT_TRUST_TASK)
            .await;
    }
}

/// The document of a did:webvh log's last entry (`state`).
fn current_document(log: &str) -> Option<Value> {
    let last = log.lines().rev().find(|l| !l.trim().is_empty())?;
    let mut entry: Value = serde_json::from_str(last).ok()?;
    Some(entry.get_mut("state")?.take())
}

/// `webvh/servers/list/1.0` — list registered webvh hosts.
pub(super) async fn handle_servers_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let _: ListWebvhServersBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::did_webvh::list_webvh_servers(&state.webvh_ks, auth, TRANSPORT_TRUST_TASK)
        .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `webvh/servers/register/1.0` — register a webvh host, or update the
/// label of one already registered. Super-admin.
///
/// Absorbs the retired `servers/add/1.0` and `servers/update/1.0`.
pub(super) async fn handle_servers_register(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let req: RegisterWebvhServerBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    match operations::did_webvh::register_webvh_server(
        &state.webvh_ks,
        auth,
        &req.id,
        req.did.as_deref(),
        req.label,
        Some(did_resolver),
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `webvh/servers/remove/1.0` — deregister a webvh host. Super-admin.
pub(super) async fn handle_servers_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let req: RemoveWebvhServerBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match operations::did_webvh::remove_webvh_server(
        &state.webvh_ks,
        auth,
        &req.id,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

// ─── DID lifecycle ──────────────────────────────────────────────────────

/// `webvh/dids/create/1.2` — mint a new DID, presented as its did:webvh or
/// its did:scid:vh:1 DID, the response stating the form applied, the log and its
/// did:scid DID URL (VTI-KEY-165, VTI-KEY-166, VTI-VTA-036). The `key-mint`
/// capability, in the target context (Keyring VTI-23; gated in
/// `create_did_webvh`).
pub(super) async fn handle_dids_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let body: CreateDidWebvhBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let config = state.config.read().await;
    // VTI-B075: a caller's `additionalServices` may not claim the VTA's own
    // `#tsp` / `#vta-didcomm` / `#vta-rest` entry with an endpoint of its own.
    if let Some(services) = body.additional_services.as_deref()
        && let Err(e) = operations::did_webvh::check_caller_services(services, &config)
    {
        return app_error_to_reject(&doc, e);
    }
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let params = body.into();
    let deps =
        operations::did_webvh::CreateDidWebvhDeps::from_app_state(state, &config, did_resolver);
    match operations::did_webvh::create_did_webvh(&deps, auth, params, TRANSPORT_TRUST_TASK).await {
        Ok(mut body) => {
            // Not a member of the 1.2 response; the document names each key.
            body.additional_key_ids.clear();
            success_response(&doc, body)
        }
        Err(e) if operations::did_webvh::presentation::is_scid_alias_required(&e) => {
            reject_declared(
                &doc,
                vti_specs::vta::webvh::dids::create::v1_2::error_codes::SCID_ALIAS_REQUIRED,
                e.to_string(),
            )
        }
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `webvh/dids/get/1.0` — fetch a DID record, optionally with its raw
/// `did.jsonl` (`includeLog`).
///
/// Absorbs the retired `webvh/dids/get-log/1.0`. The unauthenticated
/// public log mirror (`GET /did/{did}/log`) remains deliberately NOT
/// trust-task-wrapped — it stays plain REST as the DID-resolver
/// failover path.
pub(super) async fn handle_dids_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: GetDidWebvhBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    match operations::did_webvh::get_did_webvh(
        &state.webvh_ks,
        auth,
        &log_did,
        TRANSPORT_TRUST_TASK,
        req.include_log,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `vta/webvh/dids/delete/1.0`'s refusal: a DID not held, or held in a context
/// the caller cannot reach, is the declared `vta/webvh/dids/delete:notFound`
/// (with `details.reason`, so a client reading only that still gets a typed
/// not-found); everything else as any task's. A party retiring an identity
/// reads `notFound` as "nothing left to delete" (#3179), so it must be the code
/// the specification declares, not `taskFailed`.
fn delete_reject(doc: &TrustTask<Value>, err: AppError) -> TrustTaskOutcome {
    use vti_specs::vta::webvh::dids::delete::v1_0 as delete_v1_0;
    match err {
        AppError::NotFound(message) => {
            let code = delete_v1_0::error_codes::NOT_FOUND;
            vti_trust_task_server::reject::reject_with_code_because(
                doc,
                trust_tasks_rs::TrustTaskCode::Extended {
                    slug: code.namespace().to_string(),
                    local: code.local().to_string(),
                },
                message,
                None,
                vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND,
            )
            .into()
        }
        other => app_error_to_reject(doc, other),
    }
}

/// `webvh/dids/delete/1.0` — delete a DID locally (+ remote cleanup
/// when hosted). Admin role on the DID's context.
pub(super) async fn handle_dids_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: DeleteDidWebvhBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // A DID this VTA holds no log for is the task's declared `notFound`, as a
    // DID held in a context the caller cannot reach is (one answer, no oracle).
    if let Some(reject) = reject_malformed_did(&doc, &req.did) {
        return reject;
    }
    let log_did = match vta_webvh::webvh_store::log_did_for(&state.webvh_ks, &req.did).await {
        Ok(Some(log_did)) => log_did,
        Ok(None) => {
            return delete_reject(
                &doc,
                AppError::NotFound(operations::did_webvh::DID_NOT_REACHABLE.into()),
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::delete_did_webvh(
        &deps,
        auth,
        &log_did,
        vta_did.as_deref(),
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => delete_reject(&doc, e),
    }
}

/// `webvh/dids/update/1.0` – `1.3` — apply a generic DID-doc patch.
/// Admin role on the DID's context. 1.1 adds `scidAlsoKnownAs` (list or remove
/// the log's did:scid alias, VTI-KEY-164) and reports `scidAlsoKnownAs` /
/// `scidDidUrl`; 1.2 adds `xwingKeyAgreement` (list or remove the X-Wing
/// key-agreement key derived from the DID's X25519 key, keys/_shared/0.2
/// CONVENTIONS §7) and reports it; 1.3 adds `mlKem1024KeyAgreement` (list or
/// remove an ML-KEM-1024 key-agreement key this VTA mints and holds,
/// keys/_shared/0.4 CONVENTIONS §8) and `pqHybridDidcomm` (the hybrid
/// post-quantum DIDComm profile) and reports both. Each extends the one before,
/// so one handler serves all four and they are gated alike (see `policy_gate`).
///
/// The SDK wire body
/// (`vta_sdk::protocols::did_management::update::UpdateDidWebvhBody`)
/// carries `witnesses` as opaque JSON (no `didwebvh-rs` dependency
/// for SDK consumers). Convert to the op-layer's typed
/// `UpdateDidWebvhOptions` at the slice boundary by deserialising
/// the JSON into `Witnesses` (the enum is `#[serde(untagged)]`, so
/// the wire shapes are identical).
///
/// The trust-task envelope has no URL path, so the caller carries
/// the target `did` at the payload top level via the
/// [`UpdateDidWithDid`] wrapper.
pub(super) async fn handle_dids_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: UpdateDidWithDid = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let UpdateDidWithDid { did, body } = req;
    // One handler serves 1.0, 1.1, 1.4 and 1.5 (1.2 and 1.3, whose X-Wing key was
    // derived from the DID's X25519 secret, are not served). The spine has
    // already read the payload against the version's closed schema, so a 1.0
    // request cannot carry `scidAlsoKnownAs` nor a 1.1 one a post-quantum
    // member; this restates it rather than rely on it.
    let minor = update_minor(&doc);
    let v1_1 = minor >= 1;
    let v1_4 = minor >= 4;
    if !v1_4
        && (body.xwing_key_agreement.is_some()
            || body.ml_kem_1024_key_agreement.is_some()
            || body.pq_hybrid_didcomm.is_some())
    {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "xwingKeyAgreement, mlKem1024KeyAgreement and pqHybridDidcomm are \
                         vta/webvh/dids/update/1.4 members; send 1.4"
                    .into(),
            },
        );
    }
    if minor < 5 && body.acknowledge_holder_break.is_some() {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "acknowledgeHolderBreak is a vta/webvh/dids/update/1.5 member; send 1.5 \
                         (or, before it, ext[\"org.openvtc.holder-break\"])"
                    .into(),
            },
        );
    }
    if !v1_1 && body.scid_also_known_as.is_some() {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "scidAlsoKnownAs is a vta/webvh/dids/update/1.1 member; send 1.1".into(),
            },
        );
    }
    let did = match log_did_of(state, &doc, &did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    if let Some(reject) = refuse_key_role_identity(state, auth, &doc, &did).await {
        return reject;
    }
    let mut options = match update_body_to_options(body) {
        Ok(o) => o,
        Err(resp) => return reject_with(&doc, resp),
    };
    // A replacement document or a post-quantum member that drops or replaces a
    // key of a DID held outside this VTA strands its holder, and so does one
    // that lists a key the holder does not have, or has senders use it
    // (VTI-KEY-228).
    // (`xwingKeyAgreement: true` is refused by the operation.)
    let (replacement, ml_kem, drop_xwing, pq_hybrid) = (
        options.document.clone(),
        options.ml_kem_1024_key_agreement,
        options.xwing_key_agreement == Some(false),
        options.pq_hybrid_didcomm,
    );
    let holder_break = match refuse_held_key_change(state, auth, &doc, &did, |current| {
        use operations::did_webvh::holder_guard::{KeyChange, advertises_pq_hybrid};
        let next = replacement.as_ref().unwrap_or(current);
        let mut change = KeyChange::between(current, next, &did);
        let lists_ml_kem = operations::did_webvh::ml_kem_1024_report(current, &did).0;
        if ml_kem == Some(false) && lists_ml_kem {
            change
                .dropped
                .push("its ML-KEM-1024 key-agreement key".into());
        }
        change.lists_ml_kem = ml_kem == Some(true) && !lists_ml_kem;
        if drop_xwing && operations::did_webvh::publishes_xwing_key_agreement(current) {
            change.dropped.push("its X-Wing key-agreement key".into());
        }
        if let Some(on) = pq_hybrid {
            change.advertised = on;
            change.advertises = on && !advertises_pq_hybrid(current);
        }
        HeldKeyChange::Update(change)
    })
    .await
    {
        Ok(holder_break) => holder_break,
        Err(reject) => return reject,
    };
    options.holder_break = holder_break.clone();
    options.own_pq_hybrid = own_pq_hybrid(state).await;
    options.refuse_unasked_xwing = v1_4;
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    let updated = operations::did_webvh::update_did_webvh(
        &deps,
        auth,
        &did,
        options,
        vta_did.as_deref(),
        TRANSPORT_TRUST_TASK,
    )
    .await;
    if let Err(e) = &updated {
        note_refused_break(state, &holder_break, e).await;
    }
    match updated {
        Ok(body) if v1_1 => match with_scid_alias_report(body, v1_4) {
            Ok(body) => success_response(&doc, body),
            Err(e) => app_error_to_reject(&doc, e),
        },
        Ok(body) => success_response(&doc, body),
        Err(operations::did_webvh::UpdateDidWebvhError::MlKemKeyNotHeld(msg)) if v1_4 => {
            reject_declared(&doc, update_v1_4::error_codes::ML_KEM_KEY_NOT_HELD, msg)
        }
        Err(operations::did_webvh::UpdateDidWebvhError::PqHybridKeyUnavailable(msg)) if v1_4 => {
            reject_declared(
                &doc,
                update_v1_4::error_codes::PQ_HYBRID_KEY_UNAVAILABLE,
                msg,
            )
        }
        Err(operations::did_webvh::UpdateDidWebvhError::DerivedXWingKey(msg)) if v1_4 => {
            reject_declared(&doc, update_v1_4::error_codes::DERIVED_X_WING_KEY, msg)
        }
        Err(operations::did_webvh::UpdateDidWebvhError::SealingKeyNotHeld(msg)) if v1_4 => {
            reject_declared(&doc, update_v1_4::error_codes::SEALING_KEY_NOT_HELD, msg)
        }
        // Update 1.4, "An agent may offer version 3 alone" (trust-tasks-tf #1577).
        Err(operations::did_webvh::UpdateDidWebvhError::XwingKeyNotOffered(msg)) if v1_4 => {
            reject_declared(&doc, update_v1_4::error_codes::XWING_KEY_NOT_OFFERED, msg)
        }
        Err(operations::did_webvh::UpdateDidWebvhError::ScidAliasRequired(msg)) if v1_1 => {
            reject_declared(
                &doc,
                vti_specs::vta::webvh::dids::update::v1_1::error_codes::SCID_ALIAS_REQUIRED,
                msg,
            )
        }
        Err(operations::did_webvh::UpdateDidWebvhError::NoChange(msg)) if v1_1 => reject_declared(
            &doc,
            vti_specs::vta::webvh::dids::update::v1_1::error_codes::NO_CHANGE,
            msg,
        ),
        Err(e) => {
            // A Destructive update that passed the consent gate and then failed
            // in execute previously vanished into a bare 422 — no line named the
            // cause, so a consent-approved-but-still-looping DID was undiagnosable
            // from the log. The error's Display distinguishes the sub-causes
            // (`reconcile publish_did: …`, `webvh server … missing`,
            // `get_published_version: …`, a signing/library failure), so log it.
            tracing::warn!(
                did = %did,
                error = %e,
                "webvh dids/update execute failed after the consent gate passed — \
                 returning task error to requester"
            );
            app_error_to_reject(&doc, AppError::from(e))
        }
    }
}

/// `spec/vta/webvh/agent-name/list/1.1` — read the DID's agent-name registry
/// from the hosting control plane, parked names included. Read-only.
pub(super) async fn handle_agent_name_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use vti_specs::vta::webvh::agent_name::list::v1_1 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, req.did.as_str()).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::list_agent_names(&deps, auth, &log_did, vta_did.as_deref()).await {
        Ok((did, names)) => {
            let names: Vec<Value> = names
                .into_iter()
                .map(|e| {
                    // The host speaks RFC 3339, and so does 1.1's entry.
                    serde_json::json!({
                        "name": e.name,
                        "enabled": e.enabled,
                        "createdAt": crate::clock::rfc3339_secs(e.created_at.system_time()),
                    })
                })
                .collect();
            match serde_json::from_value::<t::Response>(
                serde_json::json!({ "did": did, "names": names }),
            ) {
                Ok(body) => success_response(&doc, body),
                Err(e) => app_error_to_reject(
                    &doc,
                    AppError::Internal(format!("agent-name/list response: {e}")),
                ),
            }
        }
        Err(e) => app_error_to_reject(&doc, AppError::from(e)),
    }
}

/// `spec/vta/webvh/agent-name/check/1.0` — is this name free on the DID's
/// host? Read-only; lets a client report a collision before signing anything.
pub(super) async fn handle_agent_name_check(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: AgentNameCheckBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::check_agent_name(
        &deps,
        auth,
        &log_did,
        &req.name,
        vta_did.as_deref(),
    )
    .await
    {
        Ok(a) => success_response(
            &doc,
            AgentNameCheckResultBody {
                name: a.name,
                domain: a.domain,
                available: a.available,
                reserved: a.reserved,
            },
        ),
        Err(e) => app_error_to_reject(&doc, AppError::from(e)),
    }
}

/// `spec/vta/webvh/agent-name/set/1.0` — bind an agent name: publish a new
/// signed version claiming it in `alsoKnownAs` and register the binding with
/// the host, which refuses a reserved name or one another DID already holds.
/// Destructive.
pub(super) async fn handle_agent_name_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_agent_name(state, auth, doc, AgentNameVerb::Set).await
}

/// `spec/vta/webvh/agent-name/remove/1.0` — release an agent name: publish a
/// new signed version dropping it from `alsoKnownAs` and tell the host to drop
/// the reservation, so anyone may reclaim it. Destructive — and unlike
/// `disable`, not recoverable by this DID alone.
pub(super) async fn handle_agent_name_remove(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_agent_name(state, auth, doc, AgentNameVerb::Remove).await
}

/// `spec/vta/webvh/agent-name/disable/1.0` — park an agent name: publish a new
/// signed version dropping it from `alsoKnownAs` and tell the host to keep it
/// reserved. Destructive.
pub(super) async fn handle_agent_name_disable(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_agent_name(state, auth, doc, AgentNameVerb::Disable).await
}

/// `spec/vta/webvh/agent-name/enable/1.0` — resume serving a parked name:
/// publish a new signed version that claims it again.
pub(super) async fn handle_agent_name_enable(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_agent_name(state, auth, doc, AgentNameVerb::Enable).await
}

async fn handle_agent_name(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    verb: AgentNameVerb,
) -> TrustTaskOutcome {
    let req: AgentNameBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::agent_name_op(
        &deps,
        auth,
        &log_did,
        &req.name,
        verb,
        vta_did.as_deref(),
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(_) => success_response(
            &doc,
            AgentNameResultBody {
                did: log_did,
                name: req.name,
                // Whether the name resolves now — `remove` reports `false`
                // like `disable`; the caller knows which verb it sent.
                enabled: verb.claims_name(),
            },
        ),
        Err(e) => app_error_to_reject(&doc, AppError::from(e)),
    }
}

/// `webvh/dids/rotate-keys/1.0` — rotate every VM's key bytes on a
/// DID and apply the resulting document change as one update. Admin
/// role on the DID's context.
pub(super) async fn handle_dids_rotate_keys(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: RotateKeysWithDid = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.body.acknowledge_holder_break.is_some()
        && doc.type_uri.to_string() != vta_sdk::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1
    {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "acknowledgeHolderBreak is a vta/webvh/dids/rotate-keys/1.1 member; send \
                         1.1 (or, before it, ext[\"org.openvtc.holder-break\"])"
                    .into(),
            },
        );
    }
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    if let Some(reject) = refuse_key_role_identity(state, auth, &doc, &log_did).await {
        return reject;
    }
    // A rotation replaces the DID's keys under the same ids in one entry
    // (VTI-KEY-233, VTI-KEY-231).
    let holder_break = match refuse_held_key_change(state, auth, &doc, &log_did, |_| {
        HeldKeyChange::Every(operations::did_webvh::holder_guard::Break::Planned {
            what: "a rotation replaces every key under the same ids in one entry".into(),
            safe: operations::did_webvh::holder_guard::redeliver_after("a rotation"),
        })
    })
    .await
    {
        Ok(holder_break) => holder_break,
        Err(reject) => return reject,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let options = RotateDidWebvhKeysOptions {
        pre_rotation_count: req.body.pre_rotation_count,
        label: req.body.label,
        // Read by the held-key guard above, from the payload as received.
        acknowledge_holder_break: None,
    };
    let _ = did_resolver;
    // In a task of its own, so a request dropped mid-way (a client that hangs
    // up, a transport timeout) cannot stop a rotation of this VTA's own DID
    // between its publish and the swap that must follow it: the publish
    // retires the replaced keys, and the swap is what stops their use
    // (#3284 re-review, M1).
    let rotation = {
        let state = state.clone();
        let auth = auth.clone();
        tokio::spawn(crate::auth::standing::carry(async move {
            let Some(resolver) = state.did_resolver.as_ref() else {
                return Err(AppError::Internal("DID resolver not available".into()));
            };
            let deps = operations::did_webvh::WebvhDeps::from_app_state(&state, resolver);
            let rotated = operations::did_webvh::rotate_did_webvh_keys_breaking(
                &deps,
                &auth,
                &log_did,
                options,
                vta_did.as_deref(),
                // Every holder of the VTA's own secrets, read when the
                // rotation installs its keys (the live messaging session
                // among them).
                Some(std::sync::Arc::new(state.clone())
                    as std::sync::Arc<
                        dyn operations::own_identity::OwnSecretHolders,
                    >),
                holder_break.clone(),
                TRANSPORT_TRUST_TASK,
            )
            .await;
            if let Err(e) = &rotated {
                note_refused_break(&state, &holder_break, e).await;
            }
            rotated.map_err(AppError::from)
        }))
    };
    match rotation.await {
        Ok(Ok(body)) => success_response(&doc, body),
        Ok(Err(e)) => app_error_to_reject(&doc, e),
        Err(e) => app_error_to_reject(&doc, AppError::Internal(format!("rotation task: {e}"))),
    }
}

/// `webvh/dids/realign-keys/1.0` — rename this DID's key records onto the
/// verification-method ids its published document declares.
///
/// `Mutating`, not `Destructive`, and the distinction is the point: no key
/// material is created, destroyed or exported. The same private halves remain,
/// reachable under the names the document publishes for them — which is the
/// state they were always supposed to be in.
///
/// The payload names no key. `did` and `dryRun` are the whole request, and the
/// operation derives every target from that DID's own log; see
/// `operations::did_webvh::realign` for why that is what makes this safe to
/// expose at all.
pub(super) async fn handle_dids_realign_keys(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: RealignDidKeysBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    match operations::did_webvh::realign_did_key_records(
        &state.keys_ks,
        &state.webvh_ks,
        &state.audit_sink,
        auth,
        &log_did,
        req.dry_run,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// `webvh/dids/register-with-server/1.0` — promote a serverless DID
/// to a server-managed one. Super-admin.
pub(super) async fn handle_dids_register_with_server(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(e) = auth.require_super_admin() {
        return app_error_to_reject(&doc, e);
    }
    let req: RegisterDidWithServerBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let log_did = match log_did_of(state, &doc, &req.did).await {
        Ok(did) => did,
        Err(reject) => return reject,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match register_did_with_server(
        &deps,
        auth,
        RegisterDidWithServerParams {
            did: log_did,
            server_id: req.server_id,
            force: req.force,
            domain: req.domain.clone(),
            // `vta/webvh/dids/register-with-server` carries no admission:
            // self-registration goes through setup, not this task.
            admission: None,
            referral: None,
        },
        vta_did.as_deref(),
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        Ok(result) => success_response(
            &doc,
            RegisterDidWithServerResultBody {
                did: result.did,
                server_id: result.server_id,
                log_entry_count: result.log_entry_count,
                ext: (!result.warnings.is_empty())
                    .then(|| serde_json::json!({ WARNINGS_EXT: result.warnings })),
            },
        ),
        Err(e) => app_error_to_reject(&doc, map_register_err(e)),
    }
}

/// Map `RegisterDidWithServerError` onto `AppError`. Mirrors the
/// `map_register_err` helper in `routes::did_webvh` so REST and
/// trust-task transports return the same statuses for the same
/// failure modes. Kept private to the slice — sharing the helper
/// with `routes::did_webvh` would mean making it `pub(crate)`,
/// which we don't yet need.
fn map_register_err(e: RegisterDidWithServerError) -> AppError {
    use RegisterDidWithServerError as E;
    match e {
        E::Auth(msg) => AppError::Forbidden(msg),
        E::DidNotFound(msg) | E::ServerNotFound(msg) | E::LogMissing(msg) => {
            AppError::NotFound(msg)
        }
        E::AlreadyServerManaged { .. } | E::Conflict(_) | E::NotOwner(_) => {
            AppError::Conflict(e.to_string())
        }
        E::Transport(msg) => AppError::Internal(format!("publish: {msg}")),
        // Pass the host's typed rejection through untouched — see
        // `RegisterDidWithServerError::Publish`.
        E::Publish(e) => e,
        E::DidUrlParse { .. } | E::InvalidAdmission(_) => AppError::Validation(e.to_string()),
        E::Storage(msg) => AppError::Internal(msg),
    }
}

// ─── Helpers internal to this slice ─────────────────────────────────────

/// Convert the camelCase wire body into the op-layer options shape.
///
/// `pub(crate)` so the REST route shares this one conversion rather than
/// deserialising the caller's JSON straight into [`UpdateDidWebvhOptions`].
/// That shortcut silently dropped `expectedVersionId`: the wire body is
/// `rename_all = "camelCase"`, the op-layer struct is snake_case with no
/// aliases and no `deny_unknown_fields`, so the field matched nothing and
/// defaulted to `None` — the optimistic-concurrency precondition never
/// applied on that path. Two conversions are two chances to drift; there is
/// deliberately only one.
pub(crate) fn update_body_to_options(
    body: UpdateDidWebvhBody,
) -> Result<UpdateDidWebvhOptions, RejectReason> {
    let witnesses = match body.witnesses {
        Some(v) => match serde_json::from_value::<Witnesses>(v) {
            Ok(w) => Some(w),
            Err(e) => {
                return Err(RejectReason::MalformedRequest {
                    reason: format!("witnesses: {e}"),
                });
            }
        },
        None => None,
    };
    Ok(UpdateDidWebvhOptions {
        document: body.document,
        pre_rotation_count: body.pre_rotation_count,
        witnesses,
        watchers: body.watchers,
        ttl: body.ttl,
        label: body.label,
        expected_version_id: body.expected_version_id,
        scid_also_known_as: body.scid_also_known_as,
        xwing_key_agreement: body.xwing_key_agreement,
        ml_kem_1024_key_agreement: body.ml_kem_1024_key_agreement,
        pq_hybrid_didcomm: body.pq_hybrid_didcomm,
        own_pq_hybrid: None,
        refuse_unasked_xwing: false,
        holder_break: None,
    })
}

/// What `vta/webvh/dids/update` needs to tell this VTA's own DID from any
/// other, and whether it advertises the hybrid post-quantum DIDComm profile
/// (`[crypto] pq_hybrid_didcomm`; `did_webvh::pq_accept`). `None` with no DID
/// configured: then no DID is this VTA's own, and an explicit
/// `pqHybridDidcomm: true` is refused.
pub(crate) async fn own_pq_hybrid(state: &AppState) -> Option<operations::did_webvh::OwnPqHybrid> {
    let config = state.config.read().await;
    config
        .vta_did
        .clone()
        .map(|vta_did| operations::did_webvh::OwnPqHybrid {
            vta_did,
            enabled: config.crypto.own_pq_hybrid_didcomm(),
        })
}

/// The minor version of a served `vta/webvh/dids/update/1.x` request: 0, 1,
/// 4 or 5 (1.4 with `acknowledgeHolderBreak` and the declared held-key codes,
/// `vta/dids/_shared/0.6` §22).
fn update_minor(doc: &TrustTask<Value>) -> u8 {
    let uri = doc.type_uri.to_string();
    match uri.split('#').next() {
        Some(vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5) => 5,
        Some(vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_4) => 4,
        Some(vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1) => 1,
        _ => 0,
    }
}

/// Add the `update/1.1` response members, read from the entry just published:
/// `scidAlsoKnownAs` as that document has it, and `scidDidUrl` always (update
/// 1.1 item 6); and with `v1_4`, `xwingKeyAgreement`, `mlKem1024KeyAgreement`, `mlKem1024VerificationMethod` and
/// `pqHybridDidcomm`, each as that document has it (update 1.4).
fn with_scid_alias_report(
    mut body: vta_sdk::protocols::did_management::update::UpdateDidWebvhResultBody,
    v1_4: bool,
) -> Result<vta_sdk::protocols::did_management::update::UpdateDidWebvhResultBody, AppError> {
    let entry: Value = serde_json::from_str(&body.new_log_entry)
        .map_err(|e| AppError::Internal(format!("read the published entry: {e}")))?;
    let document = entry
        .get("state")
        .ok_or_else(|| AppError::Internal("the published entry has no state".into()))?;
    let (_, url) = vta_sdk::did_scid::scid_forms(&body.did)
        .ok_or_else(|| AppError::Internal(format!("{} has no did:scid form", body.did)))?;
    body.scid_also_known_as = Some(operations::did_webvh::presentation::document_lists_alias(
        document,
    ));
    body.scid_did_url = Some(url);
    if v1_4 {
        // This VTA lists no X-Wing key, so a published entry never has one;
        // reported as the document has it all the same.
        body.xwing_key_agreement = Some(operations::did_webvh::publishes_xwing_key_agreement(
            document,
        ));
        let (listed, method, pq) = operations::did_webvh::ml_kem_1024_report(document, &body.did);
        body.ml_kem_1024_key_agreement = Some(listed);
        body.ml_kem_1024_verification_method = method;
        body.pq_hybrid_didcomm = Some(pq);
    }
    Ok(body)
}

/// Wrapper carrying `RotateDidWebvhKeysBody` plus the target `did`.
/// The trust-task envelope has no URL path; the caller must include
/// the DID at the payload top level.
#[derive(Debug, serde::Deserialize)]
struct RotateKeysWithDid {
    did: String,
    #[serde(flatten)]
    body: RotateDidWebvhKeysBody,
}

/// Wrapper carrying `UpdateDidWebvhBody` plus the target `did`. Same
/// rationale as [`RotateKeysWithDid`].
#[derive(Debug, serde::Deserialize)]
pub(super) struct UpdateDidWithDid {
    pub(super) did: String,
    #[serde(flatten)]
    pub(super) body: UpdateDidWebvhBody,
}

/// `vta/webvh/servers/domains/0.1` — relay a hosting server's caller-scoped
/// domain view.
///
/// The VTA holds the registration and the credentials; the *server* holds the
/// ACL that decides which domains this caller may use. The relay is therefore
/// deliberately transparent — no second filter here, because narrowing a list
/// the server already scoped would report fewer domains than the caller may
/// actually use, and the caller has no way to tell that happened.
/// `spec/vta/webvh/servers/reconcile/0.1` — diff a hosting server's DIDs against
/// this VTA's records. Read-only; super-admin (the operation explains why).
pub(super) async fn handle_servers_reconcile(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: ReconcileWebvhServerDidsBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::reconcile_webvh_server_dids(
        &deps,
        auth,
        vta_did.as_deref(),
        &req.server_id,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => servers_reject(
            &doc,
            e,
            vti_specs::vta::webvh::servers::reconcile::v0_1::error_codes::NOT_FOUND,
        ),
    }
}

/// [`app_error_to_reject`] for a `vta/webvh/servers/*` task whose specification
/// declares `notFound` (trustoverip/dtgwg-trust-tasks-tf#1433): a server this VTA
/// has no registration for answers that code, not a generic `taskFailed`.
fn servers_reject(
    doc: &TrustTask<Value>,
    e: AppError,
    not_found: trust_tasks_rs::DeclaredErrorCode,
) -> TrustTaskOutcome {
    match e {
        AppError::NotFound(why) => reject_declared(doc, not_found, why),
        other => app_error_to_reject(doc, other),
    }
}

/// `spec/vta/webvh/servers/retire-orphan/0.1` — remove a slot the host serves
/// and this VTA has no record of. Destructive, no undo, super-admin.
///
/// The refusals are the interesting half. Three conditions decline, and each
/// carries the specification's extended code in `details.reason` so a caller
/// keys on a stable field rather than on prose — the same shape the consent
/// gate uses. Two of the three are *uncertainty* rather than contradiction,
/// and refusing on uncertainty is deliberate: the alternative to a false
/// refusal is a retry, and the alternative to a false removal is nothing.
pub(super) async fn handle_servers_retire_orphan(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use vta_sdk::protocols::did_management::servers::RetireOrphanSlotBody;
    let req: RetireOrphanSlotBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::retire_orphan_slot(&deps, auth, vta_did.as_deref(), &req).await {
        Ok(Ok(body)) => success_response(&doc, body),
        Ok(Err(refusal)) => {
            tracing::info!(
                caller = %auth.did,
                server_id = %req.server_id,
                slot_id = %req.slot_id,
                code = refusal.code(),
                "retire-orphan refused"
            );
            super::helpers::reject_with(
                &doc,
                trust_tasks_rs::RejectReason::TaskFailed {
                    reason: refusal.message(),
                    details: Some(serde_json::json!({
                        "reason": refusal.code(),
                        "serverId": req.server_id,
                        "slotId": req.slot_id,
                    })),
                },
            )
        }
        Err(e) => servers_reject(
            &doc,
            e,
            vti_specs::vta::webvh::servers::retire_orphan::v0_1::error_codes::NOT_FOUND,
        ),
    }
}

pub(super) async fn handle_servers_domains(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let req: ListWebvhServerDomainsBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let did_resolver = match state.did_resolver.as_ref() {
        Some(r) => r,
        None => {
            return app_error_to_reject(
                &doc,
                AppError::Internal("DID resolver not available".into()),
            );
        }
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = operations::did_webvh::WebvhDeps::from_app_state(state, did_resolver);
    match operations::did_webvh::list_webvh_server_domains(
        &deps,
        auth,
        vta_did.as_deref(),
        &req.server_id,
    )
    .await
    {
        Ok(body) => success_response(&doc, body),
        Err(e) => servers_reject(
            &doc,
            e,
            vti_specs::vta::webvh::servers::domains::v0_1::error_codes::NOT_FOUND,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(did: &str) -> TrustTask<Value> {
        serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:00000000-0000-4000-8000-000000000000",
            "type": "https://trusttasks.org/spec/vta/webvh/dids/delete/1.0",
            "issuer": "did:key:z6MkIssuer",
            "recipient": "did:key:z6MkVta",
            "payload": { "did": did },
        }))
        .expect("a well-formed Trust Task")
    }

    /// The case that sent two people to the wrong conclusion: a DID copied out
    /// of the `dids list` table, which elides the middle of the SCID, so the
    /// argument carries a literal `…` (U+2026).
    ///
    /// Before this guard it reached the store, missed, and came back as `not
    /// found` — which reads as "that DID was deleted" rather than "look at what
    /// you typed".
    #[test]
    fn a_truncated_did_is_refused_as_malformed_not_as_missing() {
        let bad = "did:webvh:QmbsoTcwkM\u{2026}:webvh.storm.ws:hurdle-surface";
        let outcome = reject_malformed_did(&doc(bad), bad).expect("a truncated DID is refused");

        let rendered = String::from_utf8_lossy(&outcome.body).to_string();
        assert!(
            rendered.contains("malformedRequest"),
            "must be malformedRequest, not a lookup miss: {rendered}"
        );
        // Naming the character is the whole value: `…` is invisible enough in a
        // terminal that "invalid character" alone would not land.
        assert!(
            rendered.contains("invalid character"),
            "the reason must name what is wrong with the argument: {rendered}"
        );
    }

    /// A DID this VTA does not hold is the declared
    /// `vta/webvh/dids/delete:notFound`, with the `notFound` discriminator kept
    /// in `details.reason`. A community retiring a room's DID reads that code as
    /// "nothing left to delete" (#3179); `taskFailed` read as a refusal for ever.
    #[test]
    fn delete_of_a_did_not_held_is_the_declared_not_found() {
        let did = "did:webvh:QmGone:example.com:room";
        let outcome = delete_reject(
            &doc(did),
            AppError::NotFound(operations::did_webvh::DID_NOT_REACHABLE.into()),
        );
        let body: Value = serde_json::from_slice(&outcome.body).expect("JSON body");
        let rendered = body.to_string();
        assert!(
            rendered.contains("vta/webvh/dids/delete:notFound"),
            "must be the declared code: {rendered}"
        );
        assert!(
            rendered.contains(vta_sdk::protocols::trust_task_reject_reasons::NOT_FOUND),
            "must keep the reason discriminator: {rendered}"
        );
        // Anything else is answered as any task's refusal.
        let other = delete_reject(&doc(did), AppError::Forbidden("no".into()));
        assert!(String::from_utf8_lossy(&other.body).contains("permissionDenied"));
    }

    /// Other ways an argument fails to be a DID, each refused here rather than
    /// deeper.
    #[test]
    fn other_non_dids_are_refused_too() {
        for bad in [
            "",
            "not-a-did",
            "did:webvh:has space",
            "did:webvh:tab\tchar",
        ] {
            assert!(
                reject_malformed_did(&doc(bad), bad).is_some(),
                "`{bad}` must be refused"
            );
        }
    }

    /// Each `vta/webvh/servers/*` task whose specification declares `notFound`
    /// (trustoverip/dtgwg-trust-tasks-tf#1433) answers that code for a server this
    /// VTA has no registration for, not a generic `taskFailed`.
    #[tokio::test]
    async fn an_unknown_server_is_each_tasks_declared_not_found() {
        let (mut state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state.did_resolver = Some(
            affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
                affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
            )
            .await
            .unwrap(),
        );
        let auth = crate::test_support::super_admin_claims();
        let task = |uri: &str, payload: Value| -> TrustTask<Value> {
            TrustTask::new(
                format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                uri.parse().unwrap(),
                payload,
            )
        };
        let code = |out: &TrustTaskOutcome| -> String {
            let body: Value = serde_json::from_slice(&out.body).expect("JSON");
            body["payload"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        const SPEC: &str = "https://trusttasks.org/spec/vta/webvh/servers/";

        let out = handle_servers_domains(
            &state,
            &auth,
            task(
                &format!("{SPEC}domains/0.1"),
                serde_json::json!({ "serverId": "no-such-server" }),
            ),
        )
        .await;
        assert_eq!(code(&out), "vta/webvh/servers/domains:notFound");

        let out = handle_servers_reconcile(
            &state,
            &auth,
            task(
                &format!("{SPEC}reconcile/0.1"),
                serde_json::json!({ "serverId": "no-such-server" }),
            ),
        )
        .await;
        assert_eq!(code(&out), "vta/webvh/servers/reconcile:notFound");

        let out = handle_servers_retire_orphan(
            &state,
            &auth,
            task(
                &format!("{SPEC}retire-orphan/0.1"),
                serde_json::json!({ "serverId": "no-such-server", "slotId": "slot-1" }),
            ),
        )
        .await;
        assert_eq!(code(&out), "vta/webvh/servers/retire-orphan:notFound");
    }

    /// A real DID passes through untouched — the guard must not become a
    /// second, stricter DID grammar that rejects things the store holds.
    #[test]
    fn a_well_formed_did_is_not_refused() {
        for good in [
            "did:webvh:QmbsoTcwkMjqaezmeFW4c6yth2sKDGtDiaGrzS1e3BvdZX:webvh.storm.ws:hurdle-surface",
            "did:key:z6MkhBYkvHQSLDmhVQWoy6ZiQc2VU3EFYjLz2KQ2YQDQ77Ag",
            "did:web:example.com%3A8443:path",
        ] {
            assert!(
                reject_malformed_did(&doc(good), good).is_none(),
                "`{good}` must pass"
            );
        }
    }
}

#[cfg(test)]
#[path = "webvh_key_role_gate_tests.rs"]
mod key_role_gate_tests;

#[cfg(test)]
#[path = "webvh_update_1_4_tests.rs"]
mod update_1_4_tests;
