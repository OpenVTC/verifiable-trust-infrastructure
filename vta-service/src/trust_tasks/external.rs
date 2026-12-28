//! External accounts (`external/*/0.1`, trust-tasks-tf #740) — the VTA as the
//! key authority for cloud and third-party accounts.
//!
//! The account store, drivers and scope checks live in `vta-external`; this
//! slice is the dispatch surface over them. Design:
//! `docs/05-design-notes/vta-external-accounts.md`.
//!
//! - **Management** (`external/accounts/*`) needs `external-accounts-manage` in
//!   the account's context, through the caller's act scope. Whether a change
//!   also needs other administrators is the approvals policy's decision, made
//!   on the spine before this slice runs (`pnm approvals require …`); suspend
//!   and binding revocation are meant to stay outside it.
//! - **Reads** (`list`, `get`) also answer a bound consumer — its own binding
//!   only, every other one omitted.
//! - **Issuance** (`external/credentials/issue`) checks, in the specification's
//!   order, before anything is signed: the account, the binding, the
//!   capability, the ceiling, the TTL, the rate. The credential leaves only
//!   sealed to the caller.
//!
//! Wire values are parsed into the generated `vti_specs::external`
//! types (which validates them) and answered by rendering JSON through the
//! generated response type of each task, so a response that drifted from its
//! schema fails here rather than at a consumer.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vti_specs::external as ext;

use vti_common::acl::Capability;
use vti_common::error::AppError;

use vta_external::driver::{self, DriverError, IssueRequest};
use vta_external::model::{AccountRecord, AccountState, Binding, SecretInfo, rfc3339};
use vta_external::scope::{self, RequestedScope, ScopeRefusal};
use vta_external::{fingerprint, store};

use crate::auth::AuthClaims;
use crate::server::AppState;

use trust_tasks_rs::RejectReason;

use super::helpers::{
    TRANSPORT_TRUST_TASK, TrustTaskOutcome, app_error_to_reject, parse_payload, reject_declared,
    reject_with, reject_with_code, success_response,
};

// ─── Shared plumbing ─────────────────────────────────────────────────────────

/// Whether the caller holds `cap` ([`AuthClaims::holds`]). Mirrors
/// [`super::helpers::require_capability`], answering a bool so a read can fall
/// through from one standing to the next.
async fn holds(state: &AppState, auth: &AuthClaims, cap: Capability) -> bool {
    match vti_common::acl::get_acl_entry(&state.acl_ks, &auth.did).await {
        Ok(entry) => auth.holds(entry.as_ref(), cap),
        Err(e) => {
            tracing::error!(error = %e, did = %auth.did, "ACL read failed during an external-accounts check; refusing");
            false
        }
    }
}

/// `external-accounts-manage` in `context`, through the act scope.
async fn require_manage(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    context: &str,
) -> Result<(), TrustTaskOutcome> {
    if holds(state, auth, Capability::ExternalAccountsManage).await
        && auth.has_context_access(context)
    {
        return Ok(());
    }
    Err(reject_with(
        doc,
        RejectReason::PermissionDenied {
            reason: format!(
                "{} does not hold external-accounts-manage in context {context}",
                auth.did
            ),
        },
    ))
}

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

/// The account's wire form, with its egress hosts derived from its settings.
fn wire(rec: &AccountRecord) -> Value {
    let egress = driver::driver_for(rec.model())
        .map(|d| d.egress_hosts(&rec.settings))
        .unwrap_or_default();
    rec.to_wire(&egress)
}

/// The account as a bound consumer may see it: its own binding, no other.
fn wire_for_consumer(rec: &AccountRecord, consumer: &str) -> Value {
    let mut view = rec.clone();
    view.bindings.retain(|b| b.consumer == consumer);
    wire(&view)
}

/// A value of a generated payload as JSON, for the domain types to read.
fn json_of<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

async fn audit(
    state: &AppState,
    action: &str,
    auth: &AuthClaims,
    resource: &str,
    outcome: &str,
    context: &str,
) {
    if let Err(e) = crate::audit::record(
        &state.audit_sink,
        action,
        &auth.did,
        Some(resource),
        outcome,
        Some(TRANSPORT_TRUST_TASK),
        Some(context),
    )
    .await
    {
        tracing::warn!(error = %e, action, "audit record failed for an external-accounts task");
    }
}

async fn audit_detail(
    state: &AppState,
    action: &str,
    auth: &AuthClaims,
    resource: &str,
    outcome: &str,
    context: &str,
    detail: &str,
) {
    if let Err(e) = crate::audit::record_with_detail(
        &state.audit_sink,
        action,
        &auth.did,
        Some(resource),
        outcome,
        Some(TRANSPORT_TRUST_TASK),
        Some(context),
        Some(detail),
    )
    .await
    {
        tracing::warn!(error = %e, action, "audit record failed for an external-accounts task");
    }
}

/// Load an account for management, answering `external:notFound` when absent.
async fn load_for_manage(
    state: &AppState,
    doc: &TrustTask<Value>,
    context: &str,
    id: &str,
    not_found: trust_tasks_rs::DeclaredErrorCode,
) -> Result<AccountRecord, TrustTaskOutcome> {
    match store::get(&state.external_accounts_ks, context, id).await {
        Ok(Some(rec)) => Ok(rec),
        Ok(None) => Err(reject_declared(
            doc,
            not_found,
            format!("no external account {id} in context {context}"),
        )),
        Err(e) => Err(app_error_to_reject(doc, e)),
    }
}

/// `context` and `id`, common to every account task.
fn context_and_id(doc: &TrustTask<Value>) -> (String, String) {
    let s = |k: &str| {
        doc.payload
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    (s("context"), s("id"))
}

// ─── Reads ───────────────────────────────────────────────────────────────────

const LIST_DEFAULT_LIMIT: usize = 50;

/// `external/accounts/list/0.2`.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::list::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let context = req.context.to_string();
    let in_context = auth.has_context_access(&context);
    let manager = in_context && holds(state, auth, Capability::ExternalAccountsManage).await;
    let consumer = !manager && in_context && holds(state, auth, Capability::ExternalAuthUse).await;
    if !manager && !consumer {
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: format!(
                    "{} may neither manage nor use external accounts in {context}",
                    auth.did
                ),
            },
        );
    }

    let want_state = req
        .state
        .as_ref()
        .map(|s| json_of(s).as_str().unwrap_or("").to_string());
    let want_model = req
        .model
        .as_ref()
        .map(|m| json_of(m).as_str().unwrap_or("").to_string());
    let limit = req
        .limit
        .map(|l| usize::try_from(l.get()).unwrap_or(usize::MAX).clamp(1, 500))
        .unwrap_or(LIST_DEFAULT_LIMIT);
    let after = req.cursor.as_ref().map(|c| c.to_string());

    let all = match store::list(&state.external_accounts_ks, &context).await {
        Ok(a) => a,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let matching: Vec<AccountRecord> = all
        .into_iter()
        .filter(|a| {
            let state_ok = match &want_state {
                Some(s) => a.state.as_str() == s,
                None => a.state != AccountState::Archived,
            };
            let model_ok = want_model.as_deref().is_none_or(|m| a.model() == m);
            let bound_ok = manager || a.binding_for(&auth.did).is_some();
            state_ok && model_ok && bound_ok
        })
        // Ordered by id; the cursor is the last id of the previous page.
        .filter(|a| after.as_deref().is_none_or(|c| a.id.as_str() > c))
        .take(limit + 1)
        .collect();
    let more = matching.len() > limit;
    let page = &matching[..matching.len().min(limit)];
    let accounts: Vec<Value> = page
        .iter()
        .map(|a| {
            if manager {
                wire(a)
            } else {
                wire_for_consumer(a, &auth.did)
            }
        })
        .collect();
    let mut out = json!({ "accounts": accounts });
    if more && let Some(last) = page.last() {
        out["nextCursor"] = Value::String(last.id.clone());
    }
    respond::<t::Response>(&doc, out)
}

/// `external/accounts/get/0.2`.
pub(super) async fn handle_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::get::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    let not_found = || {
        reject_declared(
            &doc,
            t::error_codes::NOT_FOUND,
            format!("no external account {id} in context {context}"),
        )
    };
    let in_context = auth.has_context_access(&context);
    let rec = match store::get(&state.external_accounts_ks, &context, &id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => return not_found(),
        Err(e) => return app_error_to_reject(&doc, e),
    };
    if in_context && holds(state, auth, Capability::ExternalAccountsManage).await {
        return respond::<t::Response>(&doc, json!({ "account": wire(&rec) }));
    }
    // Anyone else learns nothing — not even that the account exists.
    if in_context
        && rec.binding_for(&auth.did).is_some()
        && holds(state, auth, Capability::ExternalAuthUse).await
    {
        return respond::<t::Response>(
            &doc,
            json!({ "account": wire_for_consumer(&rec, &auth.did) }),
        );
    }
    not_found()
}

/// `external/accounts/setup/0.1`.
pub(super) async fn handle_setup(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::setup::v0_1 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(d) = driver::driver_for(rec.model()) else {
        return app_error_to_reject(
            &doc,
            AppError::Internal(format!("no driver for {}", rec.model())),
        );
    };
    respond::<t::Response>(&doc, json!({ "setup": d.setup(&rec) }))
}

// ─── Create / update ─────────────────────────────────────────────────────────

/// `external/accounts/create/0.2`.
pub(super) async fn handle_create(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::create::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    match vta_support::contexts::get_context(&state.contexts_ks, &context).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return reject_declared(
                &doc,
                t::error_codes::NOT_FOUND,
                format!("context {context} does not exist"),
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }
    let settings = json_of(&req.settings);
    let model = vta_external::model::model_of(&settings).to_string();
    let invalid = |member: &str, why: String| {
        reject_with_code(
            &doc,
            declared(t::error_codes::INVALID_SETTINGS),
            why,
            Some(json!({ "member": member })),
        )
    };
    let Some(d) = driver::driver_for(&model) else {
        return reject_declared(
            &doc,
            t::error_codes::MODEL_UNSUPPORTED,
            format!(
                "model {model} is not implemented by this custodian (it serves: {})",
                driver::SUPPORTED_MODELS.join(", ")
            ),
        );
    };
    if let Err(e) = d.validate_settings(&settings) {
        return invalid(e.member, e.why);
    }

    let now = affinidi_time::now();
    let rec = AccountRecord {
        id: id.clone(),
        label: req.label.to_string(),
        context: context.clone(),
        settings,
        state: AccountState::Active,
        public_material: None,
        secret: None,
        bindings: Vec::new(),
        // Nothing is usable until the provider-side setup (and, for a static
        // model, its secret) is done and a probe has shown it works.
        provider_setup_required: true,
        last_probe: None,
        created_at: now,
        updated_at: now,
    };
    match store::insert_new(&state.external_accounts_ks, &rec).await {
        Ok(true) => {}
        Ok(false) => {
            return reject_declared(
                &doc,
                t::error_codes::ALREADY_EXISTS,
                format!(
                    "account id {id} is taken in context {context} (ids of deleted accounts are never reused)"
                ),
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }
    audit(
        state,
        "external.account.create",
        auth,
        &id,
        "success",
        &context,
    )
    .await;
    respond::<t::Response>(&doc, json!({ "account": wire(&rec) }))
}

/// The generated `DeclaredErrorCode` as a wire code, for a refusal that also
/// carries `details`.
fn declared(code: trust_tasks_rs::DeclaredErrorCode) -> trust_tasks_rs::TrustTaskCode {
    trust_tasks_rs::TrustTaskCode::Extended {
        slug: code.namespace().to_string(),
        local: code.local().to_string(),
    }
}

/// `external/accounts/update/0.2`.
pub(super) async fn handle_update(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::update::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let _guard = store::write_lock().await;
    let mut rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state == AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::ARCHIVED,
            format!("account {id} is archived; restore it before changing it"),
        );
    }
    if let Some(label) = &req.label {
        rec.label = label.to_string();
    }
    if let Some(settings) = &req.settings {
        let settings = json_of(settings);
        let invalid = |member: &str, why: String| {
            reject_with_code(
                &doc,
                declared(t::error_codes::INVALID_SETTINGS),
                why,
                Some(json!({ "member": member })),
            )
        };
        if vta_external::model::model_of(&settings) != rec.model() {
            return invalid(
                "model",
                format!("an account's model cannot change (it is {})", rec.model()),
            );
        }
        let Some(d) = driver::driver_for(rec.model()) else {
            return app_error_to_reject(
                &doc,
                AppError::Internal(format!("no driver for {}", rec.model())),
            );
        };
        if let Err(e) = d.validate_settings(&settings) {
            return invalid(e.member, e.why);
        }
        if settings != rec.settings {
            // Replaced whole, never merged: what is stored is what was approved.
            rec.settings = settings;
            rec.provider_setup_required = true;
        }
    }
    rec.updated_at = affinidi_time::now();
    if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
        return app_error_to_reject(&doc, e);
    }
    audit(
        state,
        "external.account.update",
        auth,
        &id,
        "success",
        &context,
    )
    .await;
    respond::<t::Response>(&doc, json!({ "account": wire(&rec) }))
}

// ─── Secret ──────────────────────────────────────────────────────────────────

/// `external/accounts/secret/set/0.1`. The bundle is sealed in the
/// administrator's client to a wrapping key from `keys/import-wrapping-key`,
/// and carries an `ExternalSecret` naming this account.
pub(super) async fn handle_secret_set(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::secret::set::v0_1 as t;
    use vta_sdk::sealed_transfer::SealedPayloadV1;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state == AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::ARCHIVED,
            format!("account {id} is archived; restore it before setting its secret"),
        );
    }
    if !driver::driver_for(rec.model()).is_some_and(|d| d.holds_secret()) {
        return reject_declared(
            &doc,
            t::error_codes::NOT_STATIC_MODEL,
            format!("a {} account holds no secret", rec.model()),
        );
    }

    let unseal_failed = |why: String| reject_declared(&doc, t::error_codes::UNSEAL_FAILED, why);
    let (opened, wrapping_pub) = match state
        .wrapping_cache
        .open_sealed_with(req.wrapping_key_id.as_str(), req.sealed_secret.as_str())
        .await
    {
        Ok(o) => o,
        Err(e) => return unseal_failed(format!("the bundle did not open: {e}")),
    };
    if let Err(why) = verify_producer(&opened, &wrapping_pub) {
        return unseal_failed(why);
    }
    let SealedPayloadV1::ExternalSecret(bundle) = opened.payload else {
        return unseal_failed("the bundle does not carry an external secret".into());
    };
    if bundle.context != context || bundle.account != id {
        return unseal_failed(format!(
            "the bundle was sealed for {}/{}, not {context}/{id}",
            bundle.context, bundle.account
        ));
    }
    if bundle.secret.is_empty() {
        return unseal_failed("the sealed secret is empty".into());
    }
    // A secret cannot be paired with the wrong key id.
    if let Some(claimed) = &bundle.access_key_id
        && vta_external::s3_presign::access_key_id(&rec.settings) != Some(claimed.as_str())
    {
        return unseal_failed(format!(
            "the bundle's secret belongs to access key {claimed}, not this account's"
        ));
    }

    let seed_id = match store::store_secret(
        &state.external_secrets_ks,
        &state.keys_ks,
        &state.key_engine,
        &context,
        &id,
        bundle.secret.as_bytes(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let key = match fingerprint::key(&state.external_secrets_ks).await {
        Ok(k) => k,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let print = fingerprint::of(&key, bundle.secret.as_bytes());
    drop(bundle);

    let now = affinidi_time::now();
    let _guard = store::write_lock().await;
    let mut rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    rec.secret = Some(SecretInfo {
        fingerprint: print.clone(),
        set_at: now,
        seed_id,
    });
    // Cleared by a probe that succeeds with the new secret, not by setting it.
    rec.provider_setup_required = true;
    rec.updated_at = now;
    if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
        return app_error_to_reject(&doc, e);
    }
    audit_detail(
        state,
        "external.account.secret_set",
        auth,
        &id,
        "success",
        &context,
        &format!("fingerprint:{print}"),
    )
    .await;
    respond::<t::Response>(&doc, json!({ "fingerprint": print, "setAt": rfc3339(now) }))
}

/// Check a sealed bundle's producer assertion. `DidSigned` is verified against
/// the producer's `did:key`; `PinnedOnly` is accepted because the bundle was
/// sealed to a single-use wrapping key the authenticated caller was handed
/// seconds before, and arrived inside its signed request. `Attested` is not a
/// thing an administrator's client produces.
fn verify_producer(
    opened: &vta_sdk::sealed_transfer::OpenedBundle,
    wrapping: &vta_keys::wrapping::WrappingRecipient,
) -> Result<(), String> {
    use vta_sdk::sealed_transfer::verify::{
        VerifiedAssertion, verify_producer_assertion_v2_with_pubkey,
        verify_producer_assertion_v3_with_pubkey, verify_producer_assertion_with_pubkey,
    };
    use vta_sdk::sealed_transfer::{AssertionProof, VERSION_V2, VERSION_V3};
    let producer = &opened.producer;
    let pubkey = match &producer.proof {
        AssertionProof::PinnedOnly => None,
        AssertionProof::DidSigned(_) => Some(
            affinidi_crypto::did_key::did_key_to_ed25519_pub(&producer.producer_did)
                .map_err(|e| format!("a DID-signed producer must be an Ed25519 did:key: {e}"))?,
        ),
        _ => return Err("unexpected producer assertion for an administrator's secret".into()),
    };
    // A v2 bundle's assertion binds the wrapping key's X-Wing key too, and a
    // v3 bundle's its ML-KEM-1024 key, each under its own domain tag, so each
    // is verified as its own version — never as v1.
    let verified = if opened.version == VERSION_V3 {
        verify_producer_assertion_v3_with_pubkey(
            producer,
            &wrapping.x25519,
            &wrapping.ml_kem_1024_key,
            &opened.bundle_id,
            pubkey.as_ref(),
        )
    } else if opened.version == VERSION_V2 {
        verify_producer_assertion_v2_with_pubkey(
            producer,
            &wrapping.x25519,
            &wrapping.kem_key,
            &opened.bundle_id,
            pubkey.as_ref(),
        )
    } else {
        verify_producer_assertion_with_pubkey(
            producer,
            &wrapping.x25519,
            &opened.bundle_id,
            pubkey.as_ref(),
        )
    }
    .map_err(|e| format!("producer assertion did not verify: {e}"))?;
    match verified {
        VerifiedAssertion::PinnedOnlyAcknowledged(_) | VerifiedAssertion::DidSignedVerified(_) => {
            Ok(())
        }
        _ => Err("unexpected producer assertion for an administrator's secret".into()),
    }
}

// ─── Bindings ────────────────────────────────────────────────────────────────

/// `external/accounts/bindings/grant/0.2`.
pub(super) async fn handle_bindings_grant(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::bindings::grant::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let mut binding: Binding = match serde_json::from_value(json_of(&req.binding)) {
        Ok(b) => b,
        Err(e) => {
            return reject_with(
                &doc,
                RejectReason::MalformedRequest {
                    reason: format!("binding: {e}"),
                },
            );
        }
    };
    let _guard = store::write_lock().await;
    let mut rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state == AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::ARCHIVED,
            format!("account {id} is archived; restore it before binding to it"),
        );
    }
    if let Err(why) = scope::validate_ceiling(rec.model(), binding.scope_ceiling.as_ref()) {
        return reject_declared(&doc, t::error_codes::CEILING_NOT_APPLICABLE, why);
    }
    let now = affinidi_time::now();
    binding.granted_at = Some(now);
    // One binding per consumer: a grant replaces, never adds a second.
    rec.bindings.retain(|b| b.consumer != binding.consumer);
    let consumer = binding.consumer.clone();
    rec.bindings.push(binding);
    rec.updated_at = now;
    if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
        return app_error_to_reject(&doc, e);
    }
    audit_detail(
        state,
        "external.account.binding_grant",
        auth,
        &id,
        "success",
        &context,
        &format!("consumer:{consumer}"),
    )
    .await;
    respond::<t::Response>(&doc, json!({ "account": wire(&rec) }))
}

/// `external/accounts/bindings/revoke/0.2`. Never consent-gated by design:
/// taking authority away must be fast and possible alone.
pub(super) async fn handle_bindings_revoke(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::bindings::revoke::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    let consumer = req.consumer.to_string();
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let _guard = store::write_lock().await;
    let mut rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await
    {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let before = rec.bindings.len();
    rec.bindings.retain(|b| b.consumer != consumer);
    if rec.bindings.len() == before {
        return reject_declared(
            &doc,
            t::error_codes::NO_SUCH_BINDING,
            format!("account {id} has no binding for {consumer}"),
        );
    }
    rec.updated_at = affinidi_time::now();
    if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
        return app_error_to_reject(&doc, e);
    }
    audit_detail(
        state,
        "external.account.binding_revoke",
        auth,
        &id,
        "success",
        &context,
        &format!("consumer:{consumer}"),
    )
    .await;
    respond::<t::Response>(&doc, json!({ "account": wire(&rec) }))
}

// ─── Probe and keys ──────────────────────────────────────────────────────────

/// `external/accounts/probe/0.2`. A provider refusal is a successful response
/// with `ok: false`.
pub(super) async fn handle_probe(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::probe::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state == AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::ARCHIVED,
            format!("account {id} is archived; restore it first"),
        );
    }
    let Some(d) = driver::driver_for(rec.model()) else {
        return app_error_to_reject(
            &doc,
            AppError::Internal(format!("no driver for {}", rec.model())),
        );
    };
    let secret = match load_secret(state, &rec).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // No lock across the provider round trip.
    let report = d
        .probe(
            &rec,
            secret.as_deref().map(String::as_str),
            vta_external::driver::probe_client(),
            affinidi_time::now(),
        )
        .await;
    drop(secret);
    let ok = report["ok"] == true;
    // An exchange alone proves the provider trusts the key, not that the
    // account can do what its bindings will ask: only a complete probe clears.
    let complete = report["complete"] == true;

    {
        let _guard = store::write_lock().await;
        let mut rec =
            match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
                Ok(r) => r,
                Err(resp) => return resp,
            };
        rec.last_probe = Some(report.clone());
        if ok && complete {
            rec.provider_setup_required = false;
        }
        rec.updated_at = affinidi_time::now();
        if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
            return app_error_to_reject(&doc, e);
        }
    }
    audit(
        state,
        "external.account.probe",
        auth,
        &id,
        if ok { "success" } else { "failure" },
        &context,
    )
    .await;
    respond::<t::Response>(&doc, json!({ "report": report }))
}

/// `external/accounts/keys/rotate/0.2`. No model this build serves holds a key
/// (`s3-static-presign` holds a secret, rotated with `secret/set`), so every
/// account is refused with `notKeyModel`.
pub(super) async fn handle_keys_rotate(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::keys::rotate::v0_2 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state == AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::ARCHIVED,
            format!("account {id} is archived; restore it first"),
        );
    }
    reject_declared(
        &doc,
        t::error_codes::NOT_KEY_MODEL,
        format!(
            "a {} account holds a secret, not a key; replace it with external/accounts/secret/set",
            rec.model()
        ),
    )
}

async fn load_secret(
    state: &AppState,
    rec: &AccountRecord,
) -> Result<Option<zeroize::Zeroizing<String>>, AppError> {
    let Some(info) = &rec.secret else {
        return Ok(None);
    };
    store::load_secret(
        &state.external_secrets_ks,
        &state.keys_ks,
        &state.key_engine,
        &rec.context,
        &rec.id,
        info.seed_id,
    )
    .await
}

// ─── Lifecycle ───────────────────────────────────────────────────────────────

/// One state transition. `allowed` lists the states it may start from.
#[allow(clippy::too_many_arguments)]
async fn transition<R: DeserializeOwned + Serialize>(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    not_found: trust_tasks_rs::DeclaredErrorCode,
    invalid: trust_tasks_rs::DeclaredErrorCode,
    archived: Option<trust_tasks_rs::DeclaredErrorCode>,
    allowed: &[AccountState],
    to: AccountState,
    action: &str,
    before_commit: impl Fn(&AccountRecord) -> Result<(), TrustTaskOutcome>,
) -> TrustTaskOutcome {
    let (context, id) = context_and_id(doc);
    if let Err(r) = require_manage(state, auth, doc, &context).await {
        return r;
    }
    let _guard = store::write_lock().await;
    let mut rec = match load_for_manage(state, doc, &context, &id, not_found).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    // An archived account answers `external:archived` from the tasks for
    // which it is not a starting state; restore it first.
    if rec.state == AccountState::Archived
        && let Some(code) = archived
    {
        return reject_declared(
            doc,
            code,
            format!("account {id} is archived; restore it first"),
        );
    }
    if !allowed.contains(&rec.state) {
        return reject_declared(
            doc,
            invalid,
            format!(
                "account {id} is {}; this task needs it {}",
                rec.state.as_str(),
                allowed
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(" or ")
            ),
        );
    }
    if let Err(resp) = before_commit(&rec) {
        return resp;
    }
    rec.state = to;
    rec.updated_at = affinidi_time::now();
    if let Err(e) = store::put(&state.external_accounts_ks, &rec).await {
        return app_error_to_reject(doc, e);
    }
    audit(state, action, auth, &id, "success", &context).await;
    respond::<R>(doc, json!({ "account": wire(&rec) }))
}

/// `external/accounts/suspend/0.2` — the kill switch. Never consent-gated.
pub(super) async fn handle_suspend(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::suspend::v0_2 as t;
    if let Err(resp) = parse_payload::<t::Payload>(&doc) {
        return resp;
    }
    transition::<t::Response>(
        state,
        auth,
        &doc,
        t::error_codes::NOT_FOUND,
        t::error_codes::INVALID_TRANSITION,
        Some(t::error_codes::ARCHIVED),
        &[AccountState::Active],
        AccountState::Suspended,
        "external.account.suspend",
        |_| Ok(()),
    )
    .await
}

/// `external/accounts/resume/0.2`.
pub(super) async fn handle_resume(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::resume::v0_2 as t;
    if let Err(resp) = parse_payload::<t::Payload>(&doc) {
        return resp;
    }
    let refuse_setup = |rec: &AccountRecord| {
        if rec.provider_setup_required {
            Err(reject_declared(
                &doc,
                t::error_codes::PROVIDER_SETUP_REQUIRED,
                format!(
                    "account {} needs its provider setup completed and a successful probe first",
                    rec.id
                ),
            ))
        } else {
            Ok(())
        }
    };
    transition::<t::Response>(
        state,
        auth,
        &doc,
        t::error_codes::NOT_FOUND,
        t::error_codes::INVALID_TRANSITION,
        Some(t::error_codes::ARCHIVED),
        &[AccountState::Suspended],
        AccountState::Active,
        "external.account.resume",
        refuse_setup,
    )
    .await
}

/// `external/accounts/archive/0.2`.
pub(super) async fn handle_archive(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::archive::v0_2 as t;
    if let Err(resp) = parse_payload::<t::Payload>(&doc) {
        return resp;
    }
    transition::<t::Response>(
        state,
        auth,
        &doc,
        t::error_codes::NOT_FOUND,
        t::error_codes::INVALID_TRANSITION,
        Some(t::error_codes::ARCHIVED),
        &[AccountState::Active, AccountState::Suspended],
        AccountState::Archived,
        "external.account.archive",
        |_| Ok(()),
    )
    .await
}

/// `external/accounts/restore/0.2` — back from the archive, **suspended**:
/// turning an account on again always goes through `resume`.
pub(super) async fn handle_restore(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::restore::v0_2 as t;
    if let Err(resp) = parse_payload::<t::Payload>(&doc) {
        return resp;
    }
    transition::<t::Response>(
        state,
        auth,
        &doc,
        t::error_codes::NOT_FOUND,
        t::error_codes::INVALID_TRANSITION,
        None,
        &[AccountState::Archived],
        AccountState::Suspended,
        "external.account.restore",
        |_| Ok(()),
    )
    .await
}

/// `external/accounts/delete/0.1` — archived accounts only; the id is retired.
pub(super) async fn handle_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::accounts::delete::v0_1 as t;
    let req: t::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let (context, id) = (req.context.to_string(), req.id.to_string());
    if let Err(r) = require_manage(state, auth, &doc, &context).await {
        return r;
    }
    let _guard = store::write_lock().await;
    let rec = match load_for_manage(state, &doc, &context, &id, t::error_codes::NOT_FOUND).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if rec.state != AccountState::Archived {
        return reject_declared(
            &doc,
            t::error_codes::INVALID_TRANSITION,
            format!(
                "account {id} is {}; archive it before deleting it",
                rec.state.as_str()
            ),
        );
    }
    if let Err(e) = store::delete(
        &state.external_accounts_ks,
        &state.external_secrets_ks,
        &context,
        &id,
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }
    let now = affinidi_time::now();
    audit(
        state,
        "external.account.delete",
        auth,
        &id,
        "success",
        &context,
    )
    .await;
    respond::<t::Response>(&doc, json!({ "id": id, "deletedAt": rfc3339(now) }))
}

// ─── Issuance ────────────────────────────────────────────────────────────────

/// `sealedCredential`'s bound in `external/credentials/issue/0.3`'s response.
const MAX_SEALED_CREDENTIAL: usize = 262_144;

/// The binding's rate, counted once for this issuance.
fn take_rate(
    state: &AppState,
    doc: &TrustTask<Value>,
    context: &str,
    id: &str,
    consumer: &str,
    per_minute: u32,
) -> Result<(), TrustTaskOutcome> {
    if state
        .external_rate
        .try_acquire(context, id, consumer, per_minute)
    {
        return Ok(());
    }
    Err(reject_declared_with(
        doc,
        ext::credentials::issue::v0_5::error_codes::RATE_LIMITED,
        format!("the binding's rate of {per_minute} per minute is exhausted"),
        json!({ "retryAfterSeconds": 60 }),
    ))
}

/// How many of a presigned set's requests, taken in order, are certain to fit
/// `sealedCredential`'s bound once sealed (`issue/0.3` item 7's
/// `details.maxOperations`), or `None` when not even one is.
///
/// Computed from [`sealed_armor_len_bound`](vta_sdk::sealed_transfer::sealed_armor_len_bound),
/// which takes every byte the sealed encoding's length depends on at its widest:
/// a sealed bundle's length varies with the randomness of its ciphertext, so a
/// count read off one trial seal could be one too many when the caller asks
/// again. The answer is therefore never more than fits, and at most a little
/// less. Nothing is sealed, signed or recorded to find it.
fn max_operations_that_fit(
    version: u8,
    payload: &vta_sdk::sealed_transfer::SealedPayloadV1,
    producer: &vta_sdk::sealed_transfer::ProducerAssertion,
) -> Option<usize> {
    use vta_sdk::sealed_transfer::{
        ExternalCredentialPayload, SealedPayloadV1, sealed_armor_len_bound_for,
    };
    let SealedPayloadV1::ExternalCredential(c) = payload else {
        return None;
    };
    let ExternalCredentialPayload::PresignedRequests {
        requests,
        expires_at,
    } = c.as_ref()
    else {
        return None;
    };
    let fits = |k: usize| {
        let prefix = SealedPayloadV1::ExternalCredential(Box::new(
            ExternalCredentialPayload::PresignedRequests {
                requests: requests[..k].to_vec(),
                expires_at: expires_at.clone(),
            },
        ));
        sealed_armor_len_bound_for(version, &prefix, producer)
            .is_ok_and(|len| len <= MAX_SEALED_CREDENTIAL)
    };
    // The bound grows with every request added, so the largest count that fits
    // is found by bisection: `lo` fits (or is 0), `hi` does not.
    let (mut lo, mut hi) = (0usize, requests.len());
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    (lo > 0).then_some(lo)
}

/// `issue/0.3` item 5 refused: alerted and audited, as the specification asks.
async fn refuse_outside(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    resource: &str,
    context: &str,
    refusal: String,
) -> TrustTaskOutcome {
    tracing::warn!(security_alert = true, consumer = %auth.did, account = %resource, refusal = %refusal,
        "external credential requested outside the binding's ceiling");
    audit_detail(
        state,
        "external.credential.issue",
        auth,
        resource,
        "denied",
        context,
        "scopeOutsideCeiling",
    )
    .await;
    reject_declared(
        doc,
        ext::credentials::issue::v0_5::error_codes::SCOPE_OUTSIDE_CEILING,
        refusal,
    )
}

/// A declared refusal with `details`, as `issue/0.3` declares several.
fn reject_declared_with(
    doc: &TrustTask<Value>,
    code: trust_tasks_rs::DeclaredErrorCode,
    message: impl Into<String>,
    details: Value,
) -> TrustTaskOutcome {
    reject_with_code(
        doc,
        trust_tasks_rs::TrustTaskCode::Extended {
            slug: code.namespace().to_string(),
            local: code.local().to_string(),
        },
        message,
        Some(details),
    )
}

/// `external/credentials/issue/0.3` – `0.5`: a credential under `scope`, or a
/// batch of at most 64 presigned requests under `presign` for an
/// `s3-static-presign` account.
///
/// At 0.5 the request names the key to seal to (`sealingKey`, a fresh
/// ML-KEM-1024 encapsulation key), and Conformance item 0 runs before anything
/// else is read: the key must be 1568 bytes and pass the FIPS 203 §7.2 modulus
/// check (`sealingKeyInvalid`), and a caller whose DID document lists ML-DSA
/// methods under `authentication` must have signed with one of them
/// (`permissionDenied`). The answer is sealed version 3 to that key alone
/// (item 13); no key is ever resolved from the caller's DID at 0.5. 0.4 seals
/// to the caller's published X-Wing key (v2), else its X25519 key (v1), and
/// 0.3 always to the X25519 key (v1).
///
/// The checks then run in the specification's order, before anything is signed:
/// the binding (1), the capability (2), the account (3), the request's shape and
/// the batch rules (4), the ceiling (5) and the TTL (6). A `scope` then counts
/// against the binding's rate before the provider is asked. For `presign`, the
/// custodian resolves the caller's key-agreement key, presigns and seals (none
/// of which contacts the provider), and refuses a set whose armor would exceed
/// `sealedCredential`'s bound with `responseTooLarge`, naming in
/// `details.maxOperations` how many of the batch's operations, in order, would
/// fit (item 7). Only a batch that fits counts against the binding's rate
/// (item 8); one refused anywhere before that has obtained nothing and spent
/// nothing. A batch is signed exactly as the table says (`vta_external::batch`,
/// `s3_presign`), sealed as a `PresignedRequestSet`, and audited by its object,
/// upload id and operations, never by a URL; a refused set is dropped
/// unreturned and never logged (each entry zeroizes its URL).
pub(super) async fn handle_issue(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use ext::credentials::issue::v0_5 as t;
    // 0.3 and 0.4 take the same request and give the same response, and differ
    // only in what an answer is sealed to (0.4 Conformance item 13). 0.5 adds
    // `sealingKey`, the one key its answer is sealed to.
    let uri = doc.type_uri.to_string();
    let version = if uri == vta_sdk::trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5 {
        IssueVersion::V0_5
    } else if uri == vta_sdk::trust_tasks::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4 {
        IssueVersion::V0_4
    } else {
        IssueVersion::V0_3
    };
    use vta_external::batch::{self, BatchRefusal};
    // The schema bounds a batch at 64; refused as the malformed request it is,
    // before any domain check.
    let ops = doc.payload["presign"]["requests"]
        .as_array()
        .map_or(0, Vec::len);
    if ops > batch::MAX_OPERATIONS {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: format!(
                    "a batch holds at most {} operations, not {ops}",
                    batch::MAX_OPERATIONS
                ),
            },
        );
    }

    // 0. (0.5) The key to seal to, then the signer, before the binding: an
    //    unbound caller with a bad key learns only that the key is bad.
    let request_key = if version == IssueVersion::V0_5 {
        let key = match request_sealing_key(&doc) {
            Ok(k) => k,
            Err(why) => return reject_declared(&doc, t::error_codes::SEALING_KEY_INVALID, why),
        };
        if let Err(why) = require_post_quantum_signer(state, &doc, &auth.did).await {
            return reject_with(&doc, RejectReason::PermissionDenied { reason: why });
        }
        Some(key)
    } else {
        None
    };

    let req = match read_issue_request(&doc, version) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let IssueAsk {
        context,
        account: id,
        ttl_seconds: ttl,
        scope: scope_req,
        presign: batch_req,
    } = req;
    let scope_req = scope_req.as_ref();
    let batch_req = batch_req.as_ref();
    let ttl = u32::try_from(ttl).unwrap_or(u32::MAX);
    let resource = format!("{context}/{id}");

    // 1. The binding, against the proven caller; `notFound` to everyone else.
    let rec = match store::get(&state.external_accounts_ks, &context, &id).await {
        Ok(r) => r,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let bound = rec
        .as_ref()
        .and_then(|r| r.binding_for(&auth.did).cloned().map(|b| (r, b)));
    let Some((rec, binding)) = bound else {
        if holds(state, auth, Capability::ExternalAuthUse).await {
            tracing::warn!(security_alert = true, consumer = %auth.did, account = %resource,
                "external credential requested by a DID with no binding on the account");
            audit_detail(
                state,
                "external.credential.issue",
                auth,
                &resource,
                "denied",
                &context,
                "notBound",
            )
            .await;
        }
        return reject_declared(
            &doc,
            t::error_codes::NOT_FOUND,
            format!("no external account {id} in context {context} is bound to the caller"),
        );
    };

    // 2. The capability, in the account's context, through the act scope.
    if !(holds(state, auth, Capability::ExternalAuthUse).await && auth.has_context_access(&context))
    {
        audit_detail(
            state,
            "external.credential.issue",
            auth,
            &resource,
            "denied",
            &context,
            "permissionDenied",
        )
        .await;
        return reject_with(
            &doc,
            RejectReason::PermissionDenied {
                reason: format!(
                    "{} does not hold external-auth-use in context {context}",
                    auth.did
                ),
            },
        );
    }

    // 3. The account's state.
    if rec.state != AccountState::Active {
        return reject_declared(
            &doc,
            t::error_codes::NOT_ACTIVE,
            format!("account {id} is {}", rec.state.as_str()),
        );
    }
    let Some(d) = driver::driver_for(rec.model()).filter(|d| d.brokered()) else {
        return reject_declared(
            &doc,
            t::error_codes::NOT_BROKERED,
            format!(
                "a {} account is not used through credential issuance",
                rec.model()
            ),
        );
    };
    if rec.provider_setup_required {
        return reject_declared(
            &doc,
            t::error_codes::PROVIDER_SETUP_REQUIRED,
            format!("account {id} needs its provider setup completed and a complete probe"),
        );
    }

    // 4. The model's shape.
    let expected = if d.takes_presign() {
        "presign"
    } else {
        "scope"
    };
    if (batch_req.is_some()) != d.takes_presign() {
        return reject_declared_with(
            &doc,
            t::error_codes::REQUEST_SHAPE_MISMATCH,
            format!(
                "a {} account takes `{expected}` in this version",
                rec.model()
            ),
            json!({ "expected": expected }),
        );
    }

    // 4 (batch rules), 5 and 6.
    let ttl_too_long = |requested: u32, max: u32| {
        reject_declared_with(
            &doc,
            t::error_codes::TTL_TOO_LONG,
            format!("ttlSeconds {requested} exceeds the binding's maxTtlSeconds {max}"),
            json!({ "maxTtlSeconds": max }),
        )
    };
    let requested_scope: Option<RequestedScope> = match scope_req {
        Some(scope) => {
            let requested: RequestedScope = match serde_json::from_value(scope.clone()) {
                Ok(s) => s,
                Err(e) => {
                    return reject_with(
                        &doc,
                        RejectReason::MalformedRequest {
                            reason: format!("scope: {e}"),
                        },
                    );
                }
            };
            if requested.object_key.is_some() {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: "scope.objectKey is not used in this version".into(),
                    },
                );
            }
            match scope::check_against_binding(rec.model(), &binding, &requested, ttl) {
                Ok(()) => {}
                Err(ScopeRefusal::TtlTooLong { requested, max }) => {
                    return ttl_too_long(requested, max);
                }
                Err(refusal) => {
                    return refuse_outside(
                        state,
                        auth,
                        &doc,
                        &resource,
                        &context,
                        refusal.to_string(),
                    )
                    .await;
                }
            }
            Some(requested)
        }
        None => None,
    };
    if let Some(b) = batch_req {
        match batch::check_batch(&binding, b, ttl) {
            Ok(()) => {}
            Err(BatchRefusal::Invalid(why)) => {
                return reject_declared(&doc, t::error_codes::INVALID_BATCH, why);
            }
            Err(BatchRefusal::OutsideCeiling(why)) => {
                return refuse_outside(state, auth, &doc, &resource, &context, why).await;
            }
            Err(BatchRefusal::TtlTooLong { requested, max }) => {
                return ttl_too_long(requested, max);
            }
            // `BatchRefusal` is `#[non_exhaustive]`: a refusal not mapped here
            // is still a refusal of the batch.
            Err(other) => {
                return reject_declared(&doc, t::error_codes::INVALID_BATCH, other.to_string());
            }
        }
    }

    // The binding's rate: one issuance, whatever the size of the batch. For a
    // `scope`, here, before the provider is asked. A batch counts only once its
    // sealed answer is known to fit (items 7 and 8), below.
    let rate_after_sizing = batch_req.is_some();
    if !rate_after_sizing
        && let Err(refused) = take_rate(
            state,
            &doc,
            &context,
            &id,
            &auth.did,
            binding.rate_per_minute,
        )
    {
        return refused;
    }

    // The key to seal to, before anything is presigned (item 13): at 0.5 the
    // request's own key alone; before it, a caller with none is refused before
    // the answer is sized (item 7).
    let recipient = match request_key {
        Some(key) => vta_sdk::sealed_transfer::Recipient::MlKem1024(key),
        None => match sealing_key(&auth.did, version == IssueVersion::V0_4).await {
            Ok(k) => k,
            Err(why) => {
                #[allow(deprecated)] // 0.3 and 0.4 declare it; 0.5 does not.
                let code = ext::credentials::issue::v0_4::error_codes::NO_KEY_AGREEMENT;
                return reject_declared(&doc, code, why);
            }
        },
    };
    // Finding that key resolved the caller's DID, and its entry may have changed
    // since.
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        return app_error_to_reject(&doc, e);
    }

    let secret = match load_secret(state, rec).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    let now = affinidi_time::now();
    let issued = match (&requested_scope, batch_req) {
        (Some(scope), _) => {
            d.issue(IssueRequest {
                account: rec,
                secret: secret.as_deref().map(String::as_str),
                scope,
                ttl_seconds: ttl,
                source_cidrs: &binding.source_cidrs,
                now,
            })
            .await
        }
        (None, Some(b)) => {
            d.issue_batch(driver::BatchIssueRequest {
                account: rec,
                secret: secret.as_deref().map(String::as_str),
                batch: b,
                ttl_seconds: ttl,
                now,
            })
            .await
        }
        (None, None) => unreachable!("one of scope or presign was matched above"),
    };
    drop(secret);
    let issued = match issued {
        Ok(i) => i,
        Err(DriverError::SetupRequired(m)) => {
            return reject_declared(&doc, t::error_codes::PROVIDER_SETUP_REQUIRED, m);
        }
        Err(DriverError::Refused(m)) => {
            return reject_declared_with(
                &doc,
                t::error_codes::PROVIDER_REFUSED,
                m.clone(),
                json!({ "providerError": m.chars().take(2048).collect::<String>() }),
            );
        }
        Err(DriverError::Unavailable(m)) => {
            return reject_declared(&doc, t::error_codes::PROVIDER_UNAVAILABLE, m);
        }
        Err(DriverError::Internal(m)) => return app_error_to_reject(&doc, AppError::Internal(m)),
        // `DriverError` is `#[non_exhaustive]`: a class this task does not map
        // is a fault of the custodian's own.
        Err(other) => return app_error_to_reject(&doc, AppError::Internal(other.to_string())),
    };

    let expires_at = rfc3339(issued.expires_at);
    // What the audit row names: the scope, or the batch's object, upload id and
    // each operation with its part number and length — never a URL.
    let (echo_key, echo, audited) = match (&requested_scope, batch_req) {
        (Some(scope), _) => {
            let v = serde_json::to_value(scope).unwrap_or(Value::Null);
            ("scope", v.clone(), format!("scope:{v}"))
        }
        (None, Some(b)) => {
            let ops: Vec<String> = b
                .requests
                .iter()
                .map(|op| {
                    let v = serde_json::to_value(op).unwrap_or(Value::Null);
                    match (v.get("partNumber"), v.get("contentLength")) {
                        (Some(p), Some(l)) => format!("{}#{p}:{l}", batch::operation_name(op)),
                        (None, Some(l)) => format!("{}:{l}", batch::operation_name(op)),
                        _ => batch::operation_name(op).to_string(),
                    }
                })
                .collect();
            (
                "presign",
                serde_json::to_value(b).unwrap_or(Value::Null),
                format!(
                    "object:{}{} uploadId:{} ops:[{}]",
                    b.prefix.as_str(),
                    b.object_key.as_str(),
                    b.upload_id.as_ref().map(|u| u.as_str()).unwrap_or("-"),
                    ops.join(",")
                ),
            )
        }
        (None, None) => unreachable!(),
    };
    let payload = sealed_payload(issued);
    let sealed = match seal_credential(state, &recipient, &payload).await {
        Ok(s) => s,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // The response bounds `sealedCredential` at 256 KiB. The sealed-transfer
    // encoding carries each byte field as a CBOR array, which makes a presigned
    // request about 2.9 KiB once sealed and armored — more with a long object
    // key or upload id — so a batch can exceed it. It is refused rather than
    // truncated or answered out of schema, and the consumer asks in smaller
    // batches.
    if sealed.len() > MAX_SEALED_CREDENTIAL {
        let len = sealed.len();
        drop(sealed);
        // Item 7: refused before the rate (item 8), so it costs nothing.
        let fits = max_operations_that_fit(
            recipient.version(),
            &payload,
            &producer_assertion(state).await,
        );
        drop(payload);
        let message = format!(
            "the sealed answer to this batch would be {len} characters, over the \
             {MAX_SEALED_CREDENTIAL} `sealedCredential` allows; split the batch"
        );
        let code = t::error_codes::RESPONSE_TOO_LARGE;
        return match fits {
            Some(n) => reject_declared_with(&doc, code, message, json!({ "maxOperations": n })),
            None => reject_declared(&doc, code, message),
        };
    }
    drop(payload);
    // Item 8, for a batch: it fits, so now it counts.
    if rate_after_sizing
        && let Err(refused) = take_rate(
            state,
            &doc,
            &context,
            &id,
            &auth.did,
            binding.rate_per_minute,
        )
    {
        return refused;
    }
    audit_detail(
        state,
        "external.credential.issue",
        auth,
        &resource,
        "success",
        &context,
        &format!("{audited} expiresAt:{expires_at}"),
    )
    .await;
    let answer = json!({ "sealedCredential": sealed, "expiresAt": expires_at, echo_key: echo });
    match version {
        IssueVersion::V0_5 => respond::<t::Response>(&doc, answer),
        IssueVersion::V0_4 => {
            #[allow(deprecated)] // 0.4, still served.
            respond::<ext::credentials::issue::v0_4::Response>(&doc, answer)
        }
        IssueVersion::V0_3 => {
            #[allow(deprecated)] // 0.3, still served.
            respond::<ext::credentials::issue::v0_3::Response>(&doc, answer)
        }
    }
}

/// Which `external/credentials/issue` version a request was sent as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IssueVersion {
    V0_3,
    V0_4,
    V0_5,
}

/// What an issue request asks for, whichever version carried it.
struct IssueAsk {
    context: String,
    account: String,
    ttl_seconds: i64,
    /// The `scope` member, as sent; read as a [`RequestedScope`] in step 4.
    scope: Option<Value>,
    presign: Option<vta_external::batch::PresignBatch>,
}

/// Parse an issue request with its own version's generated type, then read
/// the members every version shares. 0.3 and 0.4 have no `sealingKey`, which
/// 0.5 requires, so each is parsed as itself; the presign batch has one shape
/// in all three.
fn read_issue_request(
    doc: &TrustTask<Value>,
    version: IssueVersion,
) -> Result<IssueAsk, TrustTaskOutcome> {
    use ext::credentials::issue::v0_5 as t;
    let neither = || {
        reject_with(
            doc,
            RejectReason::MalformedRequest {
                reason: "neither scope nor presign".into(),
            },
        )
    };
    let ask = match version {
        IssueVersion::V0_5 => match parse_payload::<t::Payload>(doc)? {
            t::Payload::Variant0 {
                context,
                account,
                scope,
                ttl_seconds,
                ..
            } => IssueAsk {
                context: context.to_string(),
                account: account.to_string(),
                ttl_seconds,
                scope: Some(json_of(&scope)),
                presign: None,
            },
            t::Payload::Variant1 {
                context,
                account,
                presign,
                ttl_seconds,
                ..
            } => IssueAsk {
                context: context.to_string(),
                account: account.to_string(),
                ttl_seconds,
                scope: None,
                presign: Some(presign),
            },
            _ => return Err(neither()),
        },
        IssueVersion::V0_3 | IssueVersion::V0_4 => {
            #[allow(deprecated)] // 0.3 and 0.4, still served.
            use ext::credentials::issue::v0_4 as old;
            #[allow(deprecated)]
            let (context, account, ttl_seconds, scope, presign) =
                match parse_payload::<old::Payload>(doc)? {
                    old::Payload::Variant0 {
                        context,
                        account,
                        scope,
                        ttl_seconds,
                        ..
                    } => (
                        context.to_string(),
                        account.to_string(),
                        ttl_seconds,
                        Some(json_of(&scope)),
                        None,
                    ),
                    old::Payload::Variant1 {
                        context,
                        account,
                        presign,
                        ttl_seconds,
                        ..
                    } => (
                        context.to_string(),
                        account.to_string(),
                        ttl_seconds,
                        None,
                        Some(json_of(&presign)),
                    ),
                    _ => return Err(neither()),
                };
            let presign = match presign.map(serde_json::from_value) {
                None => None,
                Some(Ok(p)) => Some(p),
                Some(Err(e)) => {
                    return Err(reject_with(
                        doc,
                        RejectReason::MalformedRequest {
                            reason: format!("presign: {e}"),
                        },
                    ));
                }
            };
            IssueAsk {
                context,
                account,
                ttl_seconds,
                scope,
                presign,
            }
        }
    };
    Ok(ask)
}

/// `issue/0.5` Conformance item 0, the key: `sealingKey` decoded from
/// base58btc to exactly the 1568 bytes of an ML-KEM-1024 encapsulation key,
/// which pass the FIPS 203 §7.2 modulus check.
fn request_sealing_key(
    doc: &TrustTask<Value>,
) -> Result<vta_sdk::sealed_transfer::MlKem1024PublicKey, String> {
    let text = doc
        .payload
        .get("sealingKey")
        .and_then(Value::as_str)
        .ok_or("the request names no sealingKey")?;
    vta_sdk::sealed_transfer::MlKem1024PublicKey::from_multibase(text)
        .map_err(|e| format!("sealingKey is not a valid ML-KEM-1024 encapsulation key: {e}"))
}

/// `issue/0.5` Conformance item 0, the signer: when the caller's DID document
/// lists ML-DSA methods under `authentication`, the request's proof, or one
/// proof of its set, must be made by one of them, so a request for a
/// post-quantum seal is not signed with a classical key a quantum adversary
/// could forge. The spine has already verified every proof the request
/// carries, all by this signer. A `did:key` is one
/// key, the one that signed, and needs no resolution. A document that cannot
/// be resolved, or an `authentication` key in it that cannot be read, refuses
/// the request: the check is not skipped.
pub(super) async fn require_post_quantum_signer(
    state: &AppState,
    doc: &TrustTask<Value>,
    signer: &str,
) -> Result<(), String> {
    if signer.starts_with("did:key:") {
        return Ok(());
    }
    let resolver = match state.did_resolver.clone() {
        Some(r) => r,
        None => vta_sdk::resolver::shared_did_resolver(None)
            .await
            .map_err(|e| format!("the DID resolver is unavailable: {e}"))?,
    };
    let resolved = resolver
        .resolve(signer)
        .await
        .map_err(|e| format!("{signer} could not be resolved to check its signing key: {e}"))?;
    let document = serde_json::to_value(&resolved.doc)
        .map_err(|e| format!("{signer}'s DID document could not be read: {e}"))?;
    let ml_dsa = ml_dsa_authentication_methods(&document, signer)?;
    if ml_dsa.is_empty() {
        return Ok(());
    }
    let received = super::received::document_as_received(doc);
    let proofs = match received.get("proof") {
        Some(Value::Array(set)) => set.as_slice(),
        Some(proof) => std::slice::from_ref(proof),
        None => &[],
    };
    let signed_by_ml_dsa = proofs
        .iter()
        .any(|proof| is_ml_dsa_proof_by_one_of(proof, signer, &ml_dsa));
    if signed_by_ml_dsa {
        return Ok(());
    }
    Err(format!(
        "{signer} lists ML-DSA methods under authentication, and this request is not signed by \
         one of them; sign it with one of: {}",
        ml_dsa.join(", ")
    ))
}

/// Whether `proof` is under an ML-DSA cryptosuite and names one of `methods`:
/// both, so that what the proof was verified as and what the method was read as
/// are the same kind of key.
fn is_ml_dsa_proof_by_one_of(proof: &Value, signer: &str, methods: &[String]) -> bool {
    let text = |member: &str| proof.get(member).and_then(Value::as_str);
    text("cryptosuite").is_some_and(|suite| suite.starts_with("mldsa"))
        && text("verificationMethod")
            .is_some_and(|m| methods.contains(&absolute_method_id(signer, m)))
}

/// The absolute ids of the ML-DSA methods `document` lists under
/// `authentication`, embedded or referenced. One it marks as revoked or expired
/// is left out: a proof by it is refused, so no caller can be asked for one. Any
/// other key that cannot be read refuses, naming its method: it may be the
/// ML-DSA key this check looks for.
fn ml_dsa_authentication_methods(document: &Value, did: &str) -> Result<Vec<String>, String> {
    let has_ended = |vm: &Value| {
        serde_json::from_value(vm.clone())
            .is_ok_and(|vm| vta_sdk::trust_task_proof::purpose::has_ended(&vm))
    };
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let by_id = |id: &str| {
        methods.iter().find(|vm| {
            vm.get("id")
                .and_then(Value::as_str)
                .is_some_and(|v| absolute_method_id(did, v) == id)
        })
    };
    let mut out = Vec::new();
    for entry in document
        .get("authentication")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (id, vm) = match entry {
            Value::String(id) => {
                let id = absolute_method_id(did, id);
                let vm = by_id(&id).cloned();
                (id, vm)
            }
            Value::Object(_) => match entry.get("id").and_then(Value::as_str) {
                Some(id) => (absolute_method_id(did, id), Some(entry.clone())),
                None => continue,
            },
            _ => continue,
        };
        let Some(mut vm) = vm else { continue };
        vm["id"] = json!(id);
        if has_ended(&vm) {
            continue;
        }
        let ml_dsa = is_ml_dsa_method(&vm).map_err(|e| {
            format!("{id}, listed under authentication, has a key that cannot be read: {e}")
        })?;
        if ml_dsa && !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Whether `method` publishes an ML-DSA key, read as the proof verifier reads
/// it. An error is a key that cannot be read, unless the method shows it is of
/// another type: a JWK whose `kty` is `EC`, `OKP` or `RSA`, or a method of an
/// older type, which publishes neither `publicKeyMultibase` nor `publicKeyJwk`.
fn is_ml_dsa_method(method: &Value) -> Result<bool, String> {
    use affinidi_crypto::ml_dsa::ParameterSet;
    let read =
        serde_json::from_value::<affinidi_did_common::verification_method::VerificationMethod>(
            method.clone(),
        )
        .map_err(|e| e.to_string())
        .and_then(|m| m.decode_public_key().map_err(|e| e.to_string()));
    let error = match read {
        Ok((codec, _)) => {
            return Ok(ParameterSet::from_public_codec(codec).is_some());
        }
        Err(e) => e,
    };
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_owned();
    let another_type = match (method.get("publicKeyMultibase"), method.get("publicKeyJwk")) {
        (None, None) => !matches!(
            text(method.get("type")).as_str(),
            "Multikey" | "JsonWebKey" | "JsonWebKey2020"
        ),
        (None, Some(jwk)) => matches!(text(jwk.get("kty")).as_str(), "EC" | "OKP" | "RSA"),
        (Some(_), _) => false,
    };
    if another_type { Ok(false) } else { Err(error) }
}

/// A method id made absolute against `did` (`#key-2` → `<did>#key-2`).
fn absolute_method_id(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

/// The consumer's key-agreement key at `issue/0.3` and `0.4` (0.4 Conformance
/// item 13). 0.5 never comes here: it seals to the request's `sealingKey`.
///
/// At 0.4, the first `XWingKeyAgreementKey2026` method under its resolved
/// document's `keyAgreement` (`keys/_shared/0.2` CONVENTIONS §7.2), sealed
/// version 2; a method that fails its checks is refused, never replaced by the
/// classical key. With none, and always at 0.3: for a `did:key`, the X25519
/// derivation of its Ed25519 key; otherwise the first X25519 `keyAgreement`
/// method of its resolved document.
async fn sealing_key(
    consumer: &str,
    v0_4: bool,
) -> Result<vta_sdk::sealed_transfer::Recipient, String> {
    if v0_4 {
        return vta_sdk::didcomm_light::resolve_sealing_key(consumer)
            .await
            .map(|k| k.recipient())
            .map_err(|e| format!("no usable key-agreement key for {consumer}: {e}"));
    }
    vta_sdk::didcomm_light::resolve_vta_keyagreement(consumer)
        .await
        .map(|(_, key)| vta_sdk::sealed_transfer::Recipient::X25519(key))
        .map_err(|e| format!("no X25519 key-agreement key for {consumer}: {e}"))
}

/// What an issued credential is sealed as.
fn sealed_payload(issued: driver::Issued) -> vta_sdk::sealed_transfer::SealedPayloadV1 {
    vta_sdk::sealed_transfer::SealedPayloadV1::ExternalCredential(Box::new(issued.credential))
}

/// The producer assertion every issued credential carries: `PinnedOnly`, from
/// this VTA's DID.
async fn producer_assertion(state: &AppState) -> vta_sdk::sealed_transfer::ProducerAssertion {
    vta_sdk::sealed_transfer::ProducerAssertion {
        producer_did: state
            .config
            .read()
            .await
            .vta_did
            .clone()
            .unwrap_or_default(),
        proof: vta_sdk::sealed_transfer::AssertionProof::PinnedOnly,
    }
}

/// Seal an issued credential to the consumer's key-agreement key.
///
/// The producer assertion is `PinnedOnly`, as the specification requires: the
/// bundle travels inside this task's `#response`, whose proof is REQUIRED and
/// covers `sealedCredential`, and that proof is the anchor a consumer checks
/// before it opens the bundle.
async fn seal_credential(
    state: &AppState,
    recipient: &vta_sdk::sealed_transfer::Recipient,
    payload: &vta_sdk::sealed_transfer::SealedPayloadV1,
) -> Result<String, AppError> {
    use vta_sdk::sealed_transfer::{armor, seal_payload_to};
    let mut bundle_id = [0u8; 16];
    rand::fill(&mut bundle_id);
    let nonce_store =
        crate::sealed_nonce_store::PersistentNonceStore::new(state.sealed_nonces_ks.clone());
    let bundle = seal_payload_to(
        recipient,
        bundle_id,
        producer_assertion(state).await,
        payload,
        &nonce_store,
    )
    .await
    .map_err(|e| AppError::Internal(format!("sealing the issued credential failed: {e}")))?;
    Ok(armor::encode(&bundle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;
    use crate::test_support::{build_signing_test_app_state, did_for_seed};
    use trust_tasks_rs::TypeUri;
    use vta_sdk::sealed_transfer::{ExternalCredentialPayload, ed25519_seed_to_x25519_secret};
    use vta_sdk::trust_tasks as uris;

    const CTX: &str = "community";
    const CONSUMER_SEED: u8 = 0x51;

    /// The handler as a dispatch runs it, on claims used as given.
    async fn handle_issue(
        state: &AppState,
        auth: &AuthClaims,
        doc: TrustTask<Value>,
    ) -> TrustTaskOutcome {
        use crate::auth::standing::{ClaimsSource, with_dispatch};
        let issue = super::handle_issue(state, auth, doc);
        with_dispatch(state, ClaimsSource::Unbacked, auth, Vec::new(), issue).await
    }

    fn claims(did: &str, role: Role) -> AuthClaims {
        AuthClaims {
            did: did.to_string(),
            role,
            allowed_contexts: vec![CTX.to_string()],
            session_id: "internal:test".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["internal".into()],
            acr: String::new(),
        }
    }

    fn manager() -> AuthClaims {
        claims("did:key:zManager", Role::Admin)
    }

    fn consumer() -> AuthClaims {
        claims(&did_for_seed(CONSUMER_SEED).0, Role::Application)
    }

    fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
        let uri: TypeUri = uri.parse().expect("uri");
        TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
    }

    fn body(out: &TrustTaskOutcome) -> Value {
        serde_json::from_slice::<Value>(&out.body).expect("JSON")["payload"].clone()
    }

    fn code(out: &TrustTaskOutcome) -> String {
        body(out)["code"]
            .as_str()
            .unwrap_or("<success>")
            .to_string()
    }

    fn settings() -> Value {
        json!({
            "model": "s3-static-presign",
            "endpoint": "https://s3.example.invalid",
            "region": "auto",
            "bucket": "rooms",
            "pathStyle": true,
            "accessKeyId": "AKIDEXAMPLE",
        })
    }

    async fn state_with_account(id: &str) -> (AppState, tempfile::TempDir) {
        let (state, dir) = build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, CTX, "Community")
            .await
            .unwrap();
        let out = handle_create(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
                json!({ "context": CTX, "id": id, "label": "R2 main", "settings": settings() }),
            ),
        )
        .await;
        assert_eq!(code(&out), "<success>", "{}", body(&out));
        (state, dir)
    }

    /// Seal a secret the way an administrator's client does: to a wrapping key
    /// the VTA just handed out, through the SDK helper a client uses.
    async fn sealed_secret(
        state: &AppState,
        context: &str,
        account: &str,
        secret: &str,
    ) -> (String, String) {
        sealed_secret_for_key(state, context, account, secret, Some("AKIDEXAMPLE")).await
    }

    async fn sealed_secret_for_key(
        state: &AppState,
        context: &str,
        account: &str,
        secret: &str,
        access_key_id: Option<&str>,
    ) -> (String, String) {
        let key = state.wrapping_cache.generate().await;
        // Sealed v3 to the wrapping key's `mlKem1024Key`, as a client given a
        // `keys/import-wrapping-key/0.3` answer does.
        let armored = vta_sdk::client::seal_external_secret(
            &key.public_did,
            Some(&key.kem_key),
            Some(&key.ml_kem_1024_key),
            context,
            account,
            secret,
            access_key_id,
        )
        .await
        .unwrap();
        (armored, key.kid)
    }

    /// A post-quantum proof is one under an ML-DSA suite, by an ML-DSA method.
    #[test]
    fn an_ml_dsa_proof_names_the_suite_and_the_method() {
        let did = "did:web:a.example";
        let methods = [format!("{did}#pq")];
        let by = |suite: &str, method: &str| {
            let proof = json!({ "cryptosuite": suite, "verificationMethod": method });
            is_ml_dsa_proof_by_one_of(&proof, did, &methods)
        };
        assert!(by("mldsa65-jcs-2024", &methods[0]));
        assert!(by("mldsa65-jcs-2024", "#pq"));
        assert!(!by("eddsa-jcs-2022", &methods[0]));
        assert!(!by("mldsa65-jcs-2024", &format!("{did}#op")));
        assert!(!by("mldsa65-jcs-2024", "did:web:b.example#pq"));
        assert!(!is_ml_dsa_proof_by_one_of(
            &json!({ "verificationMethod": methods[0] }),
            did,
            &methods
        ));
    }

    /// A `DidSigned` producer assertion over a v2 bundle binds the wrapping
    /// key's X-Wing key under the v2 domain tag; the same signature read as v1,
    /// or over another `kemKey`, does not verify.
    #[test]
    fn a_v2_did_signed_assertion_binds_the_wrapping_keys_kem_key() {
        use ed25519_dalek::Signer as _;
        use vta_sdk::sealed_transfer::verify::did_signed_message_v2;
        use vta_sdk::sealed_transfer::{
            AssertionProof, DidSignedAssertion, OpenedBundle, ProducerAssertion, SealedPayloadV1,
            VERSION, VERSION_V2, generate_xwing_keypair,
        };

        let signing = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let producer =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(signing.verifying_key().as_bytes());
        let (_, kem_key) = generate_xwing_keypair();
        let wrapping = vta_keys::wrapping::WrappingRecipient {
            x25519: [4u8; 32],
            kem_key: kem_key.clone(),
            ml_kem_1024_key: vta_sdk::sealed_transfer::generate_mlkem1024_keypair().1,
        };
        let bundle_id = [5u8; 16];
        let sig = signing.sign(&did_signed_message_v2(
            &wrapping.x25519,
            &kem_key,
            &bundle_id,
        ));
        let opened = |version| OpenedBundle {
            version,
            payload: SealedPayloadV1::RawPrivateKey(vta_sdk::sealed_transfer::RawPrivateKey {
                key_type: "ed25519".into(),
                key_bytes_b64: String::new(),
            }),
            producer: ProducerAssertion {
                producer_did: producer.clone(),
                proof: AssertionProof::DidSigned(DidSignedAssertion {
                    did: producer.clone(),
                    signature_b64: base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        sig.to_bytes(),
                    ),
                    verification_method: format!("{producer}#key-0"),
                }),
            },
            bundle_id,
        };
        verify_producer(&opened(VERSION_V2), &wrapping).expect("the v2 assertion verifies");
        assert!(
            verify_producer(&opened(VERSION), &wrapping).is_err(),
            "not as v1"
        );
        let (_, other) = generate_xwing_keypair();
        let elsewhere = vta_keys::wrapping::WrappingRecipient {
            kem_key: other,
            ..wrapping
        };
        assert!(
            verify_producer(&opened(VERSION_V2), &elsewhere).is_err(),
            "not over another kemKey"
        );
    }

    /// The same for a v3 bundle: its `DidSigned` assertion binds the wrapping
    /// key's ML-KEM-1024 key under the v3 domain tag, and verifies neither as
    /// v2 or v1 nor over another `mlKem1024Key`.
    #[test]
    fn a_v3_did_signed_assertion_binds_the_wrapping_keys_ml_kem_key() {
        use ed25519_dalek::Signer as _;
        use vta_sdk::sealed_transfer::verify::did_signed_message_v3;
        use vta_sdk::sealed_transfer::{
            AssertionProof, DidSignedAssertion, OpenedBundle, ProducerAssertion, SealedPayloadV1,
            VERSION, VERSION_V2, VERSION_V3, generate_mlkem1024_keypair, generate_xwing_keypair,
        };

        let signing = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]);
        let producer =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(signing.verifying_key().as_bytes());
        let (_, ml_kem) = generate_mlkem1024_keypair();
        let wrapping = vta_keys::wrapping::WrappingRecipient {
            x25519: [4u8; 32],
            kem_key: generate_xwing_keypair().1,
            ml_kem_1024_key: ml_kem.clone(),
        };
        let bundle_id = [5u8; 16];
        let sig = signing.sign(&did_signed_message_v3(
            &wrapping.x25519,
            &ml_kem,
            &bundle_id,
        ));
        let opened = |version| OpenedBundle {
            version,
            payload: SealedPayloadV1::RawPrivateKey(vta_sdk::sealed_transfer::RawPrivateKey {
                key_type: "ed25519".into(),
                key_bytes_b64: String::new(),
            }),
            producer: ProducerAssertion {
                producer_did: producer.clone(),
                proof: AssertionProof::DidSigned(DidSignedAssertion {
                    did: producer.clone(),
                    signature_b64: base64::Engine::encode(
                        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                        sig.to_bytes(),
                    ),
                    verification_method: format!("{producer}#key-0"),
                }),
            },
            bundle_id,
        };
        verify_producer(&opened(VERSION_V3), &wrapping).expect("the v3 assertion verifies");
        for version in [VERSION_V2, VERSION] {
            assert!(
                verify_producer(&opened(version), &wrapping).is_err(),
                "not as version {version}"
            );
        }
        let elsewhere = vta_keys::wrapping::WrappingRecipient {
            ml_kem_1024_key: generate_mlkem1024_keypair().1,
            ..wrapping
        };
        assert!(
            verify_producer(&opened(VERSION_V3), &elsewhere).is_err(),
            "not over another mlKem1024Key"
        );
    }

    async fn grant(state: &AppState, id: &str, consumer: &str, rate: u32) {
        let out = handle_bindings_grant(
            state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_BINDINGS_GRANT_0_2,
                json!({ "context": CTX, "id": id, "binding": {
                    "consumer": consumer,
                    "scopeCeiling": { "prefixes": ["rooms/"], "actions": ["put", "get"] },
                    "maxTtlSeconds": 900, "ratePerMinute": rate,
                }}),
            ),
        )
        .await;
        assert_eq!(code(&out), "<success>", "{}", body(&out));
    }

    /// What a successful probe would leave: provider setup done.
    async fn mark_set_up(state: &AppState, id: &str) {
        let mut rec = store::get(&state.external_accounts_ks, CTX, id)
            .await
            .unwrap()
            .unwrap();
        rec.provider_setup_required = false;
        store::put(&state.external_accounts_ks, &rec).await.unwrap();
    }

    /// One operation on one object, as a batch of one: `action` is the
    /// `PresignOperation` (`put` writes three bytes of [`SUM`]).
    fn issue_doc(id: &str, prefix: &str, action: &str, key: &str, ttl: u32) -> TrustTask<Value> {
        let op = if action == "put" {
            json!({ "operation": "put", "contentLength": 3, "checksumSha256": SUM })
        } else {
            json!({ "operation": action })
        };
        doc(
            uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
            json!({ "context": CTX, "account": id,
                    "presign": { "prefix": prefix, "objectKey": key, "requests": [op] },
                    "ttlSeconds": ttl }),
        )
    }

    /// An account ready to issue: secret set, consumer bound, set up.
    async fn ready(id: &str, rate: u32) -> (AppState, tempfile::TempDir) {
        let (state, dir) = state_with_account(id).await;
        let (armored, kid) = sealed_secret(&state, CTX, id, "wJalrXUtnFEMI/K7MDENG").await;
        let out = handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": id, "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        assert_eq!(code(&out), "<success>", "{}", body(&out));
        grant(&state, id, &consumer().did, rate).await;
        mark_set_up(&state, id).await;
        (state, dir)
    }

    #[tokio::test]
    async fn a_bound_consumer_gets_a_presigned_url_sealed_to_it_and_nothing_else() {
        let (state, _dir) = ready("r2-main", 60).await;
        let out = handle_issue(
            &state,
            &consumer(),
            issue_doc("r2-main", "rooms/3f9a/", "put", "blob", 600),
        )
        .await;
        let payload = body(&out);
        assert_eq!(code(&out), "<success>", "{payload}");
        assert_eq!(payload["presign"]["objectKey"], "blob");
        assert!(payload["expiresAt"].is_string());

        let armored = payload["sealedCredential"].as_str().unwrap();
        assert!(
            !armored.contains("X-Amz-Signature"),
            "the credential is sealed"
        );
        let x_secret = ed25519_seed_to_x25519_secret(&[CONSUMER_SEED; 32]);
        let c = vta_sdk::client::open_external_credential(armored, &x_secret)
            .expect("the consumer opens what was sealed to it");
        match &c {
            ExternalCredentialPayload::PresignedRequests {
                requests,
                expires_at,
            } => {
                assert_eq!(requests.len(), 1);
                let (method, url) = (&requests[0].method, &requests[0].url);
                assert_eq!(method, "PUT");
                assert!(
                    url.starts_with("https://s3.example.invalid/rooms/rooms/3f9a/blob?"),
                    "{url}"
                );
                assert!(url.contains("X-Amz-Expires=600"), "{url}");
                assert!(url.contains("X-Amz-Signature="), "{url}");
                assert_eq!(expires_at, payload["expiresAt"].as_str().unwrap());
            }
            _ => panic!("expected a presigned request set"),
        }
    }

    /// `external/credentials/issue/0.4` serves 0.3's request: a `did:key`
    /// consumer publishes no X-Wing method, so its answer is sealed v1 to the
    /// X25519 derivation of its key (Conformance item 13), under 0.4's own
    /// response type.
    #[tokio::test]
    async fn issue_0_4_seals_v1_to_a_consumer_publishing_no_xwing_key() {
        let (state, _dir) = ready("r2-v04", 60).await;
        let mut d = issue_doc("r2-v04", "rooms/3f9a/", "get", "blob", 300);
        d.type_uri = uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_4.parse().unwrap();
        let out = handle_issue(&state, &consumer(), d).await;
        let payload = body(&out);
        assert_eq!(code(&out), "<success>", "{payload}");
        let armored = payload["sealedCredential"].as_str().unwrap();
        let x_secret = ed25519_seed_to_x25519_secret(&[CONSUMER_SEED; 32]);
        vta_sdk::client::open_external_credential(armored, &x_secret)
            .expect("v1, to the consumer's X25519 key");
    }

    /// An `issue/0.5` request: `issue_doc`'s, at 0.5, naming `sealing_key`.
    fn issue_doc_0_5(id: &str, sealing_key: &str) -> TrustTask<Value> {
        let mut d = issue_doc(id, "rooms/3f9a/", "get", "blob", 300);
        d.type_uri = uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_5.parse().unwrap();
        d.payload["sealingKey"] = json!(sealing_key);
        d
    }

    /// `issue/0.5` Conformance item 13: the answer is a v3 bundle sealed to the
    /// request's `sealingKey` alone, which its decapsulation key opens and the
    /// consumer's X25519 key does not — the caller's DID is not asked for a
    /// key at all.
    #[tokio::test]
    async fn issue_0_5_seals_v3_to_the_request_key_alone() {
        let (state, _dir) = ready("r2-v05", 60).await;
        let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let out = handle_issue(
            &state,
            &consumer(),
            issue_doc_0_5("r2-v05", &pk.to_multibase()),
        )
        .await;
        let payload = body(&out);
        assert_eq!(code(&out), "<success>", "{payload}");
        let armored = payload["sealedCredential"].as_str().unwrap();
        let opened = vta_sdk::client::open_external_credential_v3(armored, &secret)
            .expect("v3, to the request's key");
        assert!(matches!(
            opened,
            ExternalCredentialPayload::PresignedRequests { .. }
        ));
        let x_secret = ed25519_seed_to_x25519_secret(&[CONSUMER_SEED; 32]);
        assert!(
            vta_sdk::client::open_external_credential(armored, &x_secret).is_err(),
            "not to the consumer's X25519 key"
        );
        let (other, _) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        assert!(
            vta_sdk::client::open_external_credential_v3(armored, &other).is_err(),
            "nor to any other ML-KEM-1024 key"
        );
    }

    /// `issue/0.5` Conformance item 0: a `sealingKey` of the wrong length, or
    /// one that fails the FIPS 203 §7.2 modulus check, is `sealingKeyInvalid`
    /// before the binding is read — so an unbound caller, or one naming no
    /// account, learns that and not `notFound` — and before the rate is taken.
    #[tokio::test]
    async fn issue_0_5_refuses_a_bad_sealing_key_before_the_binding() {
        let (state, _dir) = ready("r2-badkey", 1).await;
        // One byte short of an encapsulation key; and 1568 bytes of 0xff,
        // whose coefficients all exceed the modulus.
        let short = multibase::encode(multibase::Base::Base58Btc, vec![7u8; 1567]);
        let off_modulus = multibase::encode(multibase::Base::Base58Btc, vec![0xffu8; 1568]);
        let stranger = claims(&did_for_seed(0x77).0, Role::Application);
        for bad in [&short, &off_modulus] {
            for (who, account) in [
                (consumer(), "r2-badkey"),
                (stranger.clone(), "r2-badkey"),
                (consumer(), "no-such-account"),
            ] {
                assert_eq!(
                    code(&handle_issue(&state, &who, issue_doc_0_5(account, bad)).await),
                    "external/credentials/issue:sealingKeyInvalid",
                    "{} asking for {account}",
                    who.did
                );
            }
        }
        // None of that took the binding's one issuance a minute.
        let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let out = handle_issue(
            &state,
            &consumer(),
            issue_doc_0_5("r2-badkey", &pk.to_multibase()),
        )
        .await;
        assert_eq!(code(&out), "<success>", "{}", body(&out));
    }

    /// `issue/0.5` Conformance item 0, the signer: a DID document listing an
    /// ML-DSA method under `authentication` needs the proof made by one of
    /// them; one listing none, or listing it only elsewhere, does not.
    #[test]
    fn ml_dsa_authentication_methods_are_read_from_the_document() {
        let did = "did:webvh:scid:vtc.example";
        let ml_dsa = {
            let mut bytes = vta_sdk::keys::KeyType::MlDsa44.multicodec_public().to_vec();
            bytes.extend([3u8; 1312]);
            multibase::encode(multibase::Base::Base58Btc, bytes)
        };
        let ed25519 = {
            let mut bytes = vta_sdk::keys::KeyType::Ed25519.multicodec_public().to_vec();
            bytes.extend([4u8; 32]);
            multibase::encode(multibase::Base::Base58Btc, bytes)
        };
        let vm = |id: &str, mb: &str| json!({ "id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": mb });
        let doc = json!({
            "id": did,
            "verificationMethod": [vm("#key-0", &ed25519), vm(&format!("{did}#key-2"), &ml_dsa)],
            "authentication": ["#key-0", format!("{did}#key-2")],
            "assertionMethod": ["#key-0"],
        });
        assert_eq!(
            ml_dsa_authentication_methods(&doc, did).unwrap(),
            vec![format!("{did}#key-2")]
        );
        let mut classical = doc.clone();
        classical["authentication"] = json!(["#key-0"]);
        classical["assertionMethod"] = json!([format!("{did}#key-2")]);
        assert!(
            ml_dsa_authentication_methods(&classical, did)
                .unwrap()
                .is_empty()
        );
        let mut embedded = doc.clone();
        embedded["authentication"] = json!([vm("#pq", &ml_dsa)]);
        assert_eq!(
            ml_dsa_authentication_methods(&embedded, did).unwrap(),
            vec![format!("{did}#pq")]
        );
        for (member, at, counts) in [
            ("revoked", "2026-01-01T00:00:00Z", 0),
            ("expires", "2026-01-01T00:00:00Z", 0),
            ("expires", "9999-01-01T00:00:00Z", 1),
        ] {
            let mut marked = doc.clone();
            marked["verificationMethod"][1][member] = json!(at);
            assert_eq!(
                ml_dsa_authentication_methods(&marked, did).unwrap().len(),
                counts,
                "{member} {at}"
            );
        }
    }

    /// The ML-DSA methods of a document whose one `authentication` method
    /// publishes its key as `key`.
    fn ml_dsa_methods_of(key: Value) -> Result<Vec<String>, String> {
        let did = "did:web:issuer.example";
        let mut vm = json!({ "id": format!("{did}#pq"), "type": "JsonWebKey", "controller": did });
        vm.as_object_mut()
            .unwrap()
            .extend(key.as_object().unwrap().clone());
        let doc = json!({ "id": did, "verificationMethod": [vm], "authentication": ["#pq"] });
        ml_dsa_authentication_methods(&doc, did)
    }

    /// An ML-DSA key published as a `publicKeyJwk` (RFC 9964) counts as one
    /// published as a Multikey does; a key of another type does not.
    #[test]
    fn ml_dsa_authentication_methods_are_read_from_a_jwk() {
        use affinidi_crypto::ml_dsa::{ParameterSet, public_jwk};
        for set in ParameterSet::ALL {
            let key = set.generate(Some(&[0x5a; 32]));
            let jwk = public_jwk(set, &key.public_bytes).unwrap();
            assert_eq!(
                ml_dsa_methods_of(json!({ "publicKeyJwk": jwk })).unwrap(),
                ["did:web:issuer.example#pq"],
                "{set}"
            );
        }
        let x = "Xx4_L89E6RsyvDTzN9wuN3cDwgifPkXMgFJv_HMIxdk";
        for other in [
            json!({ "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x } }),
            json!({ "publicKeyJwk": { "kty": "RSA", "n": "AQAB", "e": "AQAB" } }),
            json!({
                "type": "Ed25519VerificationKey2018",
                "publicKeyBase58": "H3C2AVvLMv6gmMNam3uVAjZpfkcJCwDwnZn6z3wXmqPV",
            }),
        ] {
            assert!(
                ml_dsa_methods_of(other.clone()).unwrap().is_empty(),
                "{other}"
            );
        }
    }

    /// A key that cannot be read may be the ML-DSA key the check looks for, so
    /// it refuses and names its method.
    #[test]
    fn an_authentication_key_that_cannot_be_read_refuses_and_is_named() {
        for key in [
            json!({ "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-87" } }),
            json!({ "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-99", "pub": "AAAA" } }),
            json!({ "publicKeyJwk": { "kty": "AKP", "alg": "ML-DSA-87", "pub": "AAAA" } }),
            json!({ "publicKeyJwk": { "alg": "ML-DSA-87", "pub": "AAAA" } }),
            json!({ "publicKeyJwk": { "kty": "akp", "alg": "ML-DSA-87", "pub": "AAAA" } }),
            json!({ "type": "Multikey" }),
            json!({ "type": "JsonWebKey" }),
            json!({ "publicKeyMultibase": "not multibase" }),
            json!({ "publicKeyMultibase": 7 }),
        ] {
            let why = ml_dsa_methods_of(key.clone()).expect_err(&key.to_string());
            assert!(why.contains("did:web:issuer.example#pq"), "{key}: {why}");
            let mut revoked = key.clone();
            revoked["revoked"] = json!("2026-01-01T00:00:00Z");
            let left_out = ml_dsa_methods_of(revoked);
            assert!(left_out.is_ok_and(|ids| ids.is_empty()), "{key}, revoked");
        }
    }

    /// A `did:key` caller is one key, the one that signed: item 0's signer
    /// check resolves nothing for it.
    #[tokio::test]
    async fn a_did_key_caller_passes_the_signer_check_unresolved() {
        let (state, _dir) = state_with_account("r2-signer").await;
        let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let d = issue_doc_0_5("r2-signer", &pk.to_multibase());
        require_post_quantum_signer(&state, &d, &consumer().did)
            .await
            .expect("a did:key signer");
    }

    /// `issue/0.4` Conformance item 13: a credential sealed to a consumer's
    /// X-Wing key is a v2 bundle, which its X-Wing secret opens and which a
    /// consumer insisting on the post-quantum seal accepts; a v1 one it refuses
    /// (consumer item 6).
    #[tokio::test]
    async fn an_answer_to_a_published_xwing_key_is_sealed_v2() {
        use vta_sdk::sealed_transfer::{Recipient, generate_xwing_keypair};
        let (state, _dir) = state_with_account("r2-pq").await;
        let (xwing, pk) = generate_xwing_keypair();
        let payload = vta_sdk::sealed_transfer::SealedPayloadV1::ExternalCredential(Box::new(
            ExternalCredentialPayload::PresignedRequests {
                requests: vec![],
                expires_at: "2030-01-01T00:00:00Z".into(),
            },
        ));
        let v2 = seal_credential(&state, &Recipient::XWing(pk), &payload)
            .await
            .unwrap();
        vta_sdk::client::open_external_credential_pq(&v2, &xwing).expect("v2 opens");
        let v1 = seal_credential(&state, &Recipient::X25519([0x44; 32]), &payload)
            .await
            .unwrap();
        assert!(vta_sdk::client::open_external_credential_pq(&v1, &xwing).is_err());
    }

    /// `issue/0.4` item 7: `maxOperations` is computed for the version the
    /// answer is sealed with — a v2 chunk carries an X-Wing encapsulation but
    /// encodes its ciphertext as a byte string, so the two counts differ — and
    /// each version's count fits when sealed with that version.
    #[tokio::test]
    async fn response_too_large_is_sized_for_the_version_sealed() {
        use vta_sdk::sealed_transfer::{
            InMemoryNonceStore, PresignedEntry, Recipient, SealedPayloadV1, armor,
            generate_mlkem1024_keypair, generate_xwing_keypair, seal_payload_to,
        };
        let entry = |i: u32| PresignedEntry {
            index: i,
            operation: "upload-part".into(),
            method: "PUT".into(),
            url: format!(
                "https://s3.example.invalid/{}?partNumber={i}",
                "k".repeat(2048)
            ),
            headers: Default::default(),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        let set = |n: u32| {
            SealedPayloadV1::ExternalCredential(Box::new(
                ExternalCredentialPayload::PresignedRequests {
                    requests: (0..n).map(entry).collect(),
                    expires_at: "2030-01-01T00:00:00Z".into(),
                },
            ))
        };
        let producer = vta_sdk::sealed_transfer::ProducerAssertion {
            producer_did: "did:key:zVta".into(),
            proof: vta_sdk::sealed_transfer::AssertionProof::PinnedOnly,
        };
        let (_, xwing) = generate_xwing_keypair();
        let (_, ml_kem) = generate_mlkem1024_keypair();
        let mut counts = Vec::new();
        for recipient in [
            Recipient::X25519([0x22; 32]),
            Recipient::XWing(xwing),
            Recipient::MlKem1024(ml_kem),
        ] {
            let k = max_operations_that_fit(recipient.version(), &set(64), &producer)
                .expect("some operations fit");
            assert!(k < 64, "the batch is built not to fit whole");
            let sealed = seal_payload_to(
                &recipient,
                [1u8; 16],
                producer.clone(),
                &set(k as u32),
                &InMemoryNonceStore::new(),
            )
            .await
            .unwrap();
            assert!(armor::encode(&sealed).len() <= MAX_SEALED_CREDENTIAL);
            counts.push(k);
        }
        assert_ne!(counts[0], counts[1], "the bound depends on the version");
    }

    #[tokio::test]
    async fn issuance_refuses_in_the_specified_order() {
        let (state, _dir) = ready("r2-order", 2).await;
        let stranger = claims(&did_for_seed(0x52).0, Role::Application);
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &stranger,
                    issue_doc("r2-order", "rooms/a/", "get", "k", 60)
                )
                .await
            ),
            "external:notFound",
            "an unbound caller learns nothing"
        );
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &consumer(),
                    issue_doc("r2-order", "other/", "get", "k", 60)
                )
                .await
            ),
            "external/credentials/issue:scopeOutsideCeiling"
        );
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &consumer(),
                    issue_doc("r2-order", "rooms/a/", "delete", "k", 60)
                )
                .await
            ),
            "external/credentials/issue:scopeOutsideCeiling"
        );
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &consumer(),
                    issue_doc("r2-order", "rooms/a/", "get", "k", 901)
                )
                .await
            ),
            "external/credentials/issue:ttlTooLong"
        );
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &stranger,
                    issue_doc("no-such-account", "rooms/a/", "get", "k", 60)
                )
                .await
            ),
            "external:notFound",
            "nor does a caller naming an account that does not exist"
        );
        // A reader holds no external-auth-use: bound or not, refused.
        let reader = claims(&consumer().did, Role::Reader);
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &reader,
                    issue_doc("r2-order", "rooms/a/", "get", "k", 60)
                )
                .await
            ),
            "permissionDenied"
        );
        // The rate: two per minute, then refused.
        for _ in 0..2 {
            let out = handle_issue(
                &state,
                &consumer(),
                issue_doc("r2-order", "rooms/a/", "get", "k", 60),
            )
            .await;
            assert_eq!(code(&out), "<success>", "{}", body(&out));
        }
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &consumer(),
                    issue_doc("r2-order", "rooms/a/", "get", "k", 60)
                )
                .await
            ),
            "external:rateLimited"
        );
    }

    fn batch_doc(id: &str, presign: Value, ttl: u32) -> TrustTask<Value> {
        doc(
            uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
            json!({ "context": CTX, "account": id, "presign": presign, "ttlSeconds": ttl }),
        )
    }

    const SUM: &str = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    /// A batch of part writes is one issuance against the rate, sealed as one
    /// `PresignedRequestSet` in the order asked, each write carrying its signed
    /// length and checksum.
    #[tokio::test]
    async fn a_presign_batch_is_one_issuance_sealed_as_a_set() {
        let (state, _dir) = ready("r2-batch", 1).await;
        let parts: Vec<Value> = (1..=64)
            .map(|n| json!({ "operation": "upload-part", "partNumber": n, "contentLength": 5_242_880, "checksumSha256": SUM }))
            .collect();
        let out = handle_issue(
            &state,
            &consumer(),
            batch_doc(
                "r2-batch",
                json!({ "prefix": "rooms/3f9a/", "objectKey": "blob-u1", "uploadId": "UP1", "requests": parts }),
                300,
            ),
        )
        .await;
        let payload = body(&out);
        assert_eq!(code(&out), "<success>", "{payload}");
        assert_eq!(payload["presign"]["objectKey"], "blob-u1");
        let armored = payload["sealedCredential"].as_str().unwrap();
        assert!(!armored.contains("X-Amz-Signature"));
        let x_secret = ed25519_seed_to_x25519_secret(&[CONSUMER_SEED; 32]);
        let c = vta_sdk::client::open_external_credential(armored, &x_secret).unwrap();
        let ExternalCredentialPayload::PresignedRequests { requests, .. } = &c else {
            panic!("expected a presigned request set");
        };
        assert_eq!(requests.len(), 64);
        for (i, r) in requests.iter().enumerate() {
            assert_eq!(r.index as usize, i);
            assert_eq!(r.operation, "upload-part");
            assert_eq!(r.method, "PUT");
            assert!(r.url.contains(&format!("partNumber={}", i + 1)));
            assert!(r.url.contains("uploadId=UP1"));
            assert_eq!(r.headers["Content-Length"], "5242880");
            assert_eq!(r.headers["x-amz-checksum-sha256"], SUM);
        }
        // The rate was one: a second batch is refused.
        let again = handle_issue(
            &state,
            &consumer(),
            batch_doc(
                "r2-batch",
                json!({ "prefix": "rooms/3f9a/", "objectKey": "blob-u1", "requests": [{ "operation": "head" }] }),
                300,
            ),
        )
        .await;
        assert_eq!(code(&again), "external:rateLimited");
    }

    /// `issue/0.3` items 1, 4, 5 and 6, in order: a stranger learns nothing, a
    /// scope for an `s3-static-presign` account is the wrong shape, a batch that
    /// breaks its rules is `invalidBatch`, an operation whose ceiling action the
    /// binding lacks is outside it, and a long TTL says the binding's maximum.
    #[tokio::test]
    async fn a_batch_is_refused_in_the_specified_order() {
        let (state, _dir) = ready("r2-order2", 60).await;
        let stranger = claims(&did_for_seed(0x52).0, Role::Application);
        let create = json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "create-multipart" }] });
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &stranger,
                    batch_doc("r2-order2", create.clone(), 60)
                )
                .await
            ),
            "external:notFound"
        );
        let scope = doc(
            uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
            json!({ "context": CTX, "account": "r2-order2",
                    "scope": { "prefix": "rooms/a/", "actions": ["get"] }, "ttlSeconds": 60 }),
        );
        let out = handle_issue(&state, &consumer(), scope).await;
        assert_eq!(
            code(&out),
            "external/credentials/issue:requestShapeMismatch"
        );
        assert_eq!(body(&out)["details"]["expected"], "presign");
        let no_id = json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "list-parts" }] });
        assert_eq!(
            code(&handle_issue(&state, &consumer(), batch_doc("r2-order2", no_id, 60)).await),
            "external/credentials/issue:invalidBatch"
        );
        // The binding grants put and get, not delete: abort-multipart is outside it.
        let abort = json!({ "prefix": "rooms/a/", "objectKey": "o", "uploadId": "u", "requests": [{ "operation": "abort-multipart" }] });
        assert_eq!(
            code(&handle_issue(&state, &consumer(), batch_doc("r2-order2", abort, 60)).await),
            "external/credentials/issue:scopeOutsideCeiling"
        );
        let out = handle_issue(&state, &consumer(), batch_doc("r2-order2", create, 901)).await;
        assert_eq!(code(&out), "external/credentials/issue:ttlTooLong");
        assert_eq!(body(&out)["details"]["maxTtlSeconds"], 900);
        let put = json!({ "prefix": "rooms/a/", "objectKey": "o",
            "requests": [{ "operation": "put", "contentLength": 3, "checksumSha256": SUM }] });
        let out = handle_issue(&state, &consumer(), batch_doc("r2-order2", put, 60)).await;
        assert_eq!(code(&out), "<success>", "{}", body(&out));
    }

    /// `n` part writes on an object whose key and upload id are as long as the
    /// schema allows, numbered from `first`: every URL as long as it can be.
    fn longest_parts(first: u64, n: u64) -> Value {
        let parts: Vec<Value> = (first..first + n)
            .map(|p| json!({ "operation": "upload-part", "partNumber": p, "contentLength": 5_242_880, "checksumSha256": SUM }))
            .collect();
        // `+`, `/` and `=` percent-encode to three characters each, so this id
        // is longer still once in a URL.
        let upload_id = "+/=".repeat(341) + "u";
        json!({ "prefix": "rooms/a/", "objectKey": "k".repeat(1024), "uploadId": upload_id, "requests": parts })
    }

    fn opened_count(out: &TrustTaskOutcome) -> usize {
        let armored = body(out)["sealedCredential"].as_str().unwrap().to_string();
        assert!(armored.len() <= MAX_SEALED_CREDENTIAL);
        let x_secret = ed25519_seed_to_x25519_secret(&[CONSUMER_SEED; 32]);
        let c = vta_sdk::client::open_external_credential(&armored, &x_secret).unwrap();
        match &c {
            ExternalCredentialPayload::PresignedRequests { requests, .. } => requests.len(),
            _ => panic!("expected a presigned request set"),
        }
    }

    /// `issue/0.3` item 7: 64 operations at the longest key and upload id do not
    /// fit `sealedCredential`; the batch is refused `responseTooLarge`, naming
    /// how many operations fit, and nothing of the set is returned. Split as
    /// consumer item 5 says — parts of `maxOperations` — every part is issued,
    /// one presigned request per operation. With the binding's rate set to
    /// exactly the number of parts, the last part still succeeds and the next
    /// request is rate-limited: the refusal counted nothing (item 8).
    #[tokio::test]
    async fn issue_0_3_refuses_a_set_too_large_to_seal_and_counts_nothing() {
        let refused = |out: &TrustTaskOutcome| {
            assert_eq!(
                code(out),
                "external/credentials/issue:responseTooLarge",
                "{}",
                body(out)
            );
            assert!(!body(out).to_string().contains("X-Amz-Signature"));
            let details = body(out)["details"].clone();
            ext::credentials::issue::v0_5::error_codes::RESPONSE_TOO_LARGE
                .check_details(&details)
                .expect("details conform to the declared schema (1..=63)");
            details["maxOperations"].as_u64().expect("maxOperations")
        };

        // Learn the split.
        let (probe, _d) = ready("r2-large", 60).await;
        let max = refused(
            &handle_issue(
                &probe,
                &consumer(),
                batch_doc("r2-large", longest_parts(1, 64), 300),
            )
            .await,
        );
        assert!((1..64).contains(&max));
        let parts = 64u64.div_ceil(max) as u32;

        let (state, _dir) = ready("r2-large", parts).await;
        assert_eq!(
            refused(
                &handle_issue(
                    &state,
                    &consumer(),
                    batch_doc("r2-large", longest_parts(1, 64), 300),
                )
                .await
            ),
            max,
            "maxOperations is computed, not guessed"
        );
        let mut first = 1u64;
        let mut issued = 0usize;
        while first <= 64 {
            let n = max.min(65 - first);
            let out = handle_issue(
                &state,
                &consumer(),
                batch_doc("r2-large", longest_parts(first, n), 300),
            )
            .await;
            assert_eq!(code(&out), "<success>", "part at {first}: {}", body(&out));
            issued += opened_count(&out);
            first += n;
        }
        assert_eq!(issued, 64);
        let next = handle_issue(
            &state,
            &consumer(),
            batch_doc("r2-large", longest_parts(1, 1), 300),
        )
        .await;
        assert_eq!(code(&next), "external:rateLimited");
    }

    /// `issue/0.3` item 8: a request refused at any earlier item — wrong shape,
    /// broken batch, outside the ceiling, too long a lifetime, too large an
    /// answer — counts nothing against the binding's rate. With a rate of one,
    /// the one issuance that follows them all still succeeds.
    #[tokio::test]
    async fn issue_0_3_refusals_spend_none_of_the_rate() {
        let (state, _dir) = ready("r2-rate3", 1).await;
        let refusals = [
            (
                doc(
                    uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
                    json!({ "context": CTX, "account": "r2-rate3",
                            "scope": { "prefix": "rooms/a/", "actions": ["get"] }, "ttlSeconds": 60 }),
                ),
                "external/credentials/issue:requestShapeMismatch",
            ),
            (
                batch_doc(
                    "r2-rate3",
                    json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "list-parts" }] }),
                    60,
                ),
                "external/credentials/issue:invalidBatch",
            ),
            (
                batch_doc(
                    "r2-rate3",
                    json!({ "prefix": "rooms/a/", "objectKey": "o", "uploadId": "u", "requests": [{ "operation": "abort-multipart" }] }),
                    60,
                ),
                "external/credentials/issue:scopeOutsideCeiling",
            ),
            (
                batch_doc(
                    "r2-rate3",
                    json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "head" }] }),
                    901,
                ),
                "external/credentials/issue:ttlTooLong",
            ),
            (
                batch_doc("r2-rate3", longest_parts(1, 64), 300),
                "external/credentials/issue:responseTooLarge",
            ),
        ];
        for (d, expected) in refusals {
            let out = handle_issue(&state, &consumer(), d).await;
            assert_eq!(code(&out), expected, "{}", body(&out));
        }
        let ok = handle_issue(
            &state,
            &consumer(),
            batch_doc(
                "r2-rate3",
                json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "head" }] }),
                60,
            ),
        )
        .await;
        assert_eq!(code(&ok), "<success>", "{}", body(&ok));
        let payload = body(&ok);
        assert_eq!(payload["presign"]["requests"][0]["operation"], "head");
        let again = handle_issue(
            &state,
            &consumer(),
            batch_doc(
                "r2-rate3",
                json!({ "prefix": "rooms/a/", "objectKey": "o", "requests": [{ "operation": "head" }] }),
                60,
            ),
        )
        .await;
        assert_eq!(code(&again), "external:rateLimited");
    }

    /// `issue/0.3` holds a batch to 64 operations: a 65th is refused by the
    /// schema at the dispatch spine, and by the handler should one reach it.
    #[tokio::test]
    async fn issue_0_3_refuses_a_65_operation_batch_by_schema() {
        let (state, _dir) = ready("r2-65", 60).await;
        let parts: Vec<Value> = (1..=65)
            .map(|n| json!({ "operation": "upload-part", "partNumber": n, "contentLength": 5_242_880, "checksumSha256": SUM }))
            .collect();
        let presign =
            json!({ "prefix": "rooms/a/", "objectKey": "o", "uploadId": "u", "requests": parts });
        let d = batch_doc("r2-65", presign.clone(), 300);
        let reject = crate::trust_tasks::validate_payload(
            &state,
            uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
            &d,
        )
        .await
        .expect("65 operations do not conform to issue/0.3");
        assert_eq!(code(&reject), "malformedRequest");
        let out = handle_issue(&state, &consumer(), d).await;
        assert_eq!(code(&out), "malformedRequest", "{}", body(&out));
    }

    #[tokio::test]
    async fn suspend_is_a_kill_switch_and_resume_turns_it_back_on() {
        let (state, _dir) = ready("r2-kill", 60).await;
        let lifecycle = |uri: &str| doc(uri, json!({ "context": CTX, "id": "r2-kill" }));
        let out = handle_suspend(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2),
        )
        .await;
        assert_eq!(body(&out)["account"]["state"], "suspended");
        assert_eq!(
            code(
                &handle_issue(
                    &state,
                    &consumer(),
                    issue_doc("r2-kill", "rooms/a/", "get", "k", 60)
                )
                .await
            ),
            "external:notActive"
        );
        assert_eq!(
            code(
                &handle_suspend(
                    &state,
                    &manager(),
                    lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2)
                )
                .await
            ),
            "external/accounts/suspend:invalidTransition"
        );
        let out = handle_resume(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_RESUME_0_2),
        )
        .await;
        assert_eq!(body(&out)["account"]["state"], "active", "{}", body(&out));
        let out = handle_issue(
            &state,
            &consumer(),
            issue_doc("r2-kill", "rooms/a/", "get", "k", 60),
        )
        .await;
        assert_eq!(code(&out), "<success>");
    }

    #[tokio::test]
    async fn archive_restore_delete_and_an_id_is_never_reused() {
        let (state, _dir) = state_with_account("r2-life").await;
        let lifecycle = |uri: &str| doc(uri, json!({ "context": CTX, "id": "r2-life" }));
        assert_eq!(
            code(
                &handle_delete(
                    &state,
                    &manager(),
                    lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_DELETE_0_1)
                )
                .await
            ),
            "external/accounts/delete:invalidTransition",
            "only an archived account is deleted"
        );
        let out = handle_archive(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2),
        )
        .await;
        assert_eq!(body(&out)["account"]["state"], "archived");
        let out = handle_restore(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_RESTORE_0_2),
        )
        .await;
        assert_eq!(
            body(&out)["account"]["state"],
            "suspended",
            "a restore never lands active"
        );
        handle_archive(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2),
        )
        .await;
        let out = handle_delete(
            &state,
            &manager(),
            lifecycle(uris::TASK_EXTERNAL_ACCOUNTS_DELETE_0_1),
        )
        .await;
        assert_eq!(body(&out)["id"], "r2-life", "{}", body(&out));
        let again = handle_create(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
                json!({ "context": CTX, "id": "r2-life", "label": "again", "settings": settings() }),
            ),
        )
        .await;
        assert_eq!(code(&again), "external:alreadyExists");
    }

    #[tokio::test]
    async fn reads_show_a_consumer_its_own_binding_and_a_stranger_nothing() {
        let (state, _dir) = state_with_account("r2-read").await;
        grant(&state, "r2-read", &consumer().did, 60).await;
        grant(&state, "r2-read", "did:key:z6MkOtherConsumer", 60).await;
        let get = || {
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_GET_0_2,
                json!({ "context": CTX, "id": "r2-read" }),
            )
        };

        let as_manager = body(&handle_get(&state, &manager(), get()).await);
        assert_eq!(
            as_manager["account"]["bindings"].as_array().unwrap().len(),
            2
        );
        let as_consumer = body(&handle_get(&state, &consumer(), get()).await);
        let bindings = as_consumer["account"]["bindings"].as_array().unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0]["consumer"], consumer().did);

        let stranger = claims(&did_for_seed(0x53).0, Role::Application);
        assert_eq!(
            code(&handle_get(&state, &stranger, get()).await),
            "external:notFound"
        );
        let list = handle_list(
            &state,
            &stranger,
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_LIST_0_2,
                json!({ "context": CTX }),
            ),
        )
        .await;
        assert_eq!(body(&list)["accounts"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn a_secret_is_write_only_and_bound_to_its_account() {
        let (state, _dir) = state_with_account("r2-secret").await;
        let (armored, kid) = sealed_secret(&state, CTX, "some-other-account", "s3cr3t").await;
        let out = handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-secret", "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");

        let (armored, kid) = sealed_secret(&state, CTX, "r2-secret", "s3cr3t").await;
        let out = handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-secret", "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        let fingerprint = body(&out)["fingerprint"].as_str().unwrap().to_string();
        let account = body(
            &handle_get(
                &state,
                &manager(),
                doc(
                    uris::TASK_EXTERNAL_ACCOUNTS_GET_0_2,
                    json!({ "context": CTX, "id": "r2-secret" }),
                ),
            )
            .await,
        );
        assert_eq!(account["account"]["secret"]["fingerprint"], fingerprint);
        assert!(!account.to_string().contains("s3cr3t"), "{account}");
        assert!(account["account"]["secret"].get("seedId").is_none());
    }

    #[tokio::test]
    async fn a_model_this_build_cannot_drive_is_not_created() {
        let (state, _dir) = build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, CTX, "Community")
            .await
            .unwrap();
        let out = handle_create(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
                json!({ "context": CTX, "id": "gcs", "label": "GCS", "settings": {
                    "model": "gcp-wif-pinned", "projectNumber": "123456789012",
                    "poolId": "vta-pool", "providerId": "vta-provider" }}),
            ),
        )
        .await;
        assert_eq!(
            code(&out),
            "external/accounts/create:modelUnsupported",
            "{}",
            body(&out)
        );
    }

    #[tokio::test]
    async fn management_needs_the_capability_in_the_context() {
        let (state, _dir) = state_with_account("r2-cap").await;
        let initiator = claims("did:key:zInitiator", Role::Initiator);
        let out = handle_suspend(
            &state,
            &initiator,
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2,
                json!({ "context": CTX, "id": "r2-cap" }),
            ),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied");
        let mut elsewhere = manager();
        elsewhere.allowed_contexts = vec!["other".into()];
        let out = handle_setup(
            &state,
            &elsewhere,
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SETUP_0_1,
                json!({ "context": CTX, "id": "r2-cap" }),
            ),
        )
        .await;
        assert_eq!(code(&out), "permissionDenied");
    }

    /// Through the dispatch spine, as a consumer's signed document arrives:
    /// payload validation, the policy class, and a signed `#response` — whose
    /// proof is what anchors the sealed bundle inside it.
    #[tokio::test]
    async fn issuance_through_the_spine_answers_with_a_signed_response() {
        let (state, _dir) = ready("r2-spine", 60).await;
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let (did, _) = did_for_seed(CONSUMER_SEED);
        let mut doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": uris::TASK_EXTERNAL_CREDENTIALS_ISSUE_0_3,
            "issuer": did,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": { "context": CTX, "account": "r2-spine",
                         "presign": { "prefix": "rooms/ab/", "objectKey": "blob",
                                      "requests": [{ "operation": "get" }] },
                         "ttlSeconds": 300 },
        }))
        .unwrap();
        crate::test_support::sign_as(CONSUMER_SEED, &mut doc);
        let out = super::super::dispatch_trust_task_core(
            &state,
            &consumer(),
            &serde_json::to_vec(&doc).unwrap(),
            super::super::transport::TransportConfidentiality::HopByHop,
        )
        .await;
        let resp: Value = serde_json::from_slice(&out.body).unwrap();
        assert!(resp["payload"]["sealedCredential"].is_string(), "{resp}");
        assert!(resp["proof"].is_object(), "the response is signed: {resp}");
    }

    /// A setting the schema accepts and this custodian cannot use is answered
    /// `invalidSettings`, naming the member.
    #[tokio::test]
    async fn an_unusable_setting_names_its_member() {
        let (state, _dir) = build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, CTX, "Community")
            .await
            .unwrap();
        let mut bad = settings();
        bad["endpoint"] = json!("https://s3.example.invalid/some/path");
        let out = handle_create(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
                json!({ "context": CTX, "id": "r2-bad", "label": "bad", "settings": bad }),
            ),
        )
        .await;
        assert_eq!(code(&out), "external:invalidSettings", "{}", body(&out));
        assert_eq!(body(&out)["details"]["member"], "endpoint");
    }

    /// An archived account answers `external:archived` from every task that
    /// would change or use it; restore it first.
    #[tokio::test]
    async fn an_archived_account_is_refused_as_archived() {
        let (state, _dir) = state_with_account("r2-arch").await;
        let base = json!({ "context": CTX, "id": "r2-arch" });
        handle_archive(
            &state,
            &manager(),
            doc(uris::TASK_EXTERNAL_ACCOUNTS_ARCHIVE_0_2, base.clone()),
        )
        .await;
        let update = handle_update(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_UPDATE_0_2,
                json!({ "context": CTX, "id": "r2-arch", "label": "renamed" }),
            ),
        )
        .await;
        assert_eq!(code(&update), "external:archived");
        let suspend = handle_suspend(
            &state,
            &manager(),
            doc(uris::TASK_EXTERNAL_ACCOUNTS_SUSPEND_0_2, base.clone()),
        )
        .await;
        assert_eq!(code(&suspend), "external:archived");
        let probe = handle_probe(
            &state,
            &manager(),
            doc(uris::TASK_EXTERNAL_ACCOUNTS_PROBE_0_2, base.clone()),
        )
        .await;
        assert_eq!(code(&probe), "external:archived");
        let (armored, kid) = sealed_secret(&state, CTX, "r2-arch", "s").await;
        let secret = handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-arch", "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        assert_eq!(code(&secret), "external:archived");
        // Reads still answer.
        let get = handle_get(
            &state,
            &manager(),
            doc(uris::TASK_EXTERNAL_ACCOUNTS_GET_0_2, base),
        )
        .await;
        assert_eq!(body(&get)["account"]["state"], "archived");
    }

    /// A secret sealed for another access key is refused, so a secret cannot
    /// be paired with the wrong key id.
    #[tokio::test]
    async fn a_secret_for_another_access_key_is_refused() {
        let (state, _dir) = state_with_account("r2-akid").await;
        let (armored, kid) =
            sealed_secret_for_key(&state, CTX, "r2-akid", "s", Some("OTHERKEY")).await;
        let out = handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-akid", "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");
    }

    /// A probe with no binding and no `probePrefix` writes nothing: ok, not
    /// complete, and the account stays unusable.
    #[tokio::test]
    async fn an_incomplete_probe_does_not_make_an_account_usable() {
        let (state, _dir) = state_with_account("r2-probe").await;
        let (armored, kid) = sealed_secret(&state, CTX, "r2-probe", "s").await;
        handle_secret_set(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-probe", "sealedSecret": armored, "wrappingKeyId": kid }),
            ),
        )
        .await;
        let out = handle_probe(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_PROBE_0_2,
                json!({ "context": CTX, "id": "r2-probe" }),
            ),
        )
        .await;
        let report = &body(&out)["report"];
        assert_eq!(report["ok"], true, "{report}");
        assert_eq!(report["complete"], false, "{report}");
        let rec = store::get(&state.external_accounts_ks, CTX, "r2-probe")
            .await
            .unwrap()
            .unwrap();
        assert!(rec.provider_setup_required);
    }

    /// secret/set opens only with the wrapping key it names, and spends that
    /// key whether or not the bundle opens.
    #[tokio::test]
    async fn the_named_wrapping_key_is_spent_on_every_attempt() {
        let (state, _dir) = state_with_account("r2-kid").await;
        let set = |kid: &str, armored: &str| {
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_SECRET_SET_0_1,
                json!({ "context": CTX, "id": "r2-kid", "sealedSecret": armored, "wrappingKeyId": kid }),
            )
        };
        // Sealed for another account, so it does not pass; the key is spent.
        let (wrong, kid) = sealed_secret(&state, CTX, "other", "s").await;
        let out = handle_secret_set(&state, &manager(), set(&kid, &wrong)).await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");
        // The same key, now with a good bundle sealed to it, is gone.
        let (good, _) = sealed_secret(&state, CTX, "r2-kid", "s").await;
        let out = handle_secret_set(&state, &manager(), set(&kid, &good)).await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");
        // An id the VTA never issued.
        let out = handle_secret_set(&state, &manager(), set("not-a-key", &good)).await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");
        // A bundle sealed to one key cannot be opened by naming another.
        let (good, _) = sealed_secret(&state, CTX, "r2-kid", "s").await;
        let other = state.wrapping_cache.generate().await;
        let out = handle_secret_set(&state, &manager(), set(&other.kid, &good)).await;
        assert_eq!(code(&out), "external/accounts/secret/set:unsealFailed");
    }

    #[tokio::test]
    async fn an_unknown_context_is_external_not_found() {
        let (state, _dir) = build_signing_test_app_state().await;
        let out = handle_create(
            &state,
            &manager(),
            doc(
                uris::TASK_EXTERNAL_ACCOUNTS_CREATE_0_2,
                json!({ "context": CTX, "id": "r2", "label": "R2", "settings": settings() }),
            ),
        )
        .await;
        assert_eq!(code(&out), "external:notFound", "{}", body(&out));
    }
}
