//! `vta/dids/create/1.2` under the did:webvh profile, at key assurance level 2
//! (key-roles plan, step 7; CONVENTIONS §4, §6).
//!
//! A creation is two requests, bound by a preview plan (`operations::dids::plans`):
//!
//! 1. **The preview** (no `previewId`). The VTA checks the request — the
//!    method's eligibility and parameters, the level, the key-role template
//!    and its level floor, the layout — mints every key fresh at preview time
//!    as a pending key of the plan (`operations::dids::role_keys`, through
//!    `key_custody`), renders the document from the layout and the role
//!    registry (`vta_key_roles::render`), and builds and signs the first log
//!    entry with the new `update` key, committing its successor
//!    (`nextKeyHashes`). The entry is the plan's [`Plan::prepared`] artefact:
//!    the preview shows the exact DID, document and public keys, and the
//!    approval binds exactly them (§6.1). Nothing is published and no key is
//!    usable.
//! 2. **The apply** (the same request with the `previewId`), once the plan's
//!    bound step-up is approved (§6.2, §6.5 — this VTA takes the SHOULD for a
//!    level-2 creation). The plan is claimed, the entry published (a hosting
//!    service) or handed back (`selfPublish`), and only then is anything
//!    committed locally — the DID record and log, the update-key handles, and
//!    the keys' records and custodian records with the plan spent (R2.1). An
//!    apply that dies after publishing leaves its plan claimed; the same
//!    request resumes it after [`APPLY_LEASE_SECS`] and publishes the same
//!    entry again rather than computing a second identity.
//!
//! Level 3 is refused: its keys are generated under a role-key KEK this build
//! does not hold (`vta/dids:unsupportedKeyType`). `vta/dids/upgrade` is not
//! served yet.

use std::sync::Arc;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::create::{CreateDIDConfig, create_did};
use didwebvh_rs::log_entry::LogEntryMethods;
use didwebvh_rs::parameters::Parameters as WebVHParameters;
use didwebvh_rs::url::WebVHURL;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use vta_key_roles::plan::{
    ApplyRefusal, ApplyRequest, DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanState,
    PlanSubject, StaleReason, new_preview_id, request_digest, requires_bound_step_up,
};
use vta_key_roles::posture::{CryptoPosture, PlanOptions, PostureRefusal};
use vta_key_roles::registry::registration_by_name;
use vta_key_roles::role_keys::{
    ExportPolicy, KeySlot, PendingKey, PendingMaterial, RoleKeyRefusal, RoleKeyRequest,
};
use vta_key_roles::{Assurance, KeyRoleRefusal, RoleKey};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus};
use vta_sdk::specs::vta::dids::create::v1_4 as spec;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};
use vta_sdk::webvh::WebvhDidRecord;

use super::{CreateDidWebvhDeps, create_path_host_client, ensure_may_mint};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{ClaimError, ClaimedPlan, PlanStore, PreviewError};
use crate::operations::dids::role_keys::{
    ActivateError, MintError, activate_and_complete, mint_pending,
};
use crate::store::KeyspaceHandle;
use crate::webvh_store;
use vta_support::version_time::next_version_time;
use vti_common::store::Batch;

/// How long a claimed apply is left to its claimant before the same request
/// may resume it. Longer than any publish to a hosting service takes, so a
/// resume never runs beside a live claimant.
pub const APPLY_LEASE_SECS: i64 = 120;

/// The audit action of a creation (CONVENTIONS §12).
pub const DID_CREATE_ACTION: &str = "did.create";

const CHANNEL: &str = "trust-task";

/// `vta/dids:notFound`.
const NOT_FOUND: &str = "vta/dids:notFound";
/// `vta/dids:previewStale`.
const PREVIEW_STALE: &str = "vta/dids:previewStale";
/// `vta/dids:notApplicableToRole`.
const NOT_APPLICABLE_TO_ROLE: &str = vta_key_roles::role_keys::NOT_APPLICABLE_TO_ROLE;
/// `vta/dids:assuranceLevelMismatch`.
const ASSURANCE_LEVEL_MISMATCH: &str = vta_key_roles::role_keys::ASSURANCE_LEVEL_MISMATCH;
/// `vta/dids/create:templateNotFound`.
const TEMPLATE_NOT_FOUND: &str = "vta/dids/create:templateNotFound";
/// `vta/dids/create:templateNotKeyRole`.
const TEMPLATE_NOT_KEY_ROLE: &str = "vta/dids/create:templateNotKeyRole";
/// `vta/dids/create:assuranceLevelBelowTemplate`.
const ASSURANCE_LEVEL_BELOW_TEMPLATE: &str = "vta/dids/create:assuranceLevelBelowTemplate";

/// What a creation request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleCreate {
    /// A preview: the response, `outcome: "preview"`. `held` when the request
    /// asked to apply (no `dryRun`) and the plan needs its bound step-up
    /// first: the handler answers with the `trust-task-next-step` carrying it
    /// (`vta/dids/create/1.2`, *A step-up hold is a next step*, item 2).
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied: the response, `outcome: "applied"`.
    Applied(Value),
}

/// What a creation request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleCreateError {
    /// A code `vta/dids/create/1.2` declares.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the step-up bound to the plan was declined.
    Denied(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl From<AppError> for KeyRoleCreateError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl std::fmt::Display for KeyRoleCreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, message, .. } => write!(f, "{code}: {message}"),
            Self::Denied(m) => write!(f, "permissionDenied: {m}"),
            Self::App(e) => write!(f, "{e}"),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleCreateError {
    KeyRoleCreateError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

impl From<KeyRoleRefusal> for KeyRoleCreateError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

impl From<RoleKeyRefusal> for KeyRoleCreateError {
    fn from(r: RoleKeyRefusal) -> Self {
        refused(r.code(), r.to_string())
    }
}

impl From<MintError> for KeyRoleCreateError {
    fn from(e: MintError) -> Self {
        match e {
            MintError::Refused(r) => r.into(),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<vta_key_roles::RenderError> for KeyRoleCreateError {
    fn from(e: vta_key_roles::RenderError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None => Self::App(AppError::Internal(format!("render: {e}"))),
        }
    }
}

/// Where a creation's log is published.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "camelCase")]
enum Publish {
    /// Through a registered hosting service, at the URI it reserved.
    #[serde(rename_all = "camelCase")]
    Server {
        server_id: String,
        /// The host's path label for the DID (its "mnemonic"), not a
        /// BIP-39 phrase.
        path_label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain: Option<String>,
    },
    /// The caller publishes the log itself (`selfPublish`).
    #[serde(rename_all = "camelCase")]
    SelfPublish,
}

/// The plan's [`Plan::prepared`] artefact for a did:webvh creation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Prepared {
    did: String,
    scid: String,
    version_id: String,
    log_entry: String,
    portable: bool,
    publish: Publish,
    /// The preview response, as the dry run returned it.
    response: Value,
}

/// A request's members this module reads, from the generated payload.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
struct Request {
    raw: Value,
    payload: spec::Payload,
    type_uri: String,
    /// The posture the identity starts in (`vta/dids/create/1.5`): the
    /// request's, else `[crypto] posture`; `classical` before 1.5.
    posture: CryptoPosture,
}

/// The posture a `vta/dids/create` request asks for, and its payload with
/// `posture` taken out, which is 1.4's: 1.5 is 1.4 with `posture` (and
/// `KeyType` over `_shared/0.5`, whose `mlkem768x25519` the 1.4 read refuses
/// as an unknown key type).
fn read_posture(
    deps: &CreateDidWebvhDeps<'_>,
    type_uri: &str,
    raw: &Value,
) -> Result<(CryptoPosture, Value), KeyRoleCreateError> {
    if type_uri != vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_5 {
        return Ok((CryptoPosture::Classical, raw.clone()));
    }
    let mut rest = raw.clone();
    let asked = rest
        .as_object_mut()
        .and_then(|o| o.remove("posture"))
        .and_then(|v| v.as_str().map(str::to_string));
    let posture = match asked {
        Some(p) => p.parse().map_err(AppError::Validation)?,
        None => deps
            .config
            .crypto
            .new_identity_posture()
            .as_str()
            .parse()
            .map_err(AppError::Internal)?,
    };
    Ok((posture, rest))
}

/// `vta/dids/create/1.2` for `auth`, under the did:webvh profile.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
pub async fn create_key_role_identity(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleCreate, KeyRoleCreateError> {
    let (posture, payload) = read_posture(deps, type_uri, raw)?;
    let payload: spec::Payload = serde_json::from_value(payload)
        .map_err(|e| AppError::Validation(format!("{type_uri} payload: {e}")))?;
    let request = Request {
        raw: raw.clone(),
        payload,
        type_uri: type_uri.to_string(),
        posture,
    };
    // §21.5: a `pq` VTA creates identities only for a request that carries a
    // verifying ML-DSA proof (`pqRequired`).
    if request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_5
        && deps.config.crypto.posture == Some(vti_common::config::CryptoPostureSetting::Pq)
        && !crate::trust_tasks::received::pq_protected(&vti_common::auth::TrustTaskVmResolver::new(
            deps.did_resolver.clone(),
        ))
        .await
    {
        return Err(refused(
            vta_key_roles::posture::PQ_REQUIRED,
            "this VTA's own identity is `pq`, and the request carries no verifying ML-DSA \
             proof: sign it with a proof set that includes the signer's ML-DSA-65 key",
        ));
    }
    // §21.5: a `pq` identity accepts only the hybrid envelope, which the
    // VTA's own identity must speak to reach it.
    if posture == CryptoPosture::Pq && !own_identity_reaches_pq(deps).await? {
        return Err(refused(
            vta_key_roles::posture::OWN_IDENTITY_CLASSICAL,
            "a `pq` identity accepts only the post-quantum DIDComm envelope, and this VTA's own \
             identity does not speak it, so the VTA could not reach the new identity. Give the \
             VTA's own identity an ML-KEM-1024 key-agreement key with [crypto] posture = \
             \"hybrid\" first, or create it `hybrid`",
        ));
    }
    let now = crate::clock::now_secs();

    // §7: the context, then the right to mint. An unreachable context is
    // `notFound`, never a hint that it exists.
    let context_id = request.payload.context_id.as_str();
    let ctx = crate::contexts::get_context(deps.contexts_ks, context_id).await?;
    let Some(ctx) = ctx.filter(|_| auth.has_context_access(context_id)) else {
        return Err(refused(
            NOT_FOUND,
            format!("context `{context_id}` does not exist or the caller cannot reach it"),
        ));
    };
    ensure_may_mint(deps.acl_ks, auth).await?;

    let level = requested_level(&request)?;
    let profile = vta_key_roles::require_eligible(request.payload.method.as_str())?;
    let params = request
        .payload
        .method_parameters
        .as_ref()
        .map(|m| Value::Object(m.clone()));
    profile.validate_create_parameters(params.as_ref())?;
    if request.payload.method.as_str() != "webvh" {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: request.payload.method.to_string(),
            missing: None,
        }
        .into());
    }
    let params = WebvhCreateParameters::read(params.as_ref())?;

    let template = resolve_key_role_template(deps, &request).await?;
    check_level_floor(&template.template, level)?;
    let requests = layout_requests(&template.template)?;
    refuse_unlisted_key_types(&request.type_uri, &requests)?;

    let dry_run = request.payload.dry_run.unwrap_or(false);
    let apply_id = request.payload.preview_id.as_deref().filter(|_| !dry_run);
    // A stopped apply that may have published is finished without asking the
    // grant again; anything else is judged by the grant as it stands.
    let judge = || async {
        if let Some(id) = apply_id
            && resumes_granted(deps, plans_ks, auth, &request, id, now).await?
        {
            return Ok::<_, KeyRoleCreateError>((true, None));
        }
        Ok((false, service_grant(deps, auth, context_id).await?))
    };
    let (resumes, mut service_entry) = if dry_run {
        (false, None)
    } else {
        judge().await?
    };
    // One apply under a grant per context at a time, so of two services'
    // creations the second finds the primary DID the first set before it
    // publishes: both are asked again under the lock.
    let _applying = if apply_id.is_some() && (resumes || service_entry.is_some()) {
        let guard = super::concurrency::DID_UPDATE_LOCKS
            .acquire(&format!("context-primary:{context_id}"))
            .await;
        (_, service_entry) = judge().await?;
        Some(guard)
    } else {
        None
    };
    // A dry run never applies, whatever `previewId` it carries.
    match apply_id {
        None => {
            let response = preview(
                deps, plans_ks, auth, &request, &ctx, level, &template, &requests, &params, now,
                false,
            )
            .await?;
            Ok(KeyRoleCreate::Previewed {
                held: !dry_run && needs_step_up(level, service_entry.is_some()),
                response,
            })
        }
        Some(preview_id) => {
            apply(
                deps,
                plans_ks,
                auth,
                &request,
                preview_id,
                level,
                now,
                service_entry.as_deref(),
            )
            .await
        }
    }
}

/// `assuranceLevel`, and the recovery commitment it requires or forbids.
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn requested_level(request: &Request) -> Result<KeyAssuranceLevel, KeyRoleCreateError> {
    let n = *request.payload.assurance_level;
    let level = u64::try_from(n)
        .ok()
        .and_then(KeyAssuranceLevel::from_number)
        .filter(|l| *l >= KeyAssuranceLevel::RoleSeparated)
        .ok_or_else(|| {
            AppError::Validation(format!("assuranceLevel {n}: a creation is at level 2 or 3"))
        })?;
    if level == KeyAssuranceLevel::RoleSeparated && request.payload.recovery_commitment.is_some() {
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            "a recovery commitment is given for a level-2 identity, which has none; omit it, or \
             create the identity at level 3",
        ));
    }
    if level >= KeyAssuranceLevel::Recoverable {
        // Before the commitment is even read: this VTA mints no level-3 key
        // (CONVENTIONS §5.1, VTI-KEY-118), so no commitment could make the
        // creation possible.
        return Err(RoleKeyRefusal::LevelNotMintable.into());
    }
    Ok(level)
}

/// The webvh profile's `CreateParameters` this VTA acts on.
#[derive(Debug, Default)]
struct WebvhCreateParameters {
    server_id: Option<String>,
    url: Option<String>,
    domain: Option<String>,
    path: Option<String>,
    portable: Option<bool>,
    watchers: Option<Vec<String>>,
    ttl_seconds: Option<u32>,
}

impl WebvhCreateParameters {
    /// Read `methodParameters` (already validated against the profile).
    /// A member the profile defines and this build does not act on yet is
    /// refused rather than ignored: a creation that silently dropped a
    /// witness set would publish an identity weaker than the one approved.
    fn read(params: Option<&Value>) -> Result<Self, KeyRoleCreateError> {
        let empty = json!({});
        let p = params.unwrap_or(&empty);
        for (member, why) in [
            (
                "witnesses",
                "witnessed did:webvh creation is not supported by this VTA yet",
            ),
            (
                "scidAlsoKnownAs",
                "the did:scid alias of a key-role identity is not supported by this VTA yet",
            ),
        ] {
            if p.get(member)
                .is_some_and(|v| !v.is_null() && v != &json!(false))
            {
                return Err(KeyRoleRefusal::MethodParameterUnsupported {
                    reason: format!("`{member}`: {why}"),
                }
                .into());
            }
        }
        if let Some(form) = p.get("presentAs").and_then(Value::as_str)
            && form != "webvh"
        {
            return Err(KeyRoleRefusal::MethodParameterUnsupported {
                reason: format!(
                    "`presentAs: {form}`: this VTA presents a key-role identity as did:webvh only, \
                     so far"
                ),
            }
            .into());
        }
        let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
        let out = Self {
            server_id: s("serverId"),
            url: s("url"),
            domain: s("domain"),
            path: s("path"),
            portable: p.get("portable").and_then(Value::as_bool),
            watchers: p.get("watchers").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            }),
            ttl_seconds: p
                .get("ttlSeconds")
                .and_then(Value::as_u64)
                .map(|t| u32::try_from(t).unwrap_or(u32::MAX)),
        };
        if let Some(ttl) = out.ttl_seconds {
            super::check_document_ttl(ttl).map_err(AppError::Validation)?;
        }
        match (&out.server_id, &out.url) {
            (Some(_), Some(_)) => Err(AppError::Validation(
                "methodParameters names both `serverId` and `url`: publish through a hosting \
                 service, or at `url` yourself, not both"
                    .into(),
            )
            .into()),
            (None, None) => Err(AppError::Validation(
                "methodParameters names neither `serverId` (a hosting service publishes the log) \
                 nor `url` (the caller publishes it there)"
                    .into(),
            )
            .into()),
            _ => Ok(out),
        }
    }
}

/// The key-role template the request names (CONVENTIONS §4 item 1).
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
async fn resolve_key_role_template(
    deps: &CreateDidWebvhDeps<'_>,
    request: &Request,
) -> Result<vta_sdk::did_templates::DidTemplateRecord, KeyRoleCreateError> {
    let name = request.payload.template.as_str();
    let scope = request
        .payload
        .template_context
        .as_deref()
        .map(String::as_str);
    let record = match super::resolve_template_for_render(deps.did_templates_ks, name, scope).await
    {
        Ok(r) => r,
        Err(AppError::NotFound(m)) => return Err(refused(TEMPLATE_NOT_FOUND, m)),
        Err(e) => return Err(e.into()),
    };
    if !record.template.is_key_role() {
        return Err(refused(
            TEMPLATE_NOT_KEY_ROLE,
            format!(
                "template `{name}` declares schemaVersion {}, not 3: a key-role identity is \
                 created only from a key-role template, whose document carries no key member",
                record.template.schema_version
            ),
        ));
    }
    // Validated when it was stored or embedded; checked again here because a
    // template that names a key member would let it choose a relationship.
    if let Err(e) = record.template.validate() {
        return Err(refused(TEMPLATE_NOT_KEY_ROLE, e.to_string()));
    }
    Ok(record)
}

/// The template's level floor (CONVENTIONS §4 item 7).
fn check_level_floor(
    template: &vta_sdk::did_templates::DidTemplate,
    level: KeyAssuranceLevel,
) -> Result<(), KeyRoleCreateError> {
    let minimum = template
        .defaults
        .get("keyAssurance")
        .and_then(|k| k.get("minimum"))
        .and_then(Value::as_u64);
    if let Some(minimum) = minimum
        && u64::from(level.number()) < minimum
    {
        return Err(refused(
            ASSURANCE_LEVEL_BELOW_TEMPLATE,
            format!(
                "template `{}` sets a floor of level {minimum}; ask for assuranceLevel {minimum} \
                 or higher",
                template.name
            ),
        ));
    }
    Ok(())
}

/// The keys a layout asks for (CONVENTIONS §4 item 2): one per listed
/// algorithm, an `update` successor beside the `update` key (item 4), and a
/// refusal for a layout without `operational`, `messaging` and `update`, or
/// with `authenticator`.
fn layout_requests(
    template: &vta_sdk::did_templates::DidTemplate,
) -> Result<Vec<RoleKeyRequest>, KeyRoleCreateError> {
    let layouts = template.key_roles.as_deref().unwrap_or_default();
    let mut out = Vec::new();
    let mut roles = Vec::new();
    for layout in layouts {
        let role: IdentityKeyRole = convert(&layout.role)
            .map_err(|_| RoleKeyRefusal::UnregisteredRole(layout.role.to_string()))?;
        if role == IdentityKeyRole::Authenticator {
            return Err(refused(
                NOT_APPLICABLE_TO_ROLE,
                "the template's layout includes `authenticator`, whose keys are enrolled by a \
                 person's passkey, never created",
            ));
        }
        roles.push(role);
        for algorithm in &layout.algorithms {
            let key_type: KeyType =
                convert(algorithm).map_err(|_| RoleKeyRefusal::UnsupportedKeyType {
                    role: role.to_string(),
                    key_type: algorithm.to_string(),
                })?;
            // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
            if role == IdentityKeyRole::Update && key_type != KeyType::Ed25519 {
                return Err(RoleKeyRefusal::UnsupportedKeyType {
                    role: role.to_string(),
                    key_type: key_type.to_string(),
                }
                .into());
            }
            out.push(RoleKeyRequest {
                role,
                key_type,
                slot: KeySlot::Current,
            });
        }
    }
    for required in [
        IdentityKeyRole::Operational,
        IdentityKeyRole::Messaging,
        IdentityKeyRole::Update,
    ] {
        if !roles.contains(&required) {
            return Err(refused(
                NOT_APPLICABLE_TO_ROLE,
                format!(
                    "the template's layout has no `{required}` key, which every key-role identity needs"
                ),
            ));
        }
    }
    if out
        .iter()
        .filter(|r| r.role == IdentityKeyRole::Update)
        .count()
        != 1
    {
        return Err(RoleKeyRefusal::UnsupportedKeyType {
            role: IdentityKeyRole::Update.to_string(),
            key_type: "more than one".into(),
        }
        .into());
    }
    out.push(RoleKeyRequest {
        role: IdentityKeyRole::Update,
        key_type: KeyType::Ed25519,
        slot: KeySlot::Successor,
    });
    Ok(out)
}

/// `vta/dids/create/1.2` speaks `vta/dids/_shared/0.2`, whose `KeyType` has no
/// `mldsa87`, and 1.2 and 1.3 speak no `_shared` with `mlkem1024`: their
/// response could not name such a key. A layout asking for one is
/// `vta/dids:unsupportedKeyType` there, before anything is minted; 1.3
/// (`vta/dids/_shared/0.3`) creates `mldsa87`, 1.4 (`0.4`) `mlkem1024`.
fn refuse_unlisted_key_types(
    type_uri: &str,
    requests: &[RoleKeyRequest],
) -> Result<(), KeyRoleCreateError> {
    #[allow(deprecated)] // superseded by 1.3, still served
    let before_shared_0_3 = type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_2;
    let before_shared_0_4 = type_uri != vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_4
        && type_uri != vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_5;
    match requests.iter().find(|r| {
        (before_shared_0_3 && r.key_type == KeyType::Mldsa87)
            || (before_shared_0_4 && r.key_type == KeyType::Mlkem1024)
    }) {
        Some(r) => Err(RoleKeyRefusal::UnsupportedKeyType {
            role: r.role.to_string(),
            key_type: r.key_type.to_string(),
        }
        .into()),
        _ => Ok(()),
    }
}

fn posture_refusal(e: PostureRefusal) -> KeyRoleCreateError {
    let details = match &e {
        PostureRefusal::Unsupported { missing, .. } => Some(json!({ "missing": missing })),
        _ => None,
    };
    match e.code() {
        Some(code) => KeyRoleCreateError::Refused {
            code,
            message: e.to_string(),
            details,
        },
        None => KeyRoleCreateError::App(AppError::Validation(e.to_string())),
    }
}

/// Whether the VTA's own identity speaks the hybrid DIDComm envelope
/// (`ownIdentityClassical`, CONVENTIONS §21.5).
///
/// TODO(crypto-posture): the shared classifier (`affinidi-did-common`'s
/// `crypto_posture`) once the TDK publishes it.
async fn own_identity_reaches_pq(deps: &CreateDidWebvhDeps<'_>) -> Result<bool, AppError> {
    let Some(own) = deps.config.vta_did.as_deref() else {
        return Ok(false);
    };
    let Some(log_did) = webvh_store::log_did_for(deps.webvh_ks, own).await? else {
        return Ok(false);
    };
    Ok(super::key_role_append::read_head(deps.webvh_ks, &log_did)
        .await?
        .is_some_and(|h| vta_key_roles::posture::reaches_pq_hybrid(&h.document)))
}

/// One generated enum to another of the same wire shape.
fn convert<A: Serialize, B: for<'de> Deserialize<'de>>(a: &A) -> Result<B, serde_json::Error> {
    serde_json::from_value(serde_json::to_value(a)?)
}

/// Compute, mint, render, sign and hold the plan; return the dry run's
/// response.
#[allow(clippy::too_many_arguments)]
async fn preview(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    request: &Request,
    ctx: &crate::contexts::ContextRecord,
    level: KeyAssuranceLevel,
    template: &vta_sdk::did_templates::DidTemplateRecord,
    requests: &[RoleKeyRequest],
    params: &WebvhCreateParameters,
    now: i64,
    // Whether the first entry lists its did:scid DID URL (VTI-KEY-166). Only
    // the VTA's own identity, minted at first boot as `[dids]` says it is
    // presented ([`create_own_identity`]); a network creation refuses
    // `scidAlsoKnownAs` (`WebvhCreateParameters::read`).
    also_known_as_scid: bool,
) -> Result<Value, KeyRoleCreateError> {
    // The document's non-key members, before any key is minted, so a
    // template-variable mistake costs nothing.
    let non_key = render_non_key(deps, request, ctx, template)?;
    // The keys are the VTA's; a controller other than the DID is not, and it
    // may change the DID (`operations::key_authority`).
    if super::method_ids::names_another_key(&non_key) {
        crate::operations::key_authority::require(
            auth,
            Some(&ctx.id),
            None,
            crate::operations::key_authority::Change::TakesIn,
            "a DID that has another controller",
        )
        .await?;
    }
    // `vta/dids/create/1.5` item 8: the posture suite's keys beside the
    // layout's, for the channels the document has.
    let layout: Vec<(IdentityKeyRole, KeyType)> = requests
        .iter()
        .filter(|r| r.slot == KeySlot::Current && r.role != IdentityKeyRole::Update)
        .map(|r| (r.role, r.key_type))
        .collect();
    let suite = vta_key_roles::posture::create_mints(
        &non_key,
        &layout,
        request.posture,
        &PlanOptions::new(None, true),
    )
    .map_err(posture_refusal)?;
    let mut requests: Vec<RoleKeyRequest> = requests.to_vec();
    let at = requests
        .iter()
        .position(|r| r.role == IdentityKeyRole::Update)
        .unwrap_or(requests.len());
    for (i, (role, key_type)) in suite.into_iter().enumerate() {
        requests.insert(
            at + i,
            RoleKeyRequest {
                role,
                key_type,
                slot: KeySlot::Current,
            },
        );
    }
    let requests = requests.as_slice();

    // Where the log goes. A hosting service reserves the URI now: the DID is
    // derived from it, and the preview shows the DID.
    let (address, publish) = match (&params.server_id, &params.url) {
        (Some(server_id), _) => {
            let server = webvh_store::get_server(deps.webvh_ks, server_id)
                .await?
                .ok_or_else(|| {
                    AppError::NotFound(format!("webvh server not found: {server_id}"))
                })?;
            let transport = create_path_host_client(
                deps.did_resolver,
                deps.didcomm_bridge,
                deps.config.vta_did.as_deref(),
                &server,
                #[cfg(feature = "tsp")]
                deps.tsp.clone(),
            )
            .await?;
            let uri = transport
                .request_uri(params.path.as_deref(), params.domain.as_deref())
                .await?;
            (
                uri.did_url,
                Publish::Server {
                    server_id: server_id.clone(),
                    path_label: uri.mnemonic,
                    domain: params.domain.clone(),
                },
            )
        }
        (None, Some(url)) => (url.clone(), Publish::SelfPublish),
        (None, None) => unreachable!("WebvhCreateParameters::read requires one"),
    };
    let parsed = Url::parse(&address)
        .map_err(|e| AppError::Validation(format!("invalid did:webvh url: {e}")))?;
    WebVHURL::parse_url(&parsed)
        .map_err(|e| AppError::Validation(format!("not a did:webvh url: {e}")))?;

    // §6.1: minted fresh, now, held pending in the plan.
    let pending = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        &ctx.id,
        level,
        requests,
    )
    .await?;

    let role_keys = pending
        .iter()
        .filter(|k| k.slot == KeySlot::Current && k.role != IdentityKeyRole::Update.to_string())
        .map(|k| {
            Ok(RoleKey {
                role: convert(&k.role).map_err(|e| AppError::Internal(e.to_string()))?,
                key_type: k.key_type,
                public_key: k.raw_public_key()?,
            })
        })
        .collect::<Result<Vec<_>, KeyRoleCreateError>>()?;
    let mut document = vta_key_roles::render(&non_key, &role_keys, &[], &Assurance::RoleSeparated)?;
    vta_key_roles::posture::finish_new_document(&mut document, request.posture)
        .map_err(posture_refusal)?;

    let update = pending_of(&pending, IdentityKeyRole::Update, KeySlot::Current)?;
    let successor = pending_of(&pending, IdentityKeyRole::Update, KeySlot::Successor)?;
    let successor_hash = Secret::base58_hash_string(&successor.public_key_multibase)
        .map_err(|e| AppError::Internal(format!("hash the update successor: {e}")))?;
    let secret = update_secret(deps, auth, update).await?;

    // A template that says `portable: false` binds; only the safe direction.
    let template_portable = template
        .template
        .defaults
        .get("portable")
        .and_then(Value::as_bool);
    let portable = params.portable.unwrap_or(false) && template_portable != Some(false);

    let parameters = WebVHParameters {
        update_keys: Some(Arc::new(vec![update.public_key_multibase.clone().into()])),
        next_key_hashes: Some(Arc::new(vec![successor_hash.clone().into()])),
        portable: Some(portable),
        watchers: params.watchers.clone().map(Arc::new),
        ttl: params.ttl_seconds,
        ..Default::default()
    };
    let config = CreateDIDConfig::builder()
        .address(&address)
        .authorization_key(secret)
        .did_document(document)
        .parameters(parameters)
        .also_known_as_scid(also_known_as_scid)
        .version_time(next_version_time(None).await)
        .build()
        .map_err(|e| AppError::Internal(format!("build the first log entry: {e}")))?;
    let created = create_did(config)
        .await
        .map_err(|e| AppError::Internal(format!("create the first log entry: {e}")))?;
    let did = created.did().to_string();
    let scid = created
        .log_entry()
        .get_scid()
        .unwrap_or_default()
        .to_string();
    let version_id = created
        .log_entry()
        .get_version_id_fields()
        .map(|(n, h)| format!("{n}-{h}"))
        .map_err(|e| AppError::Internal(format!("read the first version id: {e}")))?;
    let published_document = created
        .log_entry()
        .get_did_document()
        .map_err(|e| AppError::Internal(format!("read the first document: {e}")))?;
    let log_entry = serde_json::to_string(created.log_entry())
        .map_err(|e| AppError::Internal(format!("serialize the first log entry: {e}")))?;

    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let self_publish = matches!(publish, Publish::SelfPublish);
    let response = preview_response(PreviewView {
        did: &did,
        context_id: &ctx.id,
        level,
        preview_id: &preview_id,
        expires_at,
        document: &published_document,
        pending: &pending,
        successor_hash: &successor_hash,
        self_publish,
        protection: derived_protection(deps.config),
    })?;

    let roles: Vec<IdentityKeyRole> = {
        let mut r: Vec<IdentityKeyRole> = requests.iter().map(|q| q.role).collect();
        r.sort_by_key(|x| x.to_string());
        r.dedup();
        r
    };
    let draft = PlanDraft {
        type_uri: request.type_uri.clone(),
        subject: PlanSubject::Creation {
            context_id: ctx.id.clone(),
        },
        caller: auth.did.clone(),
        roles,
        assurance_level: level,
        request_digest: digest(request)?,
        base_version_id: None,
        identity_keys: pending
            .iter()
            .map(|k| k.public_key_multibase.clone())
            .collect(),
        preview: response["preview"].clone(),
        pending_keys: pending,
    };
    let prepared = Prepared {
        did,
        scid,
        version_id,
        log_entry,
        portable,
        publish,
        response: response.clone(),
    };
    let prepared = serde_json::to_value(&prepared).map_err(AppError::from)?;
    match PlanStore::new(plans_ks)
        .preview_with_id(
            draft,
            preview_id,
            Some(prepared),
            now,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
    {
        Ok(_) => Ok(response),
        Err(PreviewError::RotationInProgress) => Err(AppError::Conflict(
            "an earlier creation preview of this caller in this context is being applied; wait \
             for it to finish"
                .into(),
        )
        .into()),
        Err(PreviewError::Store(e)) => Err(e.into()),
        Err(PreviewError::RevocationPending) => Err(AppError::Conflict(
            "a revocation for compromise of a key of this identity awaits its step-up; approve it, or let it lapse, then preview this change again".into(),
        )
        .into()),
        Err(PreviewError::Outstanding) => Err(AppError::Internal(
            "a preview that supersedes was refused as one that does not".into(),
        )
        .into()),
    }
}

/// The template's document, every placeholder filled: the caller's
/// variables and the ambient ones (CONVENTIONS §4: non-key members only).
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
fn render_non_key(
    deps: &CreateDidWebvhDeps<'_>,
    request: &Request,
    ctx: &crate::contexts::ContextRecord,
    template: &vta_sdk::did_templates::DidTemplateRecord,
) -> Result<Value, KeyRoleCreateError> {
    let mut vars = vta_sdk::did_templates::TemplateVars::new();
    if let Some(caller) = request.payload.template_vars.as_ref() {
        let unknown = template
            .template
            .undeclared_vars(caller.keys().map(String::as_str));
        if !unknown.is_empty() {
            return Err(AppError::Validation(format!(
                "templateVars names variables template `{}` does not declare: {}",
                template.template.name,
                unknown.join(", ")
            ))
            .into());
        }
        for (k, v) in caller {
            vars.insert(k.clone(), v.clone());
        }
    }
    vars.insert_string("DID", "{DID}");
    vars.insert_string("CONTEXT_ID", ctx.id.clone());
    if let Some(did) = &ctx.did {
        vars.insert_string("CONTEXT_DID", did.clone());
    }
    if let Some(vta_did) = &deps.config.vta_did {
        vars.insert_string("VTA_DID", vta_did.clone());
    }
    if let Some(url) = &deps.config.public_url {
        vars.insert_string("VTA_URL", url.clone());
    }
    vars.insert_string("NOW", vta_sdk::tt_time::now_rfc3339_offset());
    template
        .template
        .render_key_role_document(&vars)
        .map_err(|e| {
            AppError::Validation(format!(
                "template `{}` render failed: {e}",
                template.template.name
            ))
            .into()
        })
}

fn pending_of(
    pending: &[PendingKey],
    role: IdentityKeyRole,
    slot: KeySlot,
) -> Result<&PendingKey, KeyRoleCreateError> {
    let name = role.to_string();
    pending
        .iter()
        .find(|k| k.role == name && k.slot == slot)
        .ok_or_else(|| AppError::Internal(format!("the plan minted no {name} {slot:?} key")).into())
}

/// The pending `update` key's signing secret, through the custody door:
/// derived at the path the VTA allocated for it, which key custody checks
/// against the context's base.
async fn update_secret(
    deps: &CreateDidWebvhDeps<'_>,
    auth: &AuthClaims,
    key: &PendingKey,
) -> Result<Secret, KeyRoleCreateError> {
    let PendingMaterial::Derived {
        context_id,
        derivation_path,
        seed_id,
    } = &key.material
    else {
        return Err(AppError::Internal("the update key is held other than derived".into()).into());
    };
    let now = crate::clock::now();
    let record = KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: format!("pending:{}", key.public_key_multibase),
        derivation_path: derivation_path.clone(),
        key_type: vta_sdk::keys::KeyType::Ed25519,
        status: KeyStatus::Active,
        public_key: key.public_key_multibase.clone(),
        label: None,
        context_id: Some(context_id.clone()),
        seed_id: Some(*seed_id),
        exportable: Some(false),
        origin: KeyOrigin::Derived,
        // Never stored: only derives the pending update key that signs the
        // identity's first log entry (VTI-KEY-021).
        purpose: Some(vta_sdk::keys::KeyPurpose::DidUpdate),
        created_at: now,
        updated_at: now,
    };
    let derived = crate::operations::key_custody::derive_record_key(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        &auth.did,
        &record,
        "did-webvh",
    )
    .await?;
    let bytes = derived.ed25519_signing_key_bytes()?;
    let private =
        crate::keys::encode_private_multibase(&vta_sdk::keys::KeyType::Ed25519, bytes.as_slice());
    let mut secret = Secret::from_multibase(&private, None)
        .map_err(|e| AppError::Internal(format!("the update key: {e}")))?;
    // didwebvh-rs names the log proof's verification method by the key's own
    // did:key.
    let pub_mb = &key.public_key_multibase;
    secret.id = format!("did:key:{pub_mb}#{pub_mb}");
    Ok(secret)
}

/// How a derived role key's private half is protected (CONVENTIONS §5.2),
/// stated no stronger than this VTA can show: a level-2 key is re-derivable
/// from the seed, so it is protected as the seed is.
pub(crate) fn derived_protection(config: &crate::config::AppConfig) -> &'static str {
    use vti_secrets::config::SecretBackend;
    #[cfg(feature = "tee")]
    if config.tee.mode == vta_config::TeeMode::Required {
        return "enclave";
    }
    match config.secrets.backend {
        Some(
            SecretBackend::Keyring
            | SecretBackend::Aws
            | SecretBackend::Gcp
            | SecretBackend::Azure
            | SecretBackend::Vault
            | SecretBackend::Kubernetes
            | SecretBackend::EncryptedFile,
        ) => "encryptedAtRest",
        _ => "software",
    }
}

struct PreviewView<'a> {
    did: &'a str,
    context_id: &'a str,
    level: KeyAssuranceLevel,
    preview_id: &'a str,
    expires_at: i64,
    document: &'a Value,
    pending: &'a [PendingKey],
    successor_hash: &'a str,
    self_publish: bool,
    protection: &'static str,
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

/// One key as the response states it (`IdentityRoleKey`).
pub(crate) fn role_key_view(
    did: &str,
    key: &PendingKey,
    level: KeyAssuranceLevel,
    applied: bool,
    successor_hash: &str,
    protection: &'static str,
) -> Result<Value, AppError> {
    let reg = registration_by_name(&key.role)
        .ok_or_else(|| AppError::Internal(format!("unregistered role `{}`", key.role)))?;
    let export = ExportPolicy::of(reg.role(), level);
    let mut custody = json!({
        "exportable": false,
        "neverExportable": export.never_exportable,
        "inBackups": export.in_backups,
        "protection": protection,
        "origin": "derived",
    });
    let fragment = key
        .fragment()
        .map_err(|e| AppError::Internal(format!("a pending key's fragment: {e}")))?;
    if applied {
        custody["keyId"] = json!(format!("{did}#{fragment}"));
    }
    let mut view = json!({
        "role": key.role,
        "keyType": key.key_type,
        "custody": custody,
    });
    if reg.role() == IdentityKeyRole::Update {
        // At level 2 every update key is the routine authority; there is no
        // recovery key (CONVENTIONS §3.5).
        view["updateKeyClass"] = json!("routine");
    }
    if key.slot == KeySlot::Successor {
        view["state"] = json!("committed");
        view["commitment"] = json!(successor_hash);
        return Ok(view);
    }
    view["state"] = json!(if applied { "active" } else { "pending" });
    view["publicKeyMultibase"] = json!(key.public_key_multibase);
    if let Some(rel) = reg.relationship_name() {
        view["verificationMethod"] = json!(format!("{did}#{fragment}"));
        view["relationships"] = json!([rel]);
    }
    Ok(view)
}

fn preview_response(v: PreviewView<'_>) -> Result<Value, KeyRoleCreateError> {
    let mut changes = Vec::new();
    let mut keys = Vec::new();
    for key in v.pending {
        keys.push(role_key_view(
            v.did,
            key,
            v.level,
            false,
            v.successor_hash,
            v.protection,
        )?);
        let reg = registration_by_name(&key.role)
            .ok_or_else(|| AppError::Internal(format!("unregistered role `{}`", key.role)))?;
        match (key.slot, reg.relationship_name()) {
            (KeySlot::Successor, _) => changes.push(json!({
                "op": "commitUpdateKey",
                "role": key.role,
                "commitment": v.successor_hash,
            })),
            (_, Some(rel)) => changes.push(json!({
                "op": "addKey",
                "role": key.role,
                "keyType": key.key_type,
                "publicKeyMultibase": key.public_key_multibase,
                "verificationMethod": format!("{}#{}", v.did, key.fragment()?),
                "relationships": [rel],
            })),
            _ => {}
        }
    }
    changes.push(json!({
        "op": "declareAssuranceLevel",
        "role": IdentityKeyRole::Update,
        "assuranceLevel": v.level.number(),
    }));
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    if v.self_publish {
        warnings.push("selfPublish");
    }
    Ok(json!({
        "did": v.did,
        "outcome": "preview",
        "method": "webvh",
        "contextId": v.context_id,
        "assuranceLevel": v.level.number(),
        "keys": keys,
        "preview": {
            "previewId": v.preview_id,
            "method": "webvh",
            "expiresAt": rfc3339(v.expires_at),
            "assuranceLevel": v.level.number(),
            "changes": changes,
            "document": v.document,
            "updateKeyRotates": false,
            "warnings": warnings,
        },
    }))
}

/// The plan's request digest (CONVENTIONS §6.1 item 2).
fn digest(request: &Request) -> Result<String, KeyRoleCreateError> {
    request_digest(&request.type_uri, &request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

fn stale(reason: StaleReason) -> KeyRoleCreateError {
    refused(PREVIEW_STALE, reason.message())
}

fn apply_refusal(r: ApplyRefusal) -> KeyRoleCreateError {
    match r {
        ApplyRefusal::Stale(reason) => stale(reason),
        // `vta/dids/create/1.2`, *A step-up hold is a next step*, item 3: a
        // declined step-up ends the hold.
        ApplyRefusal::Declined => {
            KeyRoleCreateError::Denied("the step-up bound to this preview was declined".into())
        }
        other => refused(PREVIEW_STALE, format!("{other:?}")),
    }
}

#[cfg(test)]
pub(crate) type AfterContextRead =
    std::sync::Arc<dyn Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    /// Run by [`service_grant`] once it has read the context, so that a test can
    /// change it there.
    pub(crate) static AFTER_CONTEXT_READ: AfterContextRead;
}

/// The entry whose `context-did-create` makes this creation the primary DID of
/// `context_id` (VTI-CTX-043). `None` for an administrator, a context that
/// already has a primary DID, or an entry without the capability: the creation
/// then names nothing, and is approved as any other.
async fn service_grant(
    deps: &CreateDidWebvhDeps<'_>,
    auth: &AuthClaims,
    context_id: &str,
) -> Result<Option<String>, AppError> {
    let Some(acl_ks) = deps.acl_ks else {
        return Ok(None);
    };
    let has_primary = crate::contexts::get_context(deps.contexts_ks, context_id)
        .await?
        .is_none_or(|ctx| ctx.did.is_some());
    #[cfg(test)]
    if let Ok(hook) = AFTER_CONTEXT_READ.try_with(Clone::clone) {
        hook().await;
    }
    if has_primary || auth.require_admin().is_ok() {
        return Ok(None);
    }
    // A key-role creation derives every key itself, under the context's own
    // base, and its template supplies only non-key members (CONVENTIONS §4).
    let mints_every_key = true;
    // The context is not looked at again: were it given a primary DID since, the
    // apply is asked anew under the lock, and the write sets it only while unset.
    crate::operations::dids::primary::context_did_create_grant(
        acl_ks,
        auth,
        deps.audit,
        context_id,
        "did:webvh",
        mints_every_key,
        CHANNEL,
    )
    .await
}

/// Whether a creation at `level` waits for a human's step-up. VTI-KEY-180 only
/// recommends one at level 2, and `context-did-create` exists so that a service
/// can open a context unattended (VTI-CTX-043's rationale); level 3 requires
/// one whoever asks.
fn needs_step_up(level: KeyAssuranceLevel, under_grant: bool) -> bool {
    requires_bound_step_up(KeyChange::Create, level)
        && !(under_grant && level < KeyAssuranceLevel::Recoverable)
}

/// Whether `request` is the resend of a creation claimed under a service's
/// grant whose identity may be published. It is finished though the grant no
/// longer stands, at the caller's entry or any above it (VTI-CTX-042): refused,
/// a published identity would be left without its record. The lease is not
/// judged here; the claim does that. A plan handed back after a failed send is
/// not one: it is judged by the grant again, and the plan sweep holds it for
/// the reconciler if its host turns out to serve the entry.
async fn resumes_granted(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    request: &Request,
    preview_id: &str,
    now: i64,
) -> Result<bool, KeyRoleCreateError> {
    let plans = PlanStore::new(plans_ks);
    let Some(plan) = plans.get(preview_id).await? else {
        return Ok(false);
    };
    let digest = digest(request)?;
    let resend = ApplyRequest {
        type_uri: &request.type_uri,
        caller: &auth.did,
        request_digest: &digest,
        current_version_id: None,
    };
    if plan.service_entry.is_none() || plan.check_resume(&resend, now, 0).is_err() {
        return Ok(false);
    }
    Ok(may_be_published(deps, &plans, &plan).await?)
}

/// Whether the identity of a stopped creation may already be published: its
/// record is here (a commit writes it only after publishing), or a send to its
/// hosting service was attempted. The attempt is counted before the send, so a
/// crash between the two reads as published, and a resend may then publish for
/// the first time after the grant was withdrawn: the safe side, since the
/// other would abandon an identity that is out.
async fn may_be_published(
    deps: &CreateDidWebvhDeps<'_>,
    plans: &PlanStore<'_>,
    plan: &vta_key_roles::plan::Plan,
) -> Result<bool, AppError> {
    if plans.observation(&plan.preview_id).await?.publish_attempts > 0 {
        return Ok(true);
    }
    match creation_target(plan) {
        Some(target) => Ok(webvh_store::get_did(deps.webvh_ks, &target.did)
            .await?
            .is_some()),
        None => Ok(false),
    }
}

/// Apply the plan `preview_id` (CONVENTIONS §6.1 items 1 – 3).
#[allow(clippy::too_many_arguments)]
async fn apply(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    request: &Request,
    preview_id: &str,
    level: KeyAssuranceLevel,
    now: i64,
    service_entry: Option<&str>,
) -> Result<KeyRoleCreate, KeyRoleCreateError> {
    let plans = PlanStore::new(plans_ks);
    let digest = digest(request)?;
    let apply_request = ApplyRequest {
        type_uri: &request.type_uri,
        caller: &auth.did,
        request_digest: &digest,
        current_version_id: None,
    };

    // Not approved yet: held for the step-up bound to this plan, once the
    // request is shown to be the one the plan is for. Any other answer is
    // left to the claim, which checks the same things under compare-and-set.
    if needs_step_up(level, service_entry.is_some())
        && let Some(plan) = plans.get(preview_id).await?
        && plan.approval.is_none()
        && plan.check_apply(&apply_request, now).is_ok()
    {
        return Ok(KeyRoleCreate::AwaitingStepUp(Box::new(plan)));
    }

    let claimed = match plans
        .claim_under(preview_id, &apply_request, service_entry, now)
        .await
    {
        Ok(c) => c,
        Err(ClaimError::Refused(ApplyRefusal::Stale(StaleReason::Applied))) => {
            match plans
                .resume(preview_id, &apply_request, now, APPLY_LEASE_SECS)
                .await
            {
                Ok(c) => c,
                Err(ClaimError::Refused(r)) => return Err(apply_refusal(r)),
                Err(ClaimError::Store(e)) => return Err(e.into()),
            }
        }
        Err(ClaimError::Refused(r)) => return Err(apply_refusal(r)),
        Err(ClaimError::Store(e)) => return Err(e.into()),
    };
    // The approval is read off the plan as claimed: one that raced the claim
    // is not taken on trust from the earlier read. The grant a stopped apply
    // was claimed under counts only once its identity may be published;
    // before that it must still stand.
    let under_grant = claimed.plan().service_entry.is_some()
        && (service_entry.is_some() || may_be_published(deps, &plans, claimed.plan()).await?);
    if needs_step_up(level, under_grant) && claimed.plan().approval.is_none() {
        let plan = claimed.plan().clone();
        plans.release(claimed).await?;
        return Ok(KeyRoleCreate::AwaitingStepUp(Box::new(plan)));
    }

    let prepared: Prepared = match claimed.plan().prepared.clone().map(serde_json::from_value) {
        Some(Ok(p)) => p,
        _ => {
            plans.release(claimed).await?;
            return Err(AppError::Internal(
                "the plan holds no did:webvh entry to publish; preview the creation again".into(),
            )
            .into());
        }
    };

    if let Err(e) = crate::auth::standing::recheck(auth).await {
        plans.release(claimed).await?;
        return Err(e.into());
    }

    // R2.1: the remote effect first. A failure commits nothing, so the plan
    // goes back, approval and all, for the same request to try again; the
    // attempt is counted, so a lapse never destroys its keys before its host
    // is read (#3387 review, L2).
    if let Err(e) = publish_counted(deps, &plans, &claimed, &prepared).await {
        plans.release(claimed).await?;
        return Err(e.into());
    }

    commit(deps, plans_ks, auth, claimed, &prepared, level).await
}

/// [`publish`], the attempt counted on the claimed plan first when it goes to
/// a hosting service (`PlanStore::record_publish_attempt`). A failed send is
/// no proof the host dropped the entry (R1.1), so a plan handed back after it
/// is never reaped on its lapse alone: the plan sweep keeps its keys until the
/// reconciler reads its host serving nothing at its slot (#3387 review, L2).
/// Both creation paths publish through here: `vta/dids/create` and
/// key-role provisioning.
async fn publish_counted(
    deps: &CreateDidWebvhDeps<'_>,
    plans: &PlanStore<'_>,
    claimed: &ClaimedPlan,
    prepared: &Prepared,
) -> Result<(), AppError> {
    if matches!(prepared.publish, Publish::Server { .. }) {
        plans
            .record_publish_attempt(&claimed.plan().preview_id, crate::clock::now_secs())
            .await?;
    }
    publish(deps, prepared).await
}

/// Publish the prepared entry: to the hosting service, or nothing to do when
/// the caller publishes it.
async fn publish(deps: &CreateDidWebvhDeps<'_>, prepared: &Prepared) -> Result<(), AppError> {
    let Publish::Server {
        server_id,
        path_label,
        domain,
    } = &prepared.publish
    else {
        return Ok(());
    };
    let server = webvh_store::get_server(deps.webvh_ks, server_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("webvh server not found: {server_id}")))?;
    let transport = create_path_host_client(
        deps.did_resolver,
        deps.didcomm_bridge,
        deps.config.vta_did.as_deref(),
        &server,
        #[cfg(feature = "tsp")]
        deps.tsp.clone(),
    )
    .await?;
    // The plan and its keys, on the disk before the host has the log.
    deps.webvh_ks.persist().await?;
    transport
        .publish_did(path_label, &prepared.log_entry, domain.as_deref())
        .await
}

/// Everything local, once the entry is durable where it is published: the
/// DID record and its log, the update-key handles, and — last, because it
/// spends the plan — the keys' records and custodian records.
async fn commit(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    claimed: ClaimedPlan,
    prepared: &Prepared,
    level: KeyAssuranceLevel,
) -> Result<KeyRoleCreate, KeyRoleCreateError> {
    let plan = claimed.plan().clone();
    let PlanSubject::Creation { context_id } = &plan.subject else {
        return Err(AppError::Internal("a creation plan for an existing identity".into()).into());
    };
    store_created(deps.webvh_ks, context_id, prepared, true).await?;

    // Before the plan completes: a failure leaves it claimed, for the same
    // request or the reconciler to finish.
    settle_primary(deps.contexts_ks, deps.audit, &plan, &prepared.did, CHANNEL).await?;

    // No webvh key handles: they are what the single-key update path signs
    // with, and a key-role identity's update key signs only through the
    // chokepoint as `KeyUse::HistoryEntry`, in the key-role log append
    // (`key_role_append`). Its custodian records are written below.

    let plans = PlanStore::new(plans_ks);
    match activate_and_complete(&plans, deps.keys_ks, claimed, &prepared.did).await {
        Ok(_) => {}
        Err(ActivateError::Store(e)) => return Err(e.into()),
        Err(e) => return Err(AppError::Internal(e.to_string()).into()),
    }
    super::refresh_resolver_doc_from_log(
        deps.did_resolver,
        &prepared.did,
        &prepared.log_entry,
        CHANNEL,
    )
    .await;
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_CREATE_ACTION,
        &auth.did,
        Some(&prepared.did),
        "success",
        Some(CHANNEL),
        Some(context_id),
        Some(&format!(
            "assuranceLevel={} previewId={} versionId={}",
            level.number(),
            plan.preview_id,
            prepared.version_id
        )),
    )
    .await;
    tracing::info!(
        did = %prepared.did,
        context = %context_id,
        level = level.number(),
        "key-role did:webvh created"
    );

    let protection = derived_protection(deps.config);
    let successor_hash = prepared.response["preview"]["changes"]
        .as_array()
        .and_then(|c| {
            c.iter()
                .find(|x| x["op"] == "commitUpdateKey")
                .and_then(|x| x["commitment"].as_str())
        })
        .unwrap_or_default()
        .to_string();
    let keys = plan
        .pending_keys
        .iter()
        .map(|k| role_key_view(&prepared.did, k, level, true, &successor_hash, protection))
        .collect::<Result<Vec<_>, _>>()?;
    let publication = match prepared.publish {
        Publish::Server { .. } => json!({ "selfPublish": false }),
        Publish::SelfPublish => json!({
            "selfPublish": true,
            "artifacts": [{
                "name": "did.jsonl",
                "mediaType": "application/jsonl",
                "content": format!("{}\n", prepared.log_entry),
            }],
        }),
    };
    Ok(KeyRoleCreate::Applied(json!({
        "did": prepared.did,
        "outcome": "applied",
        "method": "webvh",
        "contextId": context_id,
        "assuranceLevel": level.number(),
        "keys": keys,
        "newVersionId": prepared.version_id,
        "publication": publication,
    })))
}

/// Make a creation claimed under a service's grant its context's primary DID;
/// any other names nothing.
async fn settle_primary(
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    plan: &vta_key_roles::plan::Plan,
    did: &str,
    channel: &str,
) -> Result<(), AppError> {
    let (Some(entry_id), PlanSubject::Creation { context_id }) =
        (plan.service_entry.as_deref(), &plan.subject)
    else {
        return Ok(());
    };
    crate::operations::dids::primary::settle_service_primary(
        contexts_ks,
        audit,
        &plan.caller,
        entry_id,
        context_id,
        did,
        channel,
    )
    .await
}

/// The DID record and its log for a creation whose entry is durable where it
/// is published. `replace` writes the record afresh; otherwise a record
/// already there (a commit that stopped after writing it) is kept, its
/// creation time with it, and the log and published version written again.
async fn store_created(
    webvh_ks: &KeyspaceHandle,
    context_id: &str,
    prepared: &Prepared,
    replace: bool,
) -> Result<(), AppError> {
    if replace
        || webvh_store::get_did(webvh_ks, &prepared.did)
            .await?
            .is_none()
    {
        let now = crate::clock::now();
        let (server_id, mnemonic) = match &prepared.publish {
            Publish::Server {
                server_id,
                path_label,
                ..
            } => (server_id.clone(), path_label.clone()),
            Publish::SelfPublish => ("serverless".to_string(), String::new()),
        };
        let record = WebvhDidRecord {
            did: prepared.did.clone(),
            server_id,
            mnemonic,
            scid: prepared.scid.clone(),
            context_id: context_id.to_string(),
            portable: prepared.portable,
            log_entry_count: 1,
            pre_rotation_count: 1,
            // The least there is. Key-role fragments come from the keys
            // (VTI-KEY-150), never `#key-N`, so nothing is named by it.
            next_fragment_id: 1,
            created_at: now,
            updated_at: now,
        };
        webvh_store::store_did(webvh_ks, &record).await?;
    }
    webvh_store::store_did_log(webvh_ks, &prepared.did, &prepared.log_entry).await?;
    if matches!(prepared.publish, Publish::Server { .. }) {
        webvh_store::set_published_version(webvh_ks, &prepared.did, &prepared.version_id).await?;
    }
    Ok(())
}

/// Where a creation plan publishes, read off its entry: what the reconciler
/// and the operator discard judge a stalled creation by
/// (`key_role_reconcile`, S2 of the #3378 review).
#[derive(Debug, Clone)]
pub struct CreationTarget {
    /// The DID the creation makes.
    pub did: String,
    /// Its first entry's `versionId`.
    pub version_id: String,
    /// The hosting service publishing it; `None` when the caller publishes
    /// it itself (`selfPublish`), so the entry leaves the VTA only in the
    /// answer to the request that committed it.
    pub host: Option<CreationHost>,
}

/// A creation's hosting service slot.
#[derive(Debug, Clone)]
pub struct CreationHost {
    pub server_id: String,
    /// The host's path label (its "mnemonic").
    pub path_label: String,
    pub domain: Option<String>,
}

/// The [`CreationTarget`] of a creation plan; `None` for any other plan, or
/// one whose entry this build cannot read.
pub fn creation_target(plan: &Plan) -> Option<CreationTarget> {
    if !matches!(plan.subject, PlanSubject::Creation { .. }) {
        return None;
    }
    let prepared: Prepared = serde_json::from_value(plan.prepared.clone()?).ok()?;
    let host = match prepared.publish {
        Publish::Server {
            server_id,
            path_label,
            domain,
        } => Some(CreationHost {
            server_id,
            path_label,
            domain,
        }),
        Publish::SelfPublish => None,
    };
    Some(CreationTarget {
        did: prepared.did,
        version_id: prepared.version_id,
        host,
    })
}

/// Finish a claimed creation whose commit stopped after writing the DID
/// record — published, since a creation commits only once its entry is
/// durable where it is published (R2.1): the record and log kept or written
/// again, its context's primary DID set where a service's grant said so, then
/// its keys activated and the plan spent, as the commit would have. Returns
/// the first entry, for the resolver.
pub(crate) async fn finish_creation(
    webvh_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    keys_ks: &KeyspaceHandle,
    plans: &PlanStore<'_>,
    claimed: ClaimedPlan,
) -> Result<String, AppError> {
    let PlanSubject::Creation { context_id } = &claimed.plan().subject else {
        return Err(AppError::Internal("not a creation plan".into()));
    };
    let context_id = context_id.clone();
    let prepared: Prepared = claimed
        .plan()
        .prepared
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| AppError::Internal(format!("the creation plan's entry: {e}")))?
        .ok_or_else(|| AppError::Internal("the creation plan holds no entry".into()))?;
    store_created(webvh_ks, &context_id, &prepared, false).await?;
    settle_primary(
        contexts_ks,
        audit,
        claimed.plan(),
        &prepared.did,
        "reconciler",
    )
    .await?;
    match activate_and_complete(plans, keys_ks, claimed, &prepared.did).await {
        Ok(_) => Ok(prepared.log_entry),
        Err(ActivateError::Store(e)) => Err(e),
        Err(e) => Err(AppError::Internal(e.to_string())),
    }
}

// ---------------------------------------------------------------------------
// The VTA's own identity at key assurance level 2, minted at first-boot setup
// (PQC step 9, slice 6; VTI-KEY-196, VTI-KEY-197, VTI-KEY-223, VTI-KEY-224,
// VTI-VTA-008).
// ---------------------------------------------------------------------------

/// The context a VTA's own identity and its keys belong to.
pub const OWN_IDENTITY_CONTEXT: &str = "vta";

/// Who the audit trail and the plan name as minting the VTA's own identity at
/// setup: a sentinel in no ACL, never a caller's DID. A TEE first boot names
/// `tee:first-boot` (`first_boot::FirstBootAuthority::actor`).
pub const FIRST_BOOT_ACTOR: &str = "cli:setup";

/// What the VTA's own key-role `did:webvh` is minted from at setup.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OwnKeyRoleIdentity {
    /// Where the log is served. The VTA serves it itself (serverless); setup
    /// may register it with a hosting service afterwards.
    pub url: String,
    /// The document's services, exactly as a level-1 VTA's are written
    /// (`#tsp`, `#vta-didcomm`, `#vta-rest`, with `{DID}` placeholders), in
    /// the canonical order (TSP > DIDComm > REST). They replace the
    /// template's service slots, so a level-2 VTA advertises what a level-1
    /// one would.
    pub services: Vec<Value>,
    /// Bind an ML-KEM-1024 key to `messaging` beside the X25519 key
    /// (VTI-KEY-223). Only where a transport the VTA advertises defines a
    /// post-quantum key encapsulation: today DIDComm's hybrid envelope.
    pub ml_kem: bool,
}

impl OwnKeyRoleIdentity {
    /// The identity served at `url`, advertising `services`.
    pub fn new(url: impl Into<String>, services: Vec<Value>, ml_kem: bool) -> Self {
        Self {
            url: url.into(),
            services,
            ml_kem,
        }
    }
}

/// What [`create_own_identity`] minted.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OwnKeyRoleCreated {
    /// The DID the VTA presents: the did:webvh DID, or its did:scid DID URL
    /// with `src` when `[dids]` presents it so (VTI-KEY-163).
    pub did: String,
    /// The log's did:webvh DID, which the records are named under.
    pub webvh_did: String,
    /// The first (and only) log entry, for the operator's copy.
    pub log_entry: String,
    /// The plan the identity was created under, which the raise marker
    /// names.
    pub preview_id: String,
}

/// The services a level-2 VTA's own document advertises: exactly a level-1
/// VTA's (`#tsp` and `#vta-rest` from
/// [`vta_additional_services`](crate::operations::protocol::document::vta_additional_services),
/// `#vta-didcomm` at the mediator when this VTA speaks DIDComm), in the
/// canonical order (TSP > DIDComm > REST), with the hybrid post-quantum
/// DIDComm profile accepted when `pq_hybrid` (the VTA holds the ML-KEM-1024
/// key it is minted with, loaded at boot; `did_webvh::pq_accept`). Shared by
/// `vta setup` and the TEE first boot, so both mint the same document.
#[cfg(any(feature = "setup", all(feature = "tee", feature = "webvh")))]
pub(crate) fn own_level2_services(
    services: &crate::config::ServicesConfig,
    public_url: Option<&str>,
    mediator_did: Option<&str>,
    didcomm: bool,
    pq_hybrid: bool,
) -> Vec<Value> {
    let mut list = crate::operations::protocol::document::vta_additional_services(
        services,
        public_url,
        mediator_did,
    )
    .unwrap_or_default();
    if didcomm && let Some(mediator) = mediator_did {
        list.push(json!({
            "id": "{DID}#vta-didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{
                "accept": ["didcomm/v2"],
                "uri": mediator,
            }],
        }));
    }
    let mut doc = json!({ "service": list });
    crate::operations::protocol::document::sort_services_canonical(&mut doc);
    if pq_hybrid {
        vta_sdk::did_templates::set_pq_hybrid_accept(&mut doc, true);
    }
    match doc["service"].take() {
        Value::Array(list) => list,
        _ => Vec::new(),
    }
}

/// The built-in `vta-key-roles` template as this VTA's own identity is
/// minted from it: its layout (plus an ML-KEM-1024 `messaging` key when
/// `ml_kem`), its level floor and `@context`, with `services` in place of its
/// service slots.
#[cfg(any(feature = "setup", all(feature = "tee", feature = "webvh")))]
pub(crate) fn own_identity_template(
    services: &[Value],
    ml_kem: bool,
    actor: &str,
) -> Result<vta_sdk::did_templates::DidTemplateRecord, KeyRoleCreateError> {
    use super::key_roles_upgrade::OWN_IDENTITY_TEMPLATE;
    let internal = |e: String| KeyRoleCreateError::App(AppError::Internal(e));
    let template = vta_sdk::did_templates::load_embedded(OWN_IDENTITY_TEMPLATE)
        .map_err(|e| internal(format!("{OWN_IDENTITY_TEMPLATE}: {e}")))?;
    let mut v = serde_json::to_value(&template)
        .map_err(|e| internal(format!("{OWN_IDENTITY_TEMPLATE}: {e}")))?;
    if ml_kem {
        let messaging = v["keyRoles"]
            .as_array_mut()
            .and_then(|roles| roles.iter_mut().find(|r| r["role"] == "messaging"))
            .and_then(|r| r["algorithms"].as_array_mut())
            .ok_or_else(|| internal(format!("{OWN_IDENTITY_TEMPLATE} has no messaging role")))?;
        messaging.push(json!("mlkem1024"));
    }
    // The services are setup's, already built: nothing is left for a
    // variable to fill.
    v["requiredVars"] = json!([]);
    if let Some(obj) = v.as_object_mut() {
        obj.remove("optionalVars");
    }
    match v["document"].as_object_mut() {
        Some(document) if services.is_empty() => {
            document.remove("service");
        }
        Some(document) => {
            document.insert("service".into(), Value::Array(services.to_vec()));
        }
        None => return Err(internal(format!("{OWN_IDENTITY_TEMPLATE} has no document"))),
    }
    let template: vta_sdk::did_templates::DidTemplate = serde_json::from_value(v).map_err(|e| {
        internal(format!(
            "{OWN_IDENTITY_TEMPLATE} with this VTA's services: {e}"
        ))
    })?;
    template.validate().map_err(|e| {
        internal(format!(
            "{OWN_IDENTITY_TEMPLATE} with this VTA's services: {e}"
        ))
    })?;
    Ok(vta_sdk::did_templates::DidTemplateRecord {
        template,
        scope: vta_sdk::did_templates::Scope::Builtin,
        created_at: 0,
        updated_at: 0,
        created_by: actor.into(),
    })
}

/// Mint this VTA's own `did:webvh` at key assurance level 2 from the built-in
/// `vta-key-roles` template, at first boot (VTI-KEY-196; the default for a new
/// VTA since 2026-12-16): `vta setup`'s, or a TEE first boot's
/// (the level-2 mint in `tee_webvh`).
///
/// The same creation `vta/dids/create/1.4` performs: the template's layout
/// minted fresh through key custody (`attestation` Ed25519 + ML-DSA-44,
/// `operational` Ed25519, `messaging` X25519 and, when asked, ML-KEM-1024
/// (VTI-KEY-223), `update` Ed25519 with a committed successor, so
/// pre-rotation is on (VTI-KEY-224)), the document rendered with
/// `keyAssurance: {level: 2}` (VTI-KEY-197), the first entry signed by the
/// new `update` key, and the role records and bindings written by
/// `activate_and_complete`. Two differences make it the first boot's:
///
/// - **No step-up.** There is no principal yet to approve it. That is why it
///   takes a [`crate::first_boot::FirstBootAuthority`], which only setup and
///   the TEE first boot construct, and why it refuses once this VTA has an identity
///   (`vta_did` configured, or the `vta` context holding a DID). No route,
///   Trust Task, DIDComm or TSP handler reaches it (VTI-VTA-008;
///   `first_boot_minter_census`).
/// - **The raise marker is written** (`webvh_store::mark_own_raised`) before
///   anything is committed, naming this creation's plan, so from the first
///   boot the VTA reads its own document strictly: an unreadable document
///   refuses the start (`own_raise::refuse_boot_if_unreadable`) and no
///   level-1 convention ever stands in for it (#3342).
///
/// The log is serverless (`selfPublish`): setup is offline, and an enclave
/// serves its own log. The DID is
/// presented as `[dids]` says, its did:scid alias listed when it is
/// (VTI-KEY-166).
///
/// # Errors
/// `Conflict` once this VTA has an identity; otherwise what a creation
/// refuses.
#[cfg(any(feature = "setup", all(feature = "tee", feature = "webvh")))]
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
pub async fn create_own_identity(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    authority: &crate::first_boot::FirstBootAuthority,
    spec: OwnKeyRoleIdentity,
) -> Result<OwnKeyRoleCreated, KeyRoleCreateError> {
    // The guard against minting a second identity is the store's, not the
    // configuration's: setup builds the configuration as it goes and writes it
    // only after this returns, so `config.vta_did` is always unset here. The
    // `vta` context holding a DID is what says this store already has one
    // (setup also refuses a store that already holds a seed, #3344 review L2).
    let mut ctx = match crate::contexts::get_context(deps.contexts_ks, OWN_IDENTITY_CONTEXT).await?
    {
        Some(ctx) => ctx,
        None => crate::contexts::create_context(
            deps.contexts_ks,
            OWN_IDENTITY_CONTEXT,
            "Verifiable Trust Agent",
        )
        .await
        .map_err(|e| AppError::Internal(format!("create the vta context: {e}")))?,
    };
    if let Some(did) = ctx.did.as_deref() {
        return Err(AppError::Conflict(format!(
            "the vta context already holds this VTA's identity ({did})"
        ))
        .into());
    }

    // The node itself, scoped to its own context: never a super-admin.
    let mut auth =
        crate::operations::internal_authority::claims_in(authority.actor(), OWN_IDENTITY_CONTEXT);
    auth.amr.push(authority.method().into());
    let level = KeyAssuranceLevel::RoleSeparated;
    let template = own_identity_template(&spec.services, spec.ml_kem, authority.actor())?;
    let applied = super::presentation::decide(
        None,
        None,
        super::presentation::template_forbids_alias(&template.template.defaults),
        &deps.config.dids,
    )?;
    let type_uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_4;
    let raw = json!({
        "contextId": OWN_IDENTITY_CONTEXT,
        "method": "webvh",
        "template": template.template.name,
        "assuranceLevel": level.number(),
        "methodParameters": { "url": spec.url },
    });
    let payload: spec::Payload = serde_json::from_value(raw.clone())
        .map_err(|e| AppError::Internal(format!("the own identity's creation: {e}")))?;
    let request = Request {
        raw: raw.clone(),
        payload,
        type_uri: type_uri.to_string(),
        // The own identity's keys follow its template (VTI-KEY-196); its
        // posture is `[crypto] posture`'s, applied by the own-identity path.
        posture: CryptoPosture::Classical,
    };
    let params = WebvhCreateParameters::read(raw.get("methodParameters"))?;
    check_level_floor(&template.template, level)?;
    let requests = layout_requests(&template.template)?;
    refuse_unlisted_key_types(type_uri, &requests)?;

    let now = crate::clock::now_secs();
    let response = preview(
        deps,
        plans_ks,
        &auth,
        &request,
        &ctx,
        level,
        &template,
        &requests,
        &params,
        now,
        applied.alias,
    )
    .await?;
    let preview_id = response["preview"]["previewId"]
        .as_str()
        .ok_or_else(|| AppError::Internal("the creation preview names no plan".into()))?
        .to_string();

    let plans = PlanStore::new(plans_ks);
    let digest = digest(&request)?;
    let claimed = plans
        .claim(
            &preview_id,
            &ApplyRequest {
                type_uri,
                caller: &auth.did,
                request_digest: &digest,
                current_version_id: None,
            },
            now,
        )
        .await
        .map_err(|e| match e {
            ClaimError::Refused(r) => apply_refusal(r),
            ClaimError::Store(e) => e.into(),
        })?;
    let prepared: Prepared = match claimed.plan().prepared.clone().map(serde_json::from_value) {
        Some(Ok(p)) => p,
        _ => {
            plans.release(claimed).await?;
            return Err(AppError::Internal("the creation plan holds no entry".into()).into());
        }
    };

    // Strict from the first boot (#3342): the marker before anything is
    // committed, so no state of this store reads the own document leniently.
    webvh_store::mark_own_raised(deps.webvh_ks, &prepared.did, &preview_id).await?;

    // Self-published: setup writes the log; the running VTA serves it. From
    // the marker on, a failure leaves this store with a half-made identity
    // (and no configuration, which setup writes only after this returns): it
    // never boots, and the way out is a fresh store.
    let finish = async {
        commit(deps, plans_ks, &auth, claimed, &prepared, level).await?;
        super::record_scid_identity(deps.webvh_ks, &prepared.did, applied).await?;
        let identity = super::presented_identity(&prepared.did, applied);
        let context_did = identity.context_did();
        ctx.did = Some(context_did.clone());
        ctx.updated_at = std::time::SystemTime::now();
        crate::contexts::store_context(deps.contexts_ks, &ctx).await?;
        Ok::<_, KeyRoleCreateError>(context_did)
    };
    let context_did = finish.await.map_err(|e| {
        KeyRoleCreateError::App(AppError::Internal(format!(
            "minting the VTA's level-2 identity failed after it began writing ({e}); this data \
             directory now holds an unfinished identity and will not boot. Re-run setup with \
             `data_dir_exists = \"delete\"` to start from a fresh store"
        )))
    })?;
    Ok(OwnKeyRoleCreated {
        did: context_did,
        webvh_did: prepared.did.clone(),
        log_entry: prepared.log_entry.clone(),
        preview_id,
    })
}

// ---------------------------------------------------------------------------
// An integration's level-2 identity, minted by provision-integration from a
// key-role template (services at level 2, slice 2; VTI-KEY-180, VTI-VTA-033).
// ---------------------------------------------------------------------------

/// Where and from what [`create_provisioned_identity`] mints an integration's
/// key-role `did:webvh`: what a provisioning request's template variables
/// said, as the `vta/dids/create` request a network caller would have sent.
#[derive(Debug, Clone)]
pub(crate) struct ProvisionedKeyRoleRequest {
    /// The context the integration lives in.
    pub context_id: String,
    /// The key-role template (`schemaVersion` 3), looked up context first,
    /// then global, then built-in.
    pub template: String,
    /// The caller's template variables, without the transport metadata that
    /// says where the log is published rather than what the document says
    /// (`WEBVH_PATH`, `WEBVH_DOMAIN`, `DID_METHOD`, `SCID_ALSO_KNOWN_AS` and
    /// `WEBVH_SERVER`; the caller takes them out). Checked against the
    /// template's declaration and rendered by the same code a creation
    /// renders with.
    pub template_vars: serde_json::Map<String, Value>,
    /// A registered hosting service publishes the log (`WEBVH_SERVER`).
    pub server_id: Option<String>,
    /// The holder publishes the log at this URL itself (serverless).
    pub url: Option<String>,
    /// The hosting service's tenant domain (`WEBVH_DOMAIN`).
    pub domain: Option<String>,
    /// The hosting service's path label (`WEBVH_PATH`).
    pub path: Option<String>,
    /// The provisioning request's id: its nonce, as the holder signed it
    /// (lowercase hex). A resubmission of the same signed request carries the
    /// same id and resumes the creation it started rather than minting a
    /// second identity (R2.1).
    pub request_id: String,
}

/// What [`create_provisioned_identity`] minted.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProvisionedKeyRoleIdentity {
    /// The integration's `did:webvh` DID.
    pub did: String,
    /// Its published document (`keyRoles`, `keyAssurance`, the role keys'
    /// verification methods).
    pub document: Value,
    /// Its first log entry, the integration's `did.jsonl`.
    pub log_entry: String,
    /// Its level, as its document declares it.
    #[serde(with = "level_number")]
    pub level: KeyAssuranceLevel,
    /// The keys a provisioning bundle may carry (VTI-VTA-033), each as its
    /// role and its record id (`<did>#<fragment>`): the `operational` and
    /// `messaging` keys in force. Never an `attestation` or `update` key.
    pub deliverable: Vec<(IdentityKeyRole, String)>,
}

/// A key assurance level as its number (VTI-KEY-194), for the record below.
mod level_number {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};
    use vta_sdk::key_assurance::KeyAssuranceLevel;

    pub(super) fn serialize<S: Serializer>(l: &KeyAssuranceLevel, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(l.number())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<KeyAssuranceLevel, D::Error> {
        let n = u8::deserialize(d)?;
        KeyAssuranceLevel::from_number(n.into())
            .ok_or_else(|| D::Error::custom(format!("key assurance level {n}")))
    }
}

/// `provision:<holder>\0<request id>` in `dids_plans`: the creation a
/// provisioning request started — its plan's `previewId`, the identity that
/// plan creates and the digest of the creation request — so a resubmission of
/// the same request resumes it (R2.1). Written after the preview and before
/// the claim. Once the bundle is sealed it is kept as the request's answer
/// ([`record_sealed_provision`]): the armored bundle, already ciphertext to
/// the holder's recipient key, returned as it is to a resubmission of the same
/// request whose response was lost, until it expires and the sweep drops it
/// ([`sweep_sealed_provisions`]). Public data and ciphertext only: the DID,
/// its document and log entry, key ids and the sealed bundle.
const PROVISION_PREFIX: &str = "provision:";

fn provision_key(holder: &str, request_id: &str) -> String {
    format!("{PROVISION_PREFIX}{holder}\0{request_id}")
}

/// Serialises the preview, record and claim of a provisioning's creation
/// (`create_provisioned_identity`), so racing copies of one request never
/// supersede each other's plan. Keyed, as [`super::concurrency::DID_UPDATE_LOCKS`]
/// is per identity, by [`provision_lock_key`]: the preview may wait on a
/// hosting service (`request_uri`, up to the transport's timeout), and one
/// slow host must not stall every other holder's provisioning (#3388 review,
/// S1).
static PROVISION_CREATION_LOCKS: std::sync::LazyLock<super::concurrency::DidUpdateLocks> =
    std::sync::LazyLock::new(Default::default);

/// The key of [`PROVISION_CREATION_LOCKS`]: the holder and the context it
/// provisions into. That is the scope a creation's plan supersedes within
/// (`PlanStore`'s open index: `create:<context>` and the caller, who is the
/// holder here), so it covers every copy of one request (same holder, same
/// context) and, as the single lock did, two requests of one holder in one
/// context, whose previews would otherwise supersede each other's plan.
/// Copies of one request id naming different contexts take different locks;
/// the record's compare-and-set settles those (one records, the other is
/// refused).
pub(crate) fn provision_lock_key(holder: &str, context_id: &str) -> String {
    format!("{holder}\0{context_id}")
}

/// `rollover:<holder>\0<request id>` in `dids_plans`: the admin rollover a
/// key-role provisioning still owes once its answer is recorded — the
/// holder's bootstrap entry claimed onto its successor, or its retirement — written in the
/// same batch as the answer, removed once done
/// (`operations::provision_integration::rollover`; #3387 review, S1, L1).
/// Opaque here.
pub(crate) const ROLLOVER_PREFIX: &str = "rollover:";

pub(crate) fn rollover_key(holder: &str, request_id: &str) -> String {
    format!("{ROLLOVER_PREFIX}{holder}\0{request_id}")
}

/// What `provision:` holds.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProvisionRecord {
    preview_id: String,
    identity: ProvisionedKeyRoleIdentity,
    /// The digest of the creation request the provisioning built (context,
    /// template, variables, method parameters; CONVENTIONS §6.1 item 2). A
    /// resubmission under the same request id that digests differently is
    /// another creation, refused on every branch — a committed identity
    /// included, whose plan (and its digest) is gone (#3378 re-review, L-C).
    /// Absent only from a record written before it was kept: such a record is
    /// judged by its plan's digest while the plan exists, and refused once it
    /// does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_digest: Option<String>,
    /// The request's answer, once its bundle is sealed (#3378 re-review, L-A,
    /// L-B): from then the record is a tombstone no submission mints past.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sealed: Option<SealedProvision>,
}

/// A provisioning request's answer, kept after its bundle is sealed so a
/// resubmission of the same request whose response was lost gets the same
/// bundle (never one sealed again, to any key), until `expires_at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct SealedProvision {
    /// Unix seconds after which the answer is no longer given, and the sweep
    /// drops the record.
    pub expires_at: i64,
    /// The answer as provision-integration recorded it: the armored bundle,
    /// its digest and the summary, with what the request it answers was.
    /// Opaque here.
    pub answer: Value,
}

/// What [`create_provisioned_identity`] came to.
#[derive(Debug, Clone)]
pub(crate) enum ProvisionedOutcome {
    /// The identity, minted now or by an earlier submission of the request,
    /// whose bundle is still owed.
    Identity(Box<ProvisionedKeyRoleIdentity>),
    /// The request was answered already: its bundle is sealed and recorded
    /// ([`sealed_provision`]). Nothing was minted.
    Sealed,
}

/// A `provision:` record, if one was read, from its bytes.
fn read_provision_record(raw: Option<&[u8]>) -> Result<Option<ProvisionRecord>, AppError> {
    raw.map(serde_json::from_slice)
        .transpose()
        .map_err(|e| AppError::Internal(format!("the provisioning's creation record: {e}")))
}

/// The refusal of a provisioning request id reused for another request.
pub(crate) const DIFFERENT_PROVISIONING: &str = "this provisioning request's id was first used for a \
     different request (another context, template, variables or recipient key); sign a new \
     request";

/// What became of the creation a provisioning request recorded.
enum Recorded {
    /// Its plan is gone and its DID is committed: the identity exists, and
    /// only the bundle is owed.
    Committed,
    /// Its plan is claimed again, by this request, to be published and
    /// committed.
    Claimed(Box<ClaimedPlan>),
    /// Its plan lapsed or was set aside unpublished (never claimed, or handed
    /// back after a publish failed): nothing exists, and the request mints
    /// afresh.
    Dead,
}

/// Mint an integration's `did:webvh` at key assurance level 2 from a key-role
/// template, for provision-integration (`provision/integration/*`): the same
/// creation `vta/dids/create/1.4` performs — the same context, `KeyMint`,
/// eligibility (`vta_key_roles::require_eligible`), `methodParameters`,
/// level, template, level-floor and layout checks, the layout minted fresh
/// through key custody, the document rendered from the layout and the role
/// registry with `keyAssurance`, the first entry signed by the new `update`
/// key committing its successor, published first and only then committed
/// (R2.1) — in one call.
///
/// **No step-up beyond the provisioning itself, for the holder's own grant
/// only (decision D5, 2026-12-16).** VTI-KEY-180 makes a step-up bound to a
/// preview a SHOULD, not a MUST, before creating a level-2 identity. When the
/// caller **is the holder** named in the signed provisioning request — the
/// holder's ephemeral `did:key`, which acts only because the operator granted
/// it the context, out of band, for this provisioning — that grant counts as
/// the step-up: a second, in-band one would be approved by the same operator
/// for the same act, and the bundle reaches the holder only against a digest
/// carried out of band too (VTI-VTA-031). A standing context admin relaying a
/// request another key signed is not that grant, and is refused before
/// anything is minted ([`ProvisioningGrant::for_holder`]); it creates a
/// level-2 identity through `vta/dids/create`, which holds for the step-up.
/// The plan is still computed, held and applied exactly as a creation's, so
/// the identity published is the one previewed and nothing else; only the
/// hold for the plan-bound step-up is skipped. The [`ProvisioningGrant`]
/// parameter keeps that skip to provisioning: only
/// `operations::provision_integration` can make one, and only for the holder.
///
/// **Resumable (R2.1).** The creation is recorded against the request's id
/// ([`ProvisionedKeyRoleRequest::request_id`]) before its plan is claimed. A
/// resubmission of the same request finds it: a plan still claimed is
/// resumed once [`APPLY_LEASE_SECS`] have passed (the same entry published
/// again, then committed), a plan never claimed or handed back is claimed, a
/// committed identity is returned as it was created, and only a plan that
/// lapsed unpublished is minted afresh. One request never creates two
/// identities. The record holds the request's digest, and a different request
/// under the same id is refused `previewStale` on every branch, a committed
/// identity's included; once the answer is sealed and recorded
/// ([`record_sealed_provision`]) this returns [`ProvisionedOutcome::Sealed`],
/// and the caller answers with that recorded bundle. A request never sent
/// again is settled by the reconciler (`key_role_reconcile::reconcile_creation`).
///
/// A level-3 template is refused (no level-3 key is mintable here), as a
/// creation refuses it. The `did:scid` presentation is refused for now, as a
/// network creation refuses `presentAs: scid`.
///
/// [`ProvisioningGrant`]: crate::operations::provision_integration::ProvisioningGrant
/// [`ProvisioningGrant::for_holder`]: crate::operations::provision_integration::ProvisioningGrant::for_holder
#[allow(deprecated)] // reads a version superseded by its vta/dids/_shared/0.5 successor, still served
pub(crate) async fn create_provisioned_identity(
    deps: &CreateDidWebvhDeps<'_>,
    plans_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    grant: &crate::operations::provision_integration::ProvisioningGrant,
    req: ProvisionedKeyRoleRequest,
) -> Result<ProvisionedOutcome, KeyRoleCreateError> {
    // The grant is the holder's own (D5); one made for another caller is a
    // bug, refused rather than honoured.
    if grant.holder() != auth.did {
        return Err(AppError::Internal(
            "a provisioning grant presented by a caller other than its holder".into(),
        )
        .into());
    }
    // The level the template states, else 2 (the only level a key-role
    // identity is created at here; a 3 is refused by `requested_level`).
    let template_record = match super::resolve_template_for_render(
        deps.did_templates_ks,
        &req.template,
        Some(&req.context_id),
    )
    .await
    {
        Ok(r) => r,
        Err(AppError::NotFound(m)) => return Err(refused(TEMPLATE_NOT_FOUND, m)),
        Err(e) => return Err(e.into()),
    };
    let asked_level = template_record
        .template
        .defaults
        .get("keyAssurance")
        .and_then(|k| k.get("level"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(KeyAssuranceLevel::RoleSeparated.number()));

    let mut method_parameters = serde_json::Map::new();
    for (k, v) in [
        ("serverId", &req.server_id),
        ("url", &req.url),
        ("domain", &req.domain),
        ("path", &req.path),
    ] {
        if let Some(v) = v {
            method_parameters.insert(k.into(), json!(v));
        }
    }
    // As a level-1 provisioning asks; a template saying `portable: false`
    // still binds.
    method_parameters.insert("portable".into(), json!(true));

    let type_uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_CREATE_1_4;
    let mut raw = json!({
        "contextId": req.context_id,
        "method": "webvh",
        "template": req.template,
        "templateContext": req.context_id,
        "assuranceLevel": asked_level,
        "methodParameters": Value::Object(method_parameters),
    });
    if !req.template_vars.is_empty() {
        raw["templateVars"] = Value::Object(req.template_vars.clone());
    }
    let payload: spec::Payload = serde_json::from_value(raw.clone())
        .map_err(|e| AppError::Validation(format!("the integration's creation: {e}")))?;
    let request = Request {
        raw: raw.clone(),
        payload,
        type_uri: type_uri.to_string(),
        // The template's layout decides the keys, as for the VTA's own
        // identity: an ML-KEM-1024 `messaging` key is minted when the
        // template lists one.
        posture: CryptoPosture::Classical,
    };

    // The checks of `create_key_role_identity`, in its order.
    let context_id = request.payload.context_id.as_str();
    let ctx = crate::contexts::get_context(deps.contexts_ks, context_id).await?;
    let Some(ctx) = ctx.filter(|_| auth.has_context_access(context_id)) else {
        return Err(refused(
            NOT_FOUND,
            format!("context `{context_id}` does not exist or the caller cannot reach it"),
        ));
    };
    ensure_may_mint(deps.acl_ks, auth).await?;
    let level = requested_level(&request)?;
    let profile = vta_key_roles::require_eligible(request.payload.method.as_str())?;
    let params = request
        .payload
        .method_parameters
        .as_ref()
        .map(|m| Value::Object(m.clone()));
    profile.validate_create_parameters(params.as_ref())?;
    let params = WebvhCreateParameters::read(params.as_ref())?;
    let template = resolve_key_role_template(deps, &request).await?;
    check_level_floor(&template.template, level)?;
    let requests = layout_requests(&template.template)?;
    refuse_unlisted_key_types(type_uri, &requests)?;

    let now = crate::clock::now_secs();
    let plans = PlanStore::new(plans_ks);
    let digest = digest(&request)?;
    let apply_request = ApplyRequest {
        type_uri,
        caller: &auth.did,
        request_digest: &digest,
        current_version_id: None,
    };

    // Copies of one request racing would each preview, and a later preview
    // supersedes the earlier one (CONVENTIONS §6.1): the copy whose record
    // won would then claim a superseded plan and both be refused. Reading
    // the record, previewing, recording and claiming are serialised per
    // holder and context (the scope a preview supersedes within), so a
    // second copy reads the first one's record and resumes it, and nobody
    // else waits on this holder's host. Held only to the claim: the publish
    // runs outside it.
    let creation_guard = PROVISION_CREATION_LOCKS
        .acquire(&provision_lock_key(&auth.did, context_id))
        .await;
    // What an earlier submission of this request recorded, if anything.
    let key = provision_key(&auth.did, &req.request_id);
    let held = plans_ks.get_raw(key.clone()).await?;
    let record = read_provision_record(held.as_deref())?;
    if let Some(r) = &record {
        // Answered already — a copy of the request sealed while this one was
        // on its way (#3378 re-review, L-B): nothing is minted past a sealed
        // record.
        if r.sealed.is_some() {
            return Ok(ProvisionedOutcome::Sealed);
        }
        // Another creation under this request id: refused on every branch,
        // before anything is claimed or returned (L-C). A record without a
        // digest is judged by its plan's, and refused once the plan is gone
        // (`resume_recorded`).
        if r.request_digest.as_deref().is_some_and(|d| d != digest) {
            return Err(refused(PREVIEW_STALE, DIFFERENT_PROVISIONING));
        }
    }
    let resumed = match &record {
        Some(r) => Some(resume_recorded(deps, &plans, r, &apply_request, now).await?),
        None => None,
    };

    let (claimed, identity) = match (resumed, record) {
        (Some(Recorded::Committed), Some(r)) => {
            tracing::info!(
                did = %r.identity.did,
                preview_id = %r.preview_id,
                "provisioning resubmitted after its identity was committed; sealing it"
            );
            return Ok(ProvisionedOutcome::Identity(Box::new(r.identity)));
        }
        (Some(Recorded::Claimed(claimed)), Some(r)) => {
            let claimed = *claimed;
            tracing::info!(
                did = %r.identity.did,
                preview_id = %r.preview_id,
                "provisioning resubmitted; resuming its creation"
            );
            (claimed, r.identity)
        }
        // Nothing recorded, or nothing left of what was: preview, record,
        // then claim.
        _ => {
            let response = preview(
                deps, plans_ks, auth, &request, &ctx, level, &template, &requests, &params, now,
                false,
            )
            .await?;
            let preview_id = response["preview"]["previewId"]
                .as_str()
                .ok_or_else(|| AppError::Internal("the creation preview names no plan".into()))?
                .to_string();
            let plan = plans
                .get(&preview_id)
                .await?
                .ok_or_else(|| AppError::Internal("the creation plan is gone".into()))?;
            let identity = identity_of(&plan, level)?;

            // Recorded before the claim, so a process dying from here on
            // leaves the request something to resume. Over exactly the row
            // read above: of two submissions racing, one records.
            let mut batch = Batch::new();
            match &held {
                Some(raw) => batch.require_unchanged(key.clone(), raw.clone()),
                None => batch.require_absent(key.clone()),
            };
            batch.insert(
                key.clone(),
                &ProvisionRecord {
                    preview_id: preview_id.clone(),
                    identity: identity.clone(),
                    request_digest: Some(digest.clone()),
                    sealed: None,
                },
            )?;
            if !plans_ks.apply_batch(batch).await?.is_applied() {
                return Err(AppError::Conflict(
                    "this provisioning request is being processed by another submission; send \
                     it again shortly"
                        .into(),
                )
                .into());
            }
            #[cfg(test)]
            crash::at(crash::Stage::Recorded)?;

            // D5: claimed without the plan-bound step-up (see above).
            let claimed = plans
                .claim(&preview_id, &apply_request, now)
                .await
                .map_err(|e| match e {
                    ClaimError::Refused(r) => apply_refusal(r),
                    ClaimError::Store(e) => e.into(),
                })?;
            (claimed, identity)
        }
    };
    drop(creation_guard);
    #[cfg(test)]
    crash::at(crash::Stage::Claimed)?;

    let prepared: Prepared = match claimed.plan().prepared.clone().map(serde_json::from_value) {
        Some(Ok(p)) => p,
        _ => {
            plans.release(claimed).await?;
            return Err(AppError::Internal("the creation plan holds no entry".into()).into());
        }
    };

    // The preview may have waited for the host.
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        plans.release(claimed).await?;
        return Err(e.into());
    }

    // R2.1: the remote effect first. A failed publish leaves nothing
    // committed; the plan goes back, for a resubmission to claim. If it
    // lapses, its pending keys go only once its host is read serving nothing
    // at its slot (the attempt is counted; #3387 review, L2). A resumed plan
    // publishes the same entry again, never a second identity.
    if let Err(e) = publish_counted(deps, &plans, &claimed, &prepared).await {
        plans.release(claimed).await?;
        return Err(e.into());
    }
    #[cfg(test)]
    crash::at(crash::Stage::Published)?;
    // Dying in here leaves the plan claimed (it is completed last, with the
    // keys activated), for a resubmission to resume and commit again.
    commit(deps, plans_ks, auth, claimed, &prepared, level).await?;
    #[cfg(test)]
    crash::at(crash::Stage::Committed)?;
    Ok(ProvisionedOutcome::Identity(Box::new(identity)))
}

/// Settle the creation an earlier submission of the same request recorded
/// (R2.1), without minting anything.
async fn resume_recorded(
    deps: &CreateDidWebvhDeps<'_>,
    plans: &PlanStore<'_>,
    record: &ProvisionRecord,
    apply_request: &ApplyRequest<'_>,
    now: i64,
) -> Result<Recorded, KeyRoleCreateError> {
    let refusal = |e: ClaimError| -> KeyRoleCreateError {
        match e {
            ClaimError::Refused(ApplyRefusal::Stale(StaleReason::Applied)) => {
                AppError::Conflict(format!(
                    "this provisioning request's identity {} is being created; send the same \
                     request again in {APPLY_LEASE_SECS} seconds to resume it",
                    record.identity.did
                ))
                .into()
            }
            ClaimError::Refused(ApplyRefusal::Stale(StaleReason::DifferentRequest)) => {
                refused(PREVIEW_STALE, DIFFERENT_PROVISIONING)
            }
            ClaimError::Refused(r) => apply_refusal(r),
            ClaimError::Store(e) => e.into(),
        }
    };
    let Some(plan) = plans.get(&record.preview_id).await? else {
        // The plan's digest went with it: a record that kept none cannot say
        // this is the request that created the identity (L-C).
        if record.request_digest.is_none() {
            return Err(refused(PREVIEW_STALE, DIFFERENT_PROVISIONING));
        }
        // Completed (committed) or reaped (lapsed unpublished): the DID
        // record says which.
        return Ok(
            match webvh_store::get_did(deps.webvh_ks, &record.identity.did).await? {
                Some(_) => Recorded::Committed,
                None => Recorded::Dead,
            },
        );
    };
    match plan.state {
        // Never claimed, or handed back after a failed publish: nothing was
        // published, and the plan is still good.
        PlanState::Pending if !plan.is_expired(now) => plans
            .claim(&record.preview_id, apply_request, now)
            .await
            .map(|c| Recorded::Claimed(Box::new(c)))
            .map_err(refusal),
        // Claimed by a submission that stopped — or is still running, which
        // the lease tells apart. Its entry may be published: resumed, never
        // re-minted.
        PlanState::Applying { .. } => plans
            .resume(&record.preview_id, apply_request, now, APPLY_LEASE_SECS)
            .await
            .map(|c| Recorded::Claimed(Box::new(c)))
            .map_err(refusal),
        // Lapsed or set aside before it was claimed again: unpublished, and
        // the sweep destroys its keys.
        _ => Ok(Recorded::Dead),
    }
}

/// The identity a creation plan publishes, and the keys of it a bundle may
/// carry, read off the plan as previewed.
fn identity_of(
    plan: &Plan,
    level: KeyAssuranceLevel,
) -> Result<ProvisionedKeyRoleIdentity, KeyRoleCreateError> {
    let prepared: Prepared = plan
        .prepared
        .clone()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| AppError::Internal(format!("the creation plan's entry: {e}")))?
        .ok_or_else(|| AppError::Internal("the creation plan holds no entry".into()))?;
    let mut deliverable = Vec::new();
    for key in plan
        .pending_keys
        .iter()
        .filter(|k| k.slot == KeySlot::Current)
    {
        let role: IdentityKeyRole =
            convert(&key.role).map_err(|e| AppError::Internal(e.to_string()))?;
        // VTI-VTA-033: only these two. The attestation keys stay with the VTA
        // (VTI-KEY-110, VTI-KEY-111), and so does the update key (VTI-KEY-113).
        if matches!(
            role,
            IdentityKeyRole::Operational | IdentityKeyRole::Messaging
        ) {
            let fragment = key
                .fragment()
                .map_err(|e| AppError::Internal(format!("a role key's fragment: {e}")))?;
            deliverable.push((role, format!("{}#{fragment}", prepared.did)));
        }
    }
    Ok(ProvisionedKeyRoleIdentity {
        did: prepared.did.clone(),
        document: prepared.response["preview"]["document"].clone(),
        log_entry: prepared.log_entry.clone(),
        level,
        deliverable,
    })
}

/// The answer recorded for `holder`'s request `request_id` once its bundle is
/// sealed ([`record_sealed_provision`]); `None` while it is not, or when no
/// creation was recorded for it.
pub(crate) async fn sealed_provision(
    plans_ks: &KeyspaceHandle,
    holder: &str,
    request_id: &str,
) -> Result<Option<SealedProvision>, AppError> {
    let raw = plans_ks.get_raw(provision_key(holder, request_id)).await?;
    Ok(read_provision_record(raw.as_deref())?.and_then(|r| r.sealed))
}

/// What [`record_sealed_provision`] did.
#[derive(Debug)]
pub(crate) enum RecordedSeal {
    /// The answer is recorded: this submission's bundle is the request's.
    Recorded,
    /// Another submission of the request recorded its answer first: that one
    /// is the request's, and this submission's bundle is discarded unsent.
    AlreadySealed(SealedProvision),
}

/// Record `sealed` as the answer to `holder`'s request `request_id`, over the
/// creation record as read, by compare-and-set: of two submissions of the
/// same request that both sealed, one records its answer and the other is
/// handed it (#3378 re-review, L-B). Written **before** the request's nonce
/// is spent, so a process dying between the two leaves an answer the next
/// submission returns, never a spent request with no bundle (L-A, R2.1).
///
/// `rollover`, when the request rolls its admin over, is the rollover still
/// owed (`ROLLOVER_PREFIX`), written in the same batch: an answer is never
/// recorded without it, so a process dying before the claim or the
/// retirement leaves it for a resubmission or the reconciler (#3387 review,
/// S1, L1).
pub(crate) async fn record_sealed_provision(
    plans_ks: &KeyspaceHandle,
    holder: &str,
    request_id: &str,
    sealed: SealedProvision,
    rollover: Option<&Value>,
) -> Result<RecordedSeal, AppError> {
    let key = provision_key(holder, request_id);
    for _ in 0..4 {
        let Some(raw) = plans_ks.get_raw(key.clone()).await? else {
            return Err(AppError::Internal(format!(
                "the provisioning request {request_id} has no creation record to answer"
            )));
        };
        let mut record: ProvisionRecord = serde_json::from_slice(&raw)
            .map_err(|e| AppError::Internal(format!("the provisioning's creation record: {e}")))?;
        if let Some(first) = record.sealed {
            return Ok(RecordedSeal::AlreadySealed(first));
        }
        record.sealed = Some(sealed.clone());
        let mut batch = Batch::new();
        batch.require_unchanged(key.clone(), raw);
        batch.insert(key.clone(), &record)?;
        if let Some(rollover) = rollover {
            batch.insert(rollover_key(holder, request_id), rollover)?;
        }
        if plans_ks.apply_batch(batch).await?.is_applied() {
            return Ok(RecordedSeal::Recorded);
        }
    }
    Err(AppError::Conflict(
        "this provisioning request is being answered by another submission; send it again \
         shortly"
            .into(),
    ))
}

/// Drop every recorded provisioning answer that expired by `now`, each by
/// compare-and-set over the row as read. Records of creations not yet sealed
/// are left: they are what a resubmission resumes. Returns how many went.
///
/// The request's nonce is spent **before** its row goes (#3387 review, L3):
/// a process that died between recording the answer and spending the nonce
/// leaves it unspent, and a row dropped then would let a later submission of
/// the same, still valid, request mint a second identity. A row whose nonce
/// cannot be read from its request id, or not be recorded spent, is kept.
pub(crate) async fn sweep_sealed_provisions(
    plans_ks: &KeyspaceHandle,
    sealed_nonces_ks: &KeyspaceHandle,
    now: i64,
) -> Result<usize, AppError> {
    use vta_sdk::sealed_transfer::{NonceStore, SealedTransferError};
    let nonces =
        vta_support::sealed_nonce_store::PersistentNonceStore::new(sealed_nonces_ks.clone());
    let mut dropped = 0;
    for (key, raw) in plans_ks.prefix_iter_raw(PROVISION_PREFIX).await? {
        let Ok(Some(record)) = read_provision_record(Some(&raw)) else {
            continue;
        };
        if !record.sealed.is_some_and(|s| s.expires_at <= now) {
            continue;
        }
        let Some(nonce) = request_nonce(&key) else {
            tracing::warn!(
                "an expired provisioning answer names no nonce this build can read; it is kept"
            );
            continue;
        };
        match nonces.check_and_record(&nonce).await {
            Ok(()) | Err(SealedTransferError::NonceReplay) => {}
            Err(e) => {
                tracing::warn!(error = %e, "an expired provisioning answer's nonce could not be \
                     recorded spent; it is kept");
                continue;
            }
        }
        let mut batch = Batch::new();
        batch.require_unchanged(key.clone(), raw);
        batch.remove(key);
        if plans_ks.apply_batch(batch).await?.is_applied() {
            dropped += 1;
        }
    }
    Ok(dropped)
}

/// The nonce a `provision:` row's request id names: the request id is the
/// nonce in lowercase hex.
fn request_nonce(key: &[u8]) -> Option<[u8; 16]> {
    let key = std::str::from_utf8(key).ok()?;
    let (_, request_id) = key.strip_prefix(PROVISION_PREFIX)?.rsplit_once('\0')?;
    if request_id.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(request_id.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Drop the record of the creation `holder`'s request `request_id` started,
/// when its nonce is spent and no answer is recorded for it: no resubmission
/// of it can be answered, and none is resumed.
pub(crate) async fn forget_provisioned_identity(
    plans_ks: &KeyspaceHandle,
    holder: &str,
    request_id: &str,
) -> Result<(), AppError> {
    plans_ks.remove(provision_key(holder, request_id)).await
}

/// Hold the creation lock of `holder`'s provisionings into `context_id`, as a
/// preview waiting on a slow host holds it (#3388 review, S1).
#[cfg(test)]
pub(crate) async fn hold_provision_lock(
    holder: &str,
    context_id: &str,
) -> tokio::sync::OwnedMutexGuard<()> {
    PROVISION_CREATION_LOCKS
        .acquire(&provision_lock_key(holder, context_id))
        .await
}

/// Fault injection for the resume tests: `create_provisioned_identity` stops
/// at a stage as a process dying there would, leaving the store as it is.
#[cfg(test)]
pub(crate) mod crash {
    /// Where a provisioning stops.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Stage {
        /// After the `provision:` record is written, before the claim.
        Recorded,
        /// After the claim, before the publish.
        Claimed,
        /// After the publish, before the commit.
        Published,
        /// After the commit, before the bundle.
        Committed,
        /// After the bundle is sealed, before it is recorded as the request's
        /// answer (`provision_integration`).
        Sealed,
        /// After the sealed bundle is recorded as the request's answer,
        /// before its nonce is spent (`provision_integration`).
        AnswerRecorded,
    }

    tokio::task_local! {
        /// The stage the current provisioning stops at.
        pub(crate) static AT: Stage;
    }

    pub(crate) fn at(stage: Stage) -> Result<(), crate::error::AppError> {
        if AT.try_with(|s| *s == stage).unwrap_or(false) {
            return Err(crate::error::AppError::Internal(format!(
                "injected crash at {stage:?}"
            )));
        }
        Ok(())
    }
}
