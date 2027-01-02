//! `vta/dids/keys/add/1.1`, `1.2` and `1.3` under the did:webvh profile
//! (key-roles plan, step 8c; `vta/dids/keys/add/1.3`, *Conformance*; CONVENTIONS §2,
//! §6, §7, §12, §14).
//!
//! A key joins the `attestation`, `operational` or `messaging` role of a
//! key-role identity — an ML-DSA attestation key beside an Ed25519 one, a
//! second operational key — by one log entry, appended through
//! [`super::key_role_append`], which also moves the update authority to its
//! committed successor and commits a fresh one (`updateKeyRotates: true`).
//! Two requests bound by a preview plan, as every change is:
//!
//! 1. **The preview** (no `previewId`, or `dryRun`): the identity is found
//!    and checked — reachable (`vta/dids:notFound` alike for one this VTA does
//!    not hold), a role this task adds to (`vta/dids:notApplicableToRole` for
//!    `update` and `authenticator`), the caller's cell of CONVENTIONS §7
//!    (context `admin` for `operational` and `messaging`, `super-admin` for
//!    `attestation`), an eligible method, a key-role identity
//!    (`vta/dids:notKeyRoleIdentity`) at level 2, at `expectedVersionId`
//!    (`vta/dids:versionConflict`), nothing else in flight
//!    (`vta/dids:rotationInProgress`). The key is **minted** then, pending in
//!    the plan, beside the update successor — through `mint_pending` and
//!    `key_custody::mint_role_key`, by the role's origin at level 2 (derived),
//!    an algorithm CONVENTIONS §2.2 admits for the role or
//!    `vta/dids:unsupportedKeyType` (VTI-KEY-184: never substituted) — and the
//!    document is **re-rendered** with it ([`vta_key_roles::add::add_key`]), so
//!    the approval binds the exact public key and the exact document. Nothing
//!    is signed.
//! 2. **The apply** (the same request with the `previewId`), held for the
//!    plan-bound step-up (§6.5: MUST for `attestation`, SHOULD — taken — for
//!    the others): the plan is claimed and the entry built from the plan's own
//!    document is signed, published and committed; the added key's key record
//!    (`KeyPurpose::DidVerificationMethod`) and custodian record are written
//!    with the successor's when the plan is spent (`activate_and_complete`).
//!
//! **A holder outside this VTA** (VTI-KEY-228, VTI-KEY-233). A service that
//! holds the identity's keys does not have the added one, and senders and
//! verifiers use it from the entry on. So an `operational` or `messaging` key
//! is refused on such an identity (`vta/dids:heldElsewhere`, as the conflict:
//! no version of this task declares it) unless the request acknowledges it
//! ([`refuse_held_elsewhere`]).
//!
//! The preview names every change the entry makes (VTI-KEY-180): `addKey`,
//! and the update authority's `rotateUpdateKey` and `commitUpdateKey`.
//!
//! **Versions.** 1.2 speaks `vta/dids/_shared/0.3`, whose `KeyType` has
//! `mldsa87`; 1.1 speaks 0.2, which has not, so a 1.1 request for one is
//! `vta/dids:unsupportedKeyType` — refused, never answered with a type its
//! response cannot name. 1.3 is 1.2 declaring the two family codes this task
//! reaches, `methodNotEligible` and `assuranceLevelMismatch`; a 1.1 or 1.2
//! caller is sent the code its version declares for the same refusal
//! ([`as_declared`]). The quorum CONVENTIONS §6.5 recommends for an
//! `attestation` key (SHOULD, two) is the approvals floor of step 12.
//!
//! Every outcome is audited `did.keys.add` — applied, held, or refused with
//! its code (CONVENTIONS §12) — and a stored preview `did.keys.preview`.

use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::add::{AddKeyError, add_key, addable};
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::role_keys::{KeySlot, PendingKey, RoleKeyRefusal, RoleKeyRequest};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::holder_guard::{self, AcknowledgedBreak, Break, Family};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, read_head, refuse_in_flight,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::{MintError, bindings_for, mint_pending};
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::webvh_store;

/// The audit action of an addition (CONVENTIONS §12).
pub const DID_KEYS_ADD_ACTION: &str = "did.keys.add";

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";
const ASSURANCE_LEVEL_MISMATCH: &str = "vta/dids:assuranceLevelMismatch";

/// What an addition request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleAdd {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied, `outcome: "applied"`.
    Applied(Value),
}

/// What an addition request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleAddError {
    /// A `vta/dids` family code, as the requested version of
    /// `vta/dids/keys/add` sends it: one it declares. A code only 1.3
    /// declares (`methodNotEligible`, `assuranceLevelMismatch`) reaches a
    /// 1.1 or 1.2 caller as the code that version declares for the same
    /// refusal ([`as_declared`]).
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the caller reaches the context but not the cell,
    /// or the plan's step-up was declined.
    Denied(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl From<AppError> for KeyRoleAddError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeyRoleAddError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

/// A held-key refusal as the request's version takes it (`holder_guard`): no
/// version of this task declares the codes yet, so it is the conflict.
impl From<holder_guard::CheckError> for KeyRoleAddError {
    fn from(e: holder_guard::CheckError) -> Self {
        match e {
            holder_guard::CheckError::Refused(r) if r.declared => Self::Refused {
                code: r.code,
                message: r.message,
                details: Some(r.details),
            },
            e => Self::App(e.into()),
        }
    }
}

impl From<RoleKeyRefusal> for KeyRoleAddError {
    fn from(r: RoleKeyRefusal) -> Self {
        refused(r.code(), r.to_string())
    }
}

impl From<MintError> for KeyRoleAddError {
    fn from(e: MintError) -> Self {
        match e {
            MintError::Refused(r) => r.into(),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<AddKeyError> for KeyRoleAddError {
    fn from(e: AddKeyError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None => Self::App(AppError::Internal(e.to_string())),
        }
    }
}

impl From<vta_key_roles::RenderError> for KeyRoleAddError {
    fn from(e: vta_key_roles::RenderError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None => Self::App(AppError::Internal(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleAddError {
    KeyRoleAddError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

/// What a refusal to add a key to the VTA's own identity says, on the wire
/// and in the audit row (#3342 review, the `keys/add` follow-up).
pub(crate) const OWN_IDENTITY_ADD_REFUSAL: &str = "the VTA's own identity takes no key through \
     vta/dids/keys/add except an ML-KEM-1024 messaging key: the VTA signs and decrypts as itself \
     with the keys its document lists first in each role and holds no secret for a key added \
     beside them. Raise the identity with vta/dids/upgrade/1.3, or rotate its keys, instead \
     (VTI-KEY-122, VTI-KEY-125)";

/// Refuse a key added to the VTA's own DID, under any of its forms, unless it
/// is an ML-KEM-1024 key: that one the running VTA installs where the entry
/// applies (`pq_accept::install_added`). Any other is appended behind the
/// role's first key, which is the one the VTA signs with
/// (`NodeKeyIds::from_document`), and an X25519 one would be published with no
/// secret behind it. `taskFailed`, `conflict`, audited, for every caller, as
/// `keys/rotate` refuses the own identity.
async fn refuse_own_identity(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    log_did: &str,
) -> Result<(), KeyRoleAddError> {
    if request.key_type != KeyType::Mlkem1024
        && super::key_roles_rotate::is_own_identity(deps, request.did, log_did).await?
    {
        return Err(KeyRoleAddError::App(AppError::Conflict(
            OWN_IDENTITY_ADD_REFUSAL.into(),
        )));
    }
    Ok(())
}

/// Whether `request` is the apply of this caller's own plan, for this very
/// request, whose entry is already signed.
async fn resumes_signed_entry(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
) -> Result<bool, KeyRoleAddError> {
    let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) else {
        return Ok(false);
    };
    Ok(PlanStore::new(deps.plans_ks)
        .holds_signed_entry_of(preview_id, request.type_uri, &auth.did, &digest(request)?)
        .await?)
}

/// Refuse a key a service that holds the DID's keys would not have: it is
/// published before the holder can use it (VTI-KEY-228). The request's
/// acknowledgement overrides it. On this VTA's own mediator it does so only for
/// an ML-KEM-1024 key no sender uses yet, `document` not advertising the hybrid
/// profile. Never for the VTA's own identity, whose holder is this process.
async fn refuse_held_elsewhere(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    log_did: &str,
    document: &Value,
) -> Result<Option<AcknowledgedBreak>, KeyRoleAddError> {
    if !holder_guard::holder_may_hold(request.role)
        || super::key_roles_rotate::is_own_identity(deps, request.did, log_did).await?
    {
        return Ok(None);
    }
    let what = format!(
        "adding to it publishes a new {} key in `{}`",
        request.key_type, request.role
    );
    let safe = holder_guard::deliver_before_adding();
    let unused =
        request.key_type == KeyType::Mlkem1024 && !holder_guard::advertises_pq_hybrid(document);
    Ok(holder_guard::check(
        deps.guard_stores(),
        Family::Dids,
        &auth.did,
        request.did,
        log_did,
        request.type_uri,
        request.raw,
        match unused {
            true => Break::Listed { what, safe },
            false => Break::Planned { what, safe },
        },
    )
    .await?)
}

fn not_found(did: &str) -> KeyRoleAddError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

/// `vta/dids/keys/add/1.1`, `1.2` or `1.3` for `auth`. `raw` has already been read
/// against the task's schema.
pub async fn add_key_role_key(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleAdd, KeyRoleAddError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let outcome = add(deps, stores, auth, type_uri, did, raw)
        .await
        .map_err(|e| as_declared(type_uri, e));
    let role = raw.get("role").and_then(Value::as_str).unwrap_or("");
    let key_type = raw.get("keyType").and_then(Value::as_str).unwrap_or("");
    let (result, detail) = match &outcome {
        Ok(KeyRoleAdd::Applied(r)) => (
            "success",
            format!(
                "role={role} keyType={key_type} previewId={} newVersionId={} \
                 verificationMethod={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or(""),
                r["keys"][0]["verificationMethod"].as_str().unwrap_or(""),
            ),
        ),
        Ok(KeyRoleAdd::Previewed { held: true, .. } | KeyRoleAdd::AwaitingStepUp(_)) => (
            "pending",
            format!("role={role} keyType={key_type} held for the plan-bound step-up"),
        ),
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return outcome,
        Err(KeyRoleAddError::Refused { code, .. }) => (
            "denied",
            format!("role={role} keyType={key_type} code={code}"),
        ),
        Err(KeyRoleAddError::Denied(_)) => (
            "denied",
            format!("role={role} keyType={key_type} code=permissionDenied"),
        ),
        Err(KeyRoleAddError::App(e)) => ("failure", format!("role={role} error={e}")),
    };
    // A refused attestation change is the row an incident review reads first
    // (CONVENTIONS §12).
    if result == "denied" && role == "attestation" {
        tracing::warn!(
            security_alert = true,
            actor = %auth.did,
            did,
            detail = %detail,
            "an attestation key addition was refused"
        );
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_KEYS_ADD_ACTION,
        &auth.did,
        Some(did),
        result,
        Some(CHANNEL),
        None,
        Some(&detail),
    )
    .await;
    outcome
}

/// `e` as `type_uri`'s version declares it (CONVENTIONS §17: a task sends
/// only the family codes it declares).
///
/// 1.3 declares every code this operation reaches. 1.1 and 1.2 do not
/// declare two of them, and each has a declared code that states the same
/// refusal honestly:
///
/// - `methodNotEligible` (a held identity under a method with no key-role
///   profile, such as did:key) is `notKeyRoleIdentity`: such an identity was
///   not, and cannot be, created with key roles. `details.missing` belongs to
///   the undeclared code and is dropped.
/// - `assuranceLevelMismatch` (a level-3 identity: this VTA would derive the
///   key, a lower level) is `unsupportedKeyType`, which 1.1 and 1.2 declare
///   for a key that "cannot be minted for the role's custody" — exactly
///   this VTA's position at level 3, and the code `create` sends for a
///   level-3 request.
///
/// The audit row records the code sent.
fn as_declared(type_uri: &str, e: KeyRoleAddError) -> KeyRoleAddError {
    #[allow(deprecated)] // superseded, still served
    let older = type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_1
        || type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_2;
    match e {
        KeyRoleAddError::Refused { code, message, .. }
            if older && code == vta_key_roles::METHOD_NOT_ELIGIBLE =>
        {
            refused(vta_key_roles::NOT_KEY_ROLE_IDENTITY, message)
        }
        KeyRoleAddError::Refused { code, message, .. }
            if older && code == ASSURANCE_LEVEL_MISMATCH =>
        {
            refused(vta_key_roles::UNSUPPORTED_KEY_TYPE, message)
        }
        e => e,
    }
}

/// The request, read.
struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    role: IdentityKeyRole,
    key_type: KeyType,
    label: Option<String>,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
) -> Result<Request<'a>, KeyRoleAddError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let role: IdentityKeyRole = serde_json::from_value(raw["role"].clone())
        .map_err(|e| AppError::Validation(format!("role: {e}")))?;
    let key_type: KeyType = serde_json::from_value(raw["keyType"].clone())
        .map_err(|e| AppError::Validation(format!("keyType: {e}")))?;
    Ok(Request {
        raw,
        type_uri,
        did,
        role,
        key_type,
        label: s("label").map(str::to_string),
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
    })
}

/// `vta/dids/keys/add/1.1` speaks `vta/dids/_shared/0.2`, whose `KeyType` has
/// no `mldsa87`, and 1.1 – 1.3 speak no `_shared` with `mlkem1024`: neither
/// request nor response can name such a key.
fn refuse_unlisted_key_type(request: &Request<'_>) -> Result<(), KeyRoleAddError> {
    #[allow(deprecated)] // superseded by 1.2, still served
    let before_shared_0_3 = request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_1;
    let before_shared_0_4 = request.type_uri != vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ADD_1_4;
    if (before_shared_0_3 && request.key_type == KeyType::Mldsa87)
        || (before_shared_0_4 && request.key_type == KeyType::Mlkem1024)
    {
        return Err(RoleKeyRefusal::UnsupportedKeyType {
            role: request.role.to_string(),
            key_type: request.key_type.to_string(),
        }
        .into());
    }
    Ok(())
}

async fn add(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
) -> Result<KeyRoleAdd, KeyRoleAddError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    let request = read_request(raw, type_uri, did)?;
    addable(request.role)?;
    // §7: `operational` and `messaging` are a context `admin`'s or a
    // super-admin's; `attestation` a super-admin's only. Read through the act
    // scope, never the context list.
    let may = match request.role {
        IdentityKeyRole::Attestation => auth.is_super_admin(),
        _ => auth.role == Role::Admin && auth.has_context_access(&context_id),
    };
    if !may {
        return Err(KeyRoleAddError::Denied(format!(
            "adding an `{}` key to {did} needs {}",
            request.role,
            if request.role == IdentityKeyRole::Attestation {
                "the super-admin role".to_string()
            } else {
                format!("the admin role in context `{context_id}`")
            }
        )));
    }
    if let Some(why) = key_authority::refusal(
        auth,
        Some(&context_id),
        Some(did),
        key_authority::Change::Other,
        "a change to a DID's keys",
    )
    .await?
    {
        return Err(KeyRoleAddError::Denied(why));
    }
    vta_key_roles::require_eligible(summary.method)?;
    if !matches!(summary.method, "webvh" | "scid:vh") {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: summary.method.to_string(),
            missing: None,
        }
        .into());
    }
    let Some(log_did) = webvh_store::log_did_for(deps.webvh_ks, did).await? else {
        return Err(not_found(did));
    };
    let Some(head) = read_head(deps.webvh_ks, &log_did).await? else {
        return Err(not_found(did));
    };
    // Another owner's change to make (VTI-KEY-226): at the preview and again
    // at the apply.
    super::holder_guard::check_owner(deps.webvh_ks, &log_did, type_uri)
        .await
        .map_err(AppError::from)?;
    if let Some(why) =
        super::key_roles_held::refuse_party(deps, &log_did, request.role, &auth.did).await?
    {
        return Err(KeyRoleAddError::Denied(why));
    }
    if let Some(why) = super::key_roles_held::busy(deps, &log_did, request.role).await? {
        return Err(in_progress(why));
    }
    // CONVENTIONS §3.1: never guessed, never repaired.
    let identity =
        vta_key_roles::check_key_role_identity(&head.document).map_err(KeyRoleRefusal::from)?;
    let level = identity.declared_level();
    refuse_unlisted_key_type(&request)?;
    refuse_own_identity(deps, &request, &log_did).await?;
    // At the preview and again at the apply. An apply resuming its own signed
    // entry finishes what was checked: that entry may be published already.
    // A break it acknowledged is kept with its plan (`begin_planned_break`).
    let holder_break = match resumes_signed_entry(deps, auth, &request).await? {
        true => None,
        false => refuse_held_elsewhere(deps, auth, &request, &log_did, &head.document).await?,
    };

    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        // The plan binds this request to the version it was computed against
        // (§6.1 item 2), and to the document it computed: an apply is the
        // plan's to judge.
        return apply(
            deps,
            auth,
            &request,
            &head,
            preview_id,
            level,
            holder_break.as_ref(),
        )
        .await;
    }
    if level != KeyAssuranceLevel::RoleSeparated {
        // Level 3 keys are generated under a role-key KEK this VTA does not
        // have yet; it changes level-2 identities only.
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            format!(
                "{did} declares key assurance level {}; this VTA changes only level-2 identities",
                level.number()
            ),
        ));
    }
    if let Some(expected) = request.expected_version_id
        && expected != head.version_id
    {
        return Err(refused(
            VERSION_CONFLICT,
            format!(
                "{did} is at {}, not {expected}; read it again and preview the change again",
                head.version_id
            ),
        ));
    }
    let response = preview(
        deps,
        auth,
        &request,
        &head,
        &context_id,
        summary.method,
        level,
    )
    .await?;
    Ok(KeyRoleAdd::Previewed {
        held: !request.dry_run
            && requires_bound_step_up(KeyChange::AddRotateRetire(request.role), level),
        response,
    })
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleAddError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

fn in_progress(why: impl Into<String>) -> KeyRoleAddError {
    refused(ROTATION_IN_PROGRESS, why)
}

/// Mint the key and the successor, render the document, and hold the plan.
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    context_id: &str,
    method: &str,
    level: KeyAssuranceLevel,
) -> Result<Value, KeyRoleAddError> {
    let did = &head.record.did;
    let plans = PlanStore::new(deps.plans_ks);
    // CONVENTIONS §6.4: a pending plan holds the role; a claimed one may
    // already have revealed the key this entry would.
    refuse_in_flight(&plans, did, &auth.did, None)
        .await
        .map_err(in_progress)?;
    let committed = committed_update_key(deps.keys_ks, head).await?;
    // The whole set is checked before anything is minted (`plan_mint`): an
    // algorithm the role does not take mints nothing.
    let mut minted = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        context_id,
        level,
        &[
            RoleKeyRequest {
                role: request.role,
                key_type: request.key_type,
                slot: KeySlot::Current,
            },
            RoleKeyRequest {
                role: IdentityKeyRole::Update,
                // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
                key_type: KeyType::Ed25519,
                slot: KeySlot::Successor,
            },
        ],
    )
    .await?;
    let [added, successor]: &mut [PendingKey; 2] = minted
        .as_mut_slice()
        .try_into()
        .map_err(|_| AppError::Internal("the mint returned the wrong number of keys".into()))?;
    added.label = request.label.clone();
    let mut document = add_key(
        &head.document,
        request.role,
        request.key_type,
        &added.raw_public_key()?,
    )?;
    // The VTA's own identity advertises the hybrid post-quantum DIDComm
    // profile exactly while it holds every ML-KEM key it lists; the one added
    // here is installed when the entry applies (`pq_accept`).
    let adding_ml_kem = match request.key_type {
        KeyType::Mlkem1024 => Some(added.fragment()?),
        _ => None,
    };
    super::pq_accept::manage_own(
        deps,
        request.did,
        did,
        &mut document,
        adding_ml_kem.as_deref(),
    )
    .await?;
    let commitment = commitment_of(&successor.public_key_multibase)?;

    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let protection = derived_protection(deps.config);
    let fragment = added.fragment()?;
    let relationship = vta_key_roles::registry::registration(request.role)
        .and_then(|r| r.relationship_name())
        .ok_or_else(|| {
            AppError::Internal(format!("role `{}` has no relationship", request.role))
        })?;
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    if head.record.server_id == "serverless" {
        warnings.push("selfPublish");
    }
    let response = json!({
        "did": request.did,
        "outcome": "preview",
        "preview": {
            "previewId": preview_id,
            "method": method,
            "expiresAt": rfc3339(expires_at),
            "baseVersionId": head.version_id,
            "assuranceLevel": level.number(),
            // Every change the entry makes (VTI-KEY-180), the update
            // authority's movement included.
            "changes": [
                {
                    "op": "addKey",
                    "role": request.role,
                    "keyType": request.key_type,
                    "publicKeyMultibase": added.public_key_multibase,
                    "verificationMethod": format!("{did}#{fragment}"),
                    "relationships": [relationship],
                },
                {
                    "op": "rotateUpdateKey",
                    "role": IdentityKeyRole::Update,
                    "keyType": "ed25519",
                    "publicKeyMultibase": committed.public_key,
                },
                {
                    "op": "commitUpdateKey",
                    "role": IdentityKeyRole::Update,
                    "keyType": "ed25519",
                    "commitment": commitment,
                },
            ],
            "document": document,
            "updateKeyRotates": true,
            "warnings": warnings,
        },
        "keys": [
            role_key_view(did, added, level, false, &commitment, protection)?,
            role_key_view(did, successor, level, false, &commitment, protection)?,
        ],
    });

    let mut identity_keys: Vec<String> = bindings_for(deps.keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(_, r)| r.map(|r| r.public_key))
        .collect();
    identity_keys.extend(minted.iter().map(|k| k.public_key_multibase.clone()));
    let draft = PlanDraft {
        type_uri: request.type_uri.to_string(),
        subject: PlanSubject::Identity { did: did.clone() },
        caller: auth.did.clone(),
        roles: vec![request.role, IdentityKeyRole::Update],
        assurance_level: level,
        request_digest: digest(request)?,
        base_version_id: Some(head.version_id.clone()),
        identity_keys,
        preview: response["preview"].clone(),
        pending_keys: minted,
    };
    match plans
        .preview_with_id(draft, preview_id.clone(), None, now, DEFAULT_PLAN_TTL_SECS)
        .await
    {
        Ok(_) => {}
        Err(PreviewError::RotationInProgress) => {
            return Err(in_progress(format!(
                "an earlier change of yours to {did} is being applied; wait for it to finish"
            )));
        }
        Err(PreviewError::Store(e)) => return Err(e.into()),
        Err(PreviewError::RevocationPending) => {
            return Err(AppError::Conflict(
                "a revocation for compromise of a key of this identity awaits its step-up; approve it, or let it lapse, then preview this change again".into(),
            )
            .into());
        }
        Err(PreviewError::Outstanding) => {
            return Err(AppError::Internal(
                "a preview that supersedes was refused as one that does not".into(),
            )
            .into());
        }
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        super::key_roles_update::DID_KEYS_PREVIEW_ACTION,
        &auth.did,
        Some(did),
        "success",
        Some(CHANNEL),
        Some(context_id),
        Some(&format!(
            "task={} previewId={preview_id} baseVersionId={} role={} keyType={} adds={} \
             reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            request.role,
            request.key_type,
            response["preview"]["changes"][0]["verificationMethod"]
                .as_str()
                .unwrap_or(""),
            committed.public_key
        )),
    )
    .await;
    Ok(response)
}

/// Apply the plan `preview_id`: the entry publishes the plan's own document,
/// the one the approver was shown (CONVENTIONS §6.1 item 1).
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    holder_break: Option<&AcknowledgedBreak>,
) -> Result<KeyRoleAdd, KeyRoleAddError> {
    let digest = digest(request)?;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: requires_bound_step_up(KeyChange::AddRotateRetire(request.role), level),
        authority: key_role_append::EntryAuthority::RoleKey,
        holder_break,
    };
    let change = |plan: &Plan| match plan.preview.get("document") {
        Some(doc) if doc.is_object() => Ok(EntryChange {
            document: Some(doc.clone()),
        }),
        _ => Err(AppError::Internal(
            "the plan holds no document to publish".into(),
        )),
    };
    let (plan, appended) =
        match key_role_append::claim_and_append(deps, auth, args, change, CHANNEL).await {
            Ok(ApplyOutcome::AwaitingStepUp(plan)) => return Ok(KeyRoleAdd::AwaitingStepUp(plan)),
            Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
            Err(e) => return Err(apply_error(e, request.did)),
        };
    let did = &appended.entry.did;
    if request.key_type == KeyType::Mlkem1024
        && super::key_roles_rotate::is_own_identity(deps, request.did, &head.record.did).await?
    {
        for key in plan
            .pending_keys
            .iter()
            .filter(|k| k.slot != KeySlot::Successor && k.key_type == KeyType::Mlkem1024)
        {
            super::pq_accept::install_added(deps, &head.record.did, &key.public_key_multibase)
                .await;
        }
    }
    let protection = derived_protection(deps.config);
    let commitment = appended.entry.successor_commitment.clone();
    let keys = plan
        .pending_keys
        .iter()
        .filter(|k| k.slot != KeySlot::Successor)
        .map(|k| role_key_view(did, k, level, true, &commitment, protection))
        .collect::<Result<Vec<_>, _>>()?;
    let mut keys = keys;
    for key in &mut keys {
        key["publishedInVersionId"] = json!(appended.entry.version_id);
    }
    tracing::info!(
        did = %request.did,
        version = %appended.entry.version_id,
        role = %request.role,
        "a key joined a key-role identity"
    );
    Ok(KeyRoleAdd::Applied(json!({
        "did": request.did,
        "outcome": "applied",
        "newVersionId": appended.entry.version_id,
        "publication": key_role_append::publication(&appended),
        "keys": keys,
    })))
}

/// An apply that applied nothing, as `vta/dids/keys/add` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleAddError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRoleAddError::Denied("the step-up bound to this preview was declined".into())
        }
        ApplyError::BeingApplied => in_progress(format!(
            "this change to {did} is being applied; if that was interrupted, send this same \
             request again after {APPLY_LEASE_SECS} seconds"
        )),
        ApplyError::InFlight(why) => in_progress(why),
        ApplyError::Unconfirmed(_) => AppError::Conflict(format!(
            "the hosting service did not confirm the new version of {did}; nothing more is \
             changed until it does. Send this same request again after {APPLY_LEASE_SECS} \
             seconds to resume"
        ))
        .into(),
        // Only a raise is checked against its preview this way; the plan is
        // set aside, so it is stale.
        ApplyError::PreviewMismatch(why) => refused(PREVIEW_STALE, why),
        ApplyError::App(e) => e.into(),
    }
}
