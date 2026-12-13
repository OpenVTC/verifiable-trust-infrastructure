//! `vta/dids/keys/retire/1.1` and `1.2` under the did:webvh profile
//! (key-roles plan, step 10; `vta/dids/keys/retire/1.2`, *Conformance*;
//! CONVENTIONS §6, §7, §8, §9.1, §10.2, §10.3, §12).
//!
//! A sound key of the `attestation`, `operational` or `messaging` role leaves
//! a level-2 key-role identity on schedule, by one log entry appended through
//! [`super::key_role_append`] — which also moves the update authority to its
//! committed successor and commits a fresh one — with the same two requests,
//! preview plan and bound step-up as every change. The method leaves its
//! relationship, `keyRoles` and `verificationMethod`; `revoked` is never set
//! (CONVENTIONS §9.1: a key believed compromised is revoked with
//! `vta/dids/keys/revoke`, which records the compromise time).
//!
//! What it does to a planned rotation is [`vta_key_roles::retire::decide`]'s:
//!
//! - **completes** it, retiring the predecessor — never before the successor
//!   has switched in, which is never before the publishing change's cache
//!   horizon (`vta/dids/keys/retire:notYetActive`, CONVENTIONS §10.2);
//! - **aborts** it, retiring the successor. Before the switch the predecessor
//!   stays the key in use; after it, the predecessor stays `retiring` (from
//!   the successor's first use it never signs again, VTI-KEY-122), so such a
//!   retirement is refused `vta/dids:wouldEmptyRole` unless another key of the
//!   role is in use;
//! - or neither, for a key `keys/add` added.
//!
//! The role always keeps a key in use (`vta/dids:wouldEmptyRole`), counted at
//! preview and again before the apply signs, since the clock may have passed
//! the switch in between.
//!
//! **Records.** The retired key's record is retired with the change, in the
//! batch that activates the plan (`role_keys::activate_and_complete`, through
//! `role_keys::removal_scope`, which now retires a bound key the change takes
//! out), and is out of force from before the entry is published
//! (`retire_pending:`). The rotation's schedule rows are ended in the same
//! batch (`role_keys::end_schedules`). A retired key is used for nothing, at
//! any door, and never comes back (VTI-KEY-125). A retired `attestation` or
//! `messaging` key is **destroyed** (CONVENTIONS §10.3): at level 2 the key is
//! derived, so its record — kept, so its past signatures stay attributable —
//! is what holds it out of every door and its path out of every new record
//! (`key_custody::refuse_retired_path`); `custody.destroyed: true`, audited
//! `did.keys.destroy`. Copies in backups taken before persist until those
//! backups expire (key-roles.md, *Retire*).
//!
//! **Refused, with a declared code where the task declares one:** `update` and
//! `authenticator` keys (`notApplicableToRole`), a key not published in a
//! role, not in the stated `role` or not in the named `rotationId`
//! (`keyNotFound`), a level-1 identity or a method with no key-role profile
//! (`notKeyRoleIdentity`). The task declares no code for a level-3 identity,
//! another change in flight, the VTA's own identity, or (1.1 only) an
//! `mldsa87` key its response cannot name: those are the framework's
//! `taskFailed` (`conflict`), with the reason in words.
//!
//! The VTA's own identity is refused for the reason `keys/rotate` refuses it:
//! the VTA signs as itself with the first key of each role, loaded at boot.
//!
//! Every outcome is audited `did.keys.retire` — applied, held, or refused with
//! its code — and a stored preview `did.keys.preview`. No key material is in
//! any response, plan or audit row.

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::retire::{
    PublishedRoleKey, RetireError, Retirement, decide, published_key, retirable, retire_key,
    would_empty,
};
use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleKeyRequest};
use vta_key_roles::rotate::{KeySchedule, ScheduleSide, role_keys};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_3::{IdentityKeyRole, KeyType};

use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, read_head, refuse_in_flight,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use super::key_roles_rotate::is_own_identity;
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::{
    MintError, bindings_for, mint_pending, refuse_foreign, removal_scope, schedule,
};
use crate::operations::dids::{self, DidStores};
use crate::operations::key_custody::key_out_of_force;
use crate::webvh_store;

/// The audit action of a retirement (CONVENTIONS §12).
pub const DID_KEYS_RETIRE_ACTION: &str = "did.keys.retire";

/// The audit action of a retired key's destruction (CONVENTIONS §12).
pub const DID_KEYS_DESTROY_ACTION: &str = "did.keys.destroy";

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";

/// What a retirement request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRetire {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied, `outcome: "applied"`.
    Applied(Value),
}

/// What a retirement request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRetireError {
    /// A family code `vta/dids/keys/retire` declares.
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

impl From<AppError> for KeyRoleRetireError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeyRoleRetireError {
    fn from(r: KeyRoleRefusal) -> Self {
        // `vta/dids/keys/retire` declares `notKeyRoleIdentity`, not
        // `methodNotEligible`: an identity under a method with no key-role
        // profile was not, and cannot be, created with key roles.
        let code = if r.code() == vta_key_roles::METHOD_NOT_ELIGIBLE {
            vta_key_roles::NOT_KEY_ROLE_IDENTITY
        } else {
            r.code()
        };
        refused(code, r.to_string())
    }
}

impl From<MintError> for KeyRoleRetireError {
    fn from(e: MintError) -> Self {
        match e {
            // The update successor is an Ed25519 key at level 2, which this
            // VTA always mints; a refusal here has no declared code.
            MintError::Refused(r) => Self::App(AppError::Conflict(r.to_string())),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<RetireError> for KeyRoleRetireError {
    fn from(e: RetireError) -> Self {
        match e.code() {
            // Only the codes `vta/dids/keys/retire` declares reach the caller
            // as codes; the document half's others are a level other than 2.
            Some(
                code @ (vta_key_roles::retire::NOT_YET_ACTIVE
                | vta_key_roles::retire::WOULD_EMPTY_ROLE
                | vta_key_roles::rotate::KEY_NOT_FOUND
                | vta_key_roles::role_keys::NOT_APPLICABLE_TO_ROLE
                | vta_key_roles::NOT_KEY_ROLE_IDENTITY),
            ) => refused(code, e.to_string()),
            _ => Self::App(AppError::Conflict(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleRetireError {
    KeyRoleRetireError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRoleRetireError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

fn conflict(why: impl Into<String>) -> KeyRoleRetireError {
    KeyRoleRetireError::App(AppError::Conflict(why.into()))
}

/// What a refusal to retire a key of the VTA's own identity says, on the wire
/// and in the audit row.
pub(crate) const OWN_IDENTITY_REFUSAL: &str = "the VTA's own identity is not changed by vta/dids/keys/retire in this build: \
     the VTA signs as itself with the first key of each role, loaded at boot, and does not yet \
     follow a change to its own keys (VTI-KEY-122, VTI-KEY-125)";

/// `vta/dids/keys/retire/1.1` or `1.2` for `auth`. `raw` has already been
/// read against the task's schema.
pub async fn retire_key_role_key(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let vm = raw
        .get("verificationMethod")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mut role = raw
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let outcome = retire(deps, stores, auth, type_uri, did, raw, &mut role).await;
    let (result, detail) = match &outcome {
        Ok(KeyRoleRetire::Applied(r)) => (
            "success",
            format!(
                "role={role} verificationMethod={vm} previewId={} newVersionId={} rotationId={} \
                 state={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or(""),
                r["rotation"]["rotationId"].as_str().unwrap_or("-"),
                r["rotation"]["state"].as_str().unwrap_or("-"),
            ),
        ),
        Ok(KeyRoleRetire::Previewed { held: true, .. } | KeyRoleRetire::AwaitingStepUp(_)) => (
            "pending",
            format!("role={role} verificationMethod={vm} held for the plan-bound step-up"),
        ),
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return outcome,
        Err(KeyRoleRetireError::Refused { code, .. }) => (
            "denied",
            format!("role={role} verificationMethod={vm} code={code}"),
        ),
        Err(KeyRoleRetireError::Denied(_)) => (
            "denied",
            format!("role={role} verificationMethod={vm} code=permissionDenied"),
        ),
        Err(KeyRoleRetireError::App(AppError::Validation(_))) => (
            "denied",
            format!("role={role} verificationMethod={vm} code=malformedRequest"),
        ),
        Err(KeyRoleRetireError::App(AppError::Conflict(m))) if m == OWN_IDENTITY_REFUSAL => {
            tracing::warn!(
                security_alert = true,
                actor = %auth.did,
                did,
                "a retirement of a key of the VTA's own identity was refused"
            );
            (
                "denied",
                format!("role={role} verificationMethod={vm} code=taskFailed reason=ownIdentity"),
            )
        }
        Err(KeyRoleRetireError::App(e)) => (
            "failure",
            format!("role={role} verificationMethod={vm} error={e}"),
        ),
    };
    // A refused attestation change is the row an incident review reads first
    // (CONVENTIONS §12).
    if result == "denied" && role == "attestation" {
        tracing::warn!(
            security_alert = true,
            actor = %auth.did,
            did,
            detail = %detail,
            "a retirement of an attestation key was refused"
        );
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_KEYS_RETIRE_ACTION,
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

/// The request, read.
struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    verification_method: &'a str,
    role: Option<IdentityKeyRole>,
    rotation_id: Option<&'a str>,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
) -> Result<Request<'a>, KeyRoleRetireError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let role = match raw.get("role") {
        None => None,
        Some(v) => Some(
            serde_json::from_value::<IdentityKeyRole>(v.clone())
                .map_err(|e| AppError::Validation(format!("role: {e}")))?,
        ),
    };
    Ok(Request {
        raw,
        type_uri,
        did,
        verification_method: s("verificationMethod").unwrap_or_default(),
        role,
        rotation_id: s("rotationId"),
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
    })
}

/// What the request retires, found and checked.
struct Target {
    key: PublishedRoleKey,
    /// The key's place in a planned rotation, as read now.
    schedule: Option<KeySchedule>,
    retirement: Retirement,
    /// How many of the role's keys the VTA would use after the retirement.
    remaining: usize,
}

/// Find the key the request names, and decide what retiring it does now: the
/// rotation rules and the role's keys in use (`notYetActive`,
/// `wouldEmptyRole`), read afresh, so the apply checks them again.
async fn target(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    head: &IdentityHead,
) -> Result<Target, KeyRoleRetireError> {
    let Some(key) = published_key(&head.document, request.verification_method)? else {
        return Err(refused(
            vta_key_roles::rotate::KEY_NOT_FOUND,
            format!(
                "{} is not a published key of {} in any role",
                request.verification_method, request.did
            ),
        ));
    };
    retirable(key.role)?;
    if let Some(stated) = request.role
        && stated != key.role
    {
        return Err(refused(
            vta_key_roles::rotate::KEY_NOT_FOUND,
            format!(
                "{} is not a `{stated}` key of {}",
                key.verification_method, request.did
            ),
        ));
    }
    let now = Utc::now().timestamp();
    let schedule = schedule(deps.keys_ks, &key.verification_method).await?;
    let retirement = decide(schedule.as_ref(), request.rotation_id, now)?;
    let mut remaining = 0;
    for other in role_keys(&head.document, key.role)
        .map_err(|e| AppError::Internal(format!("the identity's `{}` keys: {e}", key.role)))?
    {
        if other.verification_method != key.verification_method
            && key_out_of_force(deps.keys_ks, &other.verification_method)
                .await
                .is_none()
        {
            remaining += 1;
        }
    }
    would_empty(key.role, remaining)?;
    Ok(Target {
        key,
        schedule,
        retirement,
        remaining,
    })
}

/// What a plan holding a signed entry retires, read from its own previewed
/// change: the entry is signed and may be published, so it is finished, never
/// re-judged (R2.1).
async fn target_of_plan(deps: &AppendDeps<'_>, plan: &Plan) -> Result<Target, KeyRoleRetireError> {
    let change = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["op"] == "retireKey")
        .ok_or_else(|| AppError::Internal("the plan retires no key".into()))?;
    let field = |k: &str| {
        change[k]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| AppError::Internal(format!("the plan's retireKey has no {k}")))
    };
    let key = PublishedRoleKey {
        verification_method: field("verificationMethod")?,
        role: serde_json::from_value(change["role"].clone())
            .map_err(|e| AppError::Internal(format!("the plan's retireKey role: {e}")))?,
        key_type: serde_json::from_value(change["keyType"].clone())
            .map_err(|e| AppError::Internal(format!("the plan's retireKey keyType: {e}")))?,
        public_key_multibase: field("publicKeyMultibase")?,
    };
    let schedule = schedule(deps.keys_ks, &key.verification_method).await?;
    let retirement =
        decide(schedule.as_ref(), None, Utc::now().timestamp()).unwrap_or(Retirement::Plain);
    Ok(Target {
        key,
        schedule,
        retirement,
        remaining: 0,
    })
}

async fn retire(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
    role_seen: &mut String,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    let request = read_request(raw, type_uri, did)?;
    if let Some(role) = request.role {
        retirable(role)?;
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
    // CONVENTIONS §3.1: never guessed, never repaired.
    let identity =
        vta_key_roles::check_key_role_identity(&head.document).map_err(KeyRoleRefusal::from)?;
    let level = identity.declared_level();
    // An apply resuming its own signed entry (the publish was not confirmed,
    // or the process died after it) finishes what was checked and signed:
    // the entry may already be published (R2.1), and the key may already be
    // gone from the head. Anything else is checked afresh, at the preview and
    // again at the apply. Only this caller's plan for this very request
    // (§6.1 item 2) is resumed; any other is judged afresh, and the claim
    // refuses it.
    let resuming = match request.preview_id.filter(|_| !request.dry_run) {
        Some(preview_id) => {
            let wanted = digest(&request)?;
            PlanStore::new(deps.plans_ks)
                .get(preview_id)
                .await?
                .filter(|p| {
                    p.holds_signed_entry()
                        && p.type_uri == type_uri
                        && p.caller == auth.did
                        && p.request_digest == wanted
                })
        }
        None => None,
    };
    let target = match &resuming {
        Some(plan) => target_of_plan(deps, plan).await?,
        None => target(deps, &request, &head).await?,
    };
    let role = target.key.role;
    *role_seen = role.to_string();
    // §7: `operational` and `messaging` are a context `admin`'s or a
    // super-admin's; `attestation` a super-admin's only. Read through the act
    // scope, never the context list.
    let may = match role {
        IdentityKeyRole::Attestation => auth.is_super_admin(),
        _ => auth.role == Role::Admin && auth.has_context_access(&context_id),
    };
    if !may {
        return Err(KeyRoleRetireError::Denied(format!(
            "retiring an `{role}` key of {did} needs {}",
            if role == IdentityKeyRole::Attestation {
                "the super-admin role".to_string()
            } else {
                format!("the admin role in context `{context_id}`")
            }
        )));
    }
    if is_own_identity(deps, did, &log_did).await? {
        return Err(conflict(OWN_IDENTITY_REFUSAL));
    }
    if level != KeyAssuranceLevel::RoleSeparated {
        // Level 3 keys are generated under a role-key KEK this VTA does not
        // have, and its update successor with them; it changes level-2
        // identities only. The task declares no code for this.
        return Err(conflict(format!(
            "{did} declares key assurance level {}; this VTA changes only level-2 identities",
            level.number()
        )));
    }
    #[allow(deprecated)] // 1.1 is still served
    let before_shared_0_3 = type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_1;
    if before_shared_0_3 && target.key.key_type == KeyType::Mldsa87 {
        // 1.1 speaks `vta/dids/_shared/0.2`, whose `KeyType` cannot name it.
        return Err(conflict(format!(
            "{} is an mldsa87 key, which vta/dids/keys/retire/1.1 cannot name; send \
             vta/dids/keys/retire/1.2",
            target.key.verification_method
        )));
    }

    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        return apply(deps, auth, &request, &head, preview_id, level, target).await;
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
        &target,
    )
    .await?;
    Ok(KeyRoleRetire::Previewed {
        held: !request.dry_run && requires_bound_step_up(KeyChange::AddRotateRetire(role), level),
        response,
    })
}

fn rfc3339(secs: i64) -> String {
    DateTime::<Utc>::from_timestamp(secs, 0)
        .unwrap_or_default()
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleRetireError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

/// Whether a retired key of `role` is destroyed (CONVENTIONS §10.3;
/// `vta/dids/keys/retire/1.2`, *Conformance* item 4).
fn destroyed_on_retirement(role: IdentityKeyRole) -> bool {
    matches!(
        role,
        IdentityKeyRole::Attestation | IdentityKeyRole::Messaging
    )
}

/// The retired key, as the response states it after the change.
fn retired_view(
    key: &PublishedRoleKey,
    level: KeyAssuranceLevel,
    protection: &'static str,
    removed_in: Option<&str>,
    rotation_id: Option<&str>,
) -> Value {
    let export = ExportPolicy::of(key.role, level);
    let mut custody = json!({
        "exportable": false,
        "neverExportable": export.never_exportable,
        "inBackups": export.in_backups,
        "protection": protection,
        "origin": "derived",
    });
    let mut view = json!({
        "role": key.role,
        "keyType": key.key_type,
        "state": "retired",
        "publicKeyMultibase": key.public_key_multibase,
        "verificationMethod": key.verification_method,
        "relationships": [],
    });
    if let Some(version) = removed_in {
        custody["keyId"] = json!(key.verification_method);
        if destroyed_on_retirement(key.role) {
            custody["destroyed"] = json!(true);
        }
        view["removedInVersionId"] = json!(version);
    }
    if let Some(r) = rotation_id {
        view["rotationId"] = json!(r);
    }
    view["custody"] = custody;
    view
}

/// Mint the update successor, render the document without the key, and hold
/// the plan.
#[allow(clippy::too_many_arguments)]
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    context_id: &str,
    method: &str,
    level: KeyAssuranceLevel,
    target: &Target,
) -> Result<Value, KeyRoleRetireError> {
    let did = &head.record.did;
    let key = &target.key;
    let plans = PlanStore::new(deps.plans_ks);
    // CONVENTIONS §6.4: a pending plan holds the identity; a claimed one may
    // already have revealed the key this entry would. `rotationInProgress` is
    // not a code this task declares.
    refuse_in_flight(&plans, did, &auth.did, None)
        .await
        .map_err(conflict)?;
    let document = retire_key(&head.document, &key.verification_method)?;
    // Every record of the key goes with it; one another context, the VTA or
    // another identity holds refuses the change before anything is minted.
    let scope = removal_scope(
        deps.keys_ks,
        did,
        Some(context_id),
        &[(
            key.verification_method.clone(),
            key.public_key_multibase.clone(),
        )],
        &[],
    )
    .await?;
    if !scope.foreign.is_empty() {
        return Err(refuse_foreign(did, &scope.foreign).into());
    }
    let committed = committed_update_key(deps.keys_ks, head).await?;
    let minted = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        context_id,
        level,
        &[RoleKeyRequest {
            role: IdentityKeyRole::Update,
            // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
            key_type: KeyType::Ed25519,
            slot: KeySlot::Successor,
        }],
    )
    .await?;
    let successor = minted
        .first()
        .ok_or_else(|| AppError::Internal("no update successor was minted".into()))?;
    let commitment = commitment_of(&successor.public_key_multibase)?;

    let now = Utc::now().timestamp();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let protection = derived_protection(deps.config);
    let relationship = vta_key_roles::registry::registration(key.role)
        .and_then(|r| r.relationship_name())
        .ok_or_else(|| AppError::Internal(format!("role `{}` has no relationship", key.role)))?;
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    if target.remaining == 1 {
        warnings.push("singleKeyRole");
    }
    if head.record.server_id == "serverless" {
        warnings.push("selfPublish");
    }
    let rotation_id = target.schedule.as_ref().map(|s| s.rotation_id.as_str());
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
                    "op": "retireKey",
                    "role": key.role,
                    "keyType": key.key_type,
                    "publicKeyMultibase": key.public_key_multibase,
                    "verificationMethod": key.verification_method,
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
            retired_view(key, level, protection, None, rotation_id),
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
        roles: vec![key.role, IdentityKeyRole::Update],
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
            return Err(conflict(format!(
                "an earlier change of yours to {did} is being applied; wait for it to finish"
            )));
        }
        Err(PreviewError::Store(e)) => return Err(e.into()),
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
            "task={} previewId={preview_id} baseVersionId={} role={} retires={} \
             publicKeyMultibase={} rotationId={} reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            key.role,
            key.verification_method,
            key.public_key_multibase,
            rotation_id.unwrap_or("-"),
            committed.public_key
        )),
    )
    .await;
    Ok(response)
}

/// Apply the plan `preview_id`: the entry publishes the plan's own document,
/// the one the approver was shown (CONVENTIONS §6.1 item 1). `target` was
/// decided just now, so a switch that passed since the preview is met here,
/// before anything is signed.
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    target: Target,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    let digest = digest(request)?;
    let role = target.key.role;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: requires_bound_step_up(KeyChange::AddRotateRetire(role), level),
        authority: key_role_append::EntryAuthority::RoleKey,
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
            Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
                return Ok(KeyRoleRetire::AwaitingStepUp(plan));
            }
            Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
            Err(e) => return Err(apply_error(e, request.did)),
        };
    let did = &appended.entry.did;
    let version = &appended.entry.version_id;
    let protection = derived_protection(deps.config);
    let key = &target.key;
    let rotation_id = target.schedule.as_ref().map(|s| s.rotation_id.clone());
    let mut keys = vec![retired_view(
        key,
        level,
        protection,
        Some(version),
        rotation_id.as_deref(),
    )];
    let mut response = json!({
        "did": request.did,
        "outcome": "applied",
        "newVersionId": version,
        "publication": key_role_append::publication(&appended),
    });
    if let (Some(s), Retirement::Completes | Retirement::Aborts { .. }) =
        (&target.schedule, target.retirement)
    {
        let now = Utc::now().timestamp();
        let (predecessor, successor) = match s.side {
            ScheduleSide::Predecessor => (key.verification_method.clone(), s.counterpart.clone()),
            _ => (s.counterpart.clone(), key.verification_method.clone()),
        };
        // The counterpart, as the change leaves it: the successor in use once
        // the rotation completes; the predecessor in use again if it was
        // aborted before the switch, `retiring` (then `retired`) after it.
        if let Ok(Some(other)) = published_key(&head.document, &s.counterpart) {
            let state = match (s.side, now >= s.switch_at) {
                (ScheduleSide::Successor, true) if now >= s.overlap_until => "retired",
                (ScheduleSide::Successor, true) => "retiring",
                _ => "active",
            };
            let relationship = vta_key_roles::registry::registration(other.role)
                .and_then(|r| r.relationship_name());
            let export = ExportPolicy::of(other.role, level);
            let mut view = json!({
                "role": other.role,
                "keyType": other.key_type,
                "state": state,
                "publicKeyMultibase": other.public_key_multibase,
                "verificationMethod": other.verification_method,
                "relationships": relationship.map(|r| vec![r]).unwrap_or_default(),
                "rotationId": s.rotation_id,
                "custody": {
                    "exportable": false,
                    "neverExportable": export.never_exportable,
                    "inBackups": export.in_backups,
                    "protection": protection,
                    "origin": "derived",
                    "keyId": other.verification_method,
                },
            });
            if state == "retiring" {
                view["retireAfter"] = json!(rfc3339(s.overlap_until));
            }
            keys.push(view);
        }
        let mut rotation = json!({
            "rotationId": s.rotation_id,
            "role": role,
            "kind": "planned",
            "state": if target.retirement == Retirement::Completes { "completed" } else { "aborted" },
            "startedInVersionId": s.started_in_version_id,
            "endedInVersionId": version,
            "endedAt": rfc3339(now),
            "cacheHorizonAt": rfc3339(s.cache_horizon_at),
            "activatesAt": rfc3339(s.switch_at),
            "overlapUntil": rfc3339(s.overlap_until),
            "autoRetire": s.auto_retire,
            "predecessors": [predecessor],
            "successors": [successor],
            "initiatedBy": auth.did,
        });
        if let Some(reason) = request.raw.get("reason").and_then(Value::as_str) {
            rotation["reason"] = json!(reason);
        }
        response["rotation"] = rotation;
    }
    response["keys"] = json!(keys);
    if destroyed_on_retirement(role) {
        // At level 2 the key is derived: its record, retired with the change
        // and kept, is what holds it — and its path — out of every door.
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            DID_KEYS_DESTROY_ACTION,
            &auth.did,
            Some(did),
            "success",
            Some(CHANNEL),
            None,
            Some(&format!(
                "role={role} verificationMethod={} publicKeyMultibase={} previewId={} \
                 removedInVersionId={version}",
                key.verification_method, key.public_key_multibase, plan.preview_id
            )),
        )
        .await;
    }
    tracing::info!(
        did = %request.did,
        version = %version,
        role = %role,
        key = %key.verification_method,
        "a key of a key-role identity was retired"
    );
    Ok(KeyRoleRetire::Applied(response))
}

/// An apply that applied nothing, as `vta/dids/keys/retire` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleRetireError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRoleRetireError::Denied("the step-up bound to this preview was declined".into())
        }
        ApplyError::BeingApplied => conflict(format!(
            "this change to {did} is being applied; if that was interrupted, send this same \
             request again after {APPLY_LEASE_SECS} seconds"
        )),
        ApplyError::InFlight(why) => conflict(why),
        ApplyError::Unconfirmed(_) => conflict(format!(
            "the hosting service did not confirm the new version of {did}; nothing more is \
             changed until it does. Send this same request again after {APPLY_LEASE_SECS} \
             seconds to resume"
        )),
        ApplyError::PreviewMismatch(why) => refused(PREVIEW_STALE, why),
        ApplyError::App(e) => e.into(),
    }
}
