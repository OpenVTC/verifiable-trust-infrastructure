//! `vta/dids/keys/rotate/1.1` and `1.2` under the did:webvh profile
//! (key-roles plan, step 9; CONVENTIONS §5.3, §6, §7, §8, §10, §12, §14).
//!
//! A planned rotation of one role of a level-2 key-role identity, by one log
//! entry appended through [`super::key_role_append`] — the same two requests,
//! preview plan and bound step-up as every change:
//!
//! - **`update`** (VTI-KEY-124): the authority moves to the committed routine
//!   successor and a fresh one is committed, with no overlap (CONVENTIONS
//!   §10.3). The document does not change; the entry is that movement alone,
//!   which `vta/dids/update` refuses to make.
//! - **`attestation`, `operational`, `messaging`** (VTI-KEY-120, VTI-KEY-122):
//!   phase 1 of CONVENTIONS §10.2. The entry publishes a successor beside each
//!   predecessor it `replace`s (absent: every active key of the role), minted
//!   at preview at the predecessor's algorithm unless `keyType` names another
//!   (VTI-KEY-184: never substituted). The switch (phase 3) is fixed when the
//!   change is applied, at `activatesAt` and never before the publishing
//!   change's cache horizon (VTI-KEY-134); from then the use gate
//!   (`key_custody::require_key_use`) refuses the predecessor every signature,
//!   and until then refuses the staged successor every use
//!   (`vta_key_roles::rotate::check_schedule`). A `messaging` key decrypts
//!   throughout.
//!
//! **What is refused, and why.**
//!
//! - **Level 3.** A recovery commitment is replaced only at level 3
//!   (CONVENTIONS §5.3): below it, `recoveryCommitment` and
//!   `thresholdRecoveryCommitment` are `vta/dids:assuranceLevelMismatch`.
//!   This VTA has no role-key KEK and generates no level-3 key (key-roles
//!   plan, step 5), so it cannot mint a level-3 identity's routine successor:
//!   every rotation of a level-3 identity is `vta/dids:unsupportedKeyType`
//!   ("cannot be minted for the role's custody"). That covers both ways to
//!   replace a recovery commitment: authorized by the current recovery key
//!   (`useRecoveryKey`, answered `awaitingRecoveryProof` with a
//!   `RecoverySigningRequest`; it needs step 6's recovery commitment) and,
//!   with the recovery key lost, by the quorum of CONVENTIONS §6.5 (step 12's
//!   approvals floor). Neither is accepted on one approval.
//! - `useRecoveryKey` or `recoveryProof` without a recovery commitment, a
//!   `recoveryProof` without `useRecoveryKey: true`, and both commitments at
//!   once are the framework's `malformedRequest` (the schema's "only with").
//!
//! **Phase 4.** `vta/dids/keys/retire` (step 10,
//! [`super::key_roles_retire`]) ends an overlap by request: it retires the
//! predecessor once the successor has switched in, or aborts the rotation by
//! retiring the successor. With `autoRetire` (absent reads as true) the VTA
//! retires the predecessor itself once `overlapUntil` has passed, by the same
//! entry, on the initiator's authority (the schedule records the plan's
//! caller; `did.keys.autoRetire`, CONVENTIONS §12;
//! [`super::key_roles_auto_retire`]). Until that entry, a retiring
//! predecessor stays listed and signs nothing (VTI-KEY-122), and from
//! `overlapUntil` the use gate holds it `retired` (VTI-KEY-125).
//!
//! Every outcome is audited `did.keys.rotate` — applied, held, or refused
//! with its code — and a stored preview `did.keys.preview`. No key material
//! is in any response, plan or audit row: public keys, commitments and
//! identifiers only.

use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, StaleReason, new_preview_id,
    request_digest, requires_bound_step_up,
};
use vta_key_roles::role_keys::{KeySlot, RoleKeyRefusal, RoleKeyRequest};
use vta_key_roles::rotate::{
    PublishedKey, RotateError, ScheduledState, Switch, check_requested_schedule,
    choose_predecessors, horizon_secs, role_keys, rotatable, stage_successors, successor_types,
};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, read_head, refuse_in_flight,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::{
    MintError, bindings_for, mint_pending, schedule, schedules_for,
};
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::webvh_store;

/// The audit action of a rotation (CONVENTIONS §12).
pub const DID_KEYS_ROTATE_ACTION: &str = "did.keys.rotate";

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const CAPABILITY_STRANDED: &str = "vta/dids:capabilityStranded";
const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";
const ASSURANCE_LEVEL_MISMATCH: &str = "vta/dids:assuranceLevelMismatch";

/// What a rotation request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRotate {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// As [`Self::AwaitingStepUp`], for a role a service holds: these
    /// credentials are given the new keys first.
    AwaitingStepUpHeld {
        plan: Box<Plan>,
        holders: Vec<String>,
    },
    /// Applied, `outcome: "applied"`.
    Applied(Value),
    /// The new keys are delivered to the service that holds the role, and
    /// nothing is published yet: `outcome: "waitingForHolder"`.
    WaitingForHolder(Value),
}

/// What a rotation request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRotateError {
    /// A family code `vta/dids/keys/rotate` declares.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the caller reaches the context but not the cell,
    /// or the plan's step-up was declined.
    Denied(String),
    /// Anything else, mapped as every operation's errors are
    /// (`AppError::Validation` is `malformedRequest`).
    App(AppError),
}

impl From<AppError> for KeyRoleRotateError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeyRoleRotateError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

impl From<RoleKeyRefusal> for KeyRoleRotateError {
    fn from(r: RoleKeyRefusal) -> Self {
        refused(r.code(), r.to_string())
    }
}

impl From<MintError> for KeyRoleRotateError {
    fn from(e: MintError) -> Self {
        match e {
            MintError::Refused(r) => r.into(),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<RotateError> for KeyRoleRotateError {
    fn from(e: RotateError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None if matches!(e, RotateError::DuplicateReplace(_)) => malformed(e.to_string()),
            None => Self::App(AppError::Internal(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleRotateError {
    KeyRoleRotateError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRoleRotateError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

/// What a refusal to rotate the VTA's own identity says, on the wire and in
/// the audit row.
pub(crate) const OWN_IDENTITY_REFUSAL: &str = "the VTA's own identity is not rotated by vta/dids/keys/rotate in this build: \
     the VTA signs as itself with the first key of each role and does not yet \
     follow a rotation's switch (VTI-KEY-122)";

/// Refuse a rotation of the VTA's own DID, under any of its forms.
///
/// The VTA signs as itself — Trust Task proofs, its DIDComm sender, VCs,
/// sealed-transfer assertions — through `NodeKeyIds::from_document`, which
/// takes the first key of each role, and the internal signer doors, which do
/// not read a key's schedule. A rotation appends the successor, so after the
/// switch the VTA would go on signing with the retiring key: VTI-KEY-122's
/// "from the first use of the new key, the node MUST NOT sign with the
/// retiring key" broken. Until those paths are schedule-aware, refused for
/// every caller (`taskFailed`, `conflict`), audited.
async fn refuse_own_identity(
    deps: &AppendDeps<'_>,
    did: &str,
    log_did: &str,
) -> Result<(), KeyRoleRotateError> {
    if is_own_identity(deps, did, log_did).await? {
        return Err(KeyRoleRotateError::App(AppError::Conflict(
            OWN_IDENTITY_REFUSAL.into(),
        )));
    }
    Ok(())
}

/// Whether `did` (whose log is `log_did`) is the configured `vta_did`, under
/// any of its forms: the request's DID, the log DID, the `did:scid` DID and
/// its presented identity.
pub(crate) async fn is_own_identity(
    deps: &AppendDeps<'_>,
    did: &str,
    log_did: &str,
) -> Result<bool, AppError> {
    let Some(own) = deps.config.vta_did.as_deref() else {
        return Ok(false);
    };
    let own = vta_sdk::did_scid::identity(own);
    let mut forms = vec![
        vta_sdk::did_scid::identity(did),
        vta_sdk::did_scid::identity(log_did),
    ];
    if let Some(scid) = webvh_store::get_scid_identity(deps.webvh_ks, log_did).await? {
        forms.push(vta_sdk::did_scid::identity(&scid.scid_did));
        forms.push(vta_sdk::did_scid::identity(scid.identity()));
    }
    Ok(forms.contains(&own))
}

fn malformed(why: impl Into<String>) -> KeyRoleRotateError {
    KeyRoleRotateError::App(AppError::Validation(why.into()))
}

/// `vta/dids/keys/rotate/1.1` or `1.2` for `auth`. `raw` has already been
/// read against the task's schema.
pub async fn rotate_key_role_keys(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let outcome = rotate(deps, stores, auth, type_uri, did, raw).await;
    let role = raw.get("role").and_then(Value::as_str).unwrap_or("");
    let (result, detail) = match &outcome {
        Ok(KeyRoleRotate::Applied(r)) => (
            "success",
            format!(
                "role={role} previewId={} rotationId={} newVersionId={} predecessors={} \
                 successors={} activatesAt={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["rotation"]["rotationId"].as_str().unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or(""),
                joined(&r["rotation"]["predecessors"]),
                joined(&r["rotation"]["successors"]),
                r["rotation"]["activatesAt"].as_str().unwrap_or("-"),
            ),
        ),
        Ok(KeyRoleRotate::WaitingForHolder(r)) => (
            "success",
            format!(
                "role={role} previewId={} delivered to its holder; changeId={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["change"]["changeId"].as_str().unwrap_or(""),
            ),
        ),
        Ok(
            KeyRoleRotate::Previewed { held: true, .. }
            | KeyRoleRotate::AwaitingStepUp(_)
            | KeyRoleRotate::AwaitingStepUpHeld { .. },
        ) => (
            "pending",
            format!("role={role} held for the plan-bound step-up"),
        ),
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return outcome,
        Err(KeyRoleRotateError::Refused { code, .. }) => {
            ("denied", format!("role={role} code={code}"))
        }
        Err(KeyRoleRotateError::Denied(_)) => {
            ("denied", format!("role={role} code=permissionDenied"))
        }
        Err(KeyRoleRotateError::App(AppError::Validation(_))) => {
            ("denied", format!("role={role} code=malformedRequest"))
        }
        Err(KeyRoleRotateError::App(AppError::Conflict(m))) if m == OWN_IDENTITY_REFUSAL => {
            tracing::warn!(
                security_alert = true,
                actor = %auth.did,
                did,
                "a rotation of the VTA's own identity was refused"
            );
            (
                "denied",
                format!("role={role} code=taskFailed reason=ownIdentity"),
            )
        }
        Err(KeyRoleRotateError::App(e)) => ("failure", format!("role={role} error={e}")),
    };
    // A refused `attestation` or `update` change is the row an incident
    // review reads first (CONVENTIONS §12).
    if result == "denied" && matches!(role, "attestation" | "update") {
        tracing::warn!(
            security_alert = true,
            actor = %auth.did,
            did,
            detail = %detail,
            "a rotation of an attestation or update key was refused"
        );
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_KEYS_ROTATE_ACTION,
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

fn joined(v: &Value) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_default()
}

/// The request, read.
struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    role: IdentityKeyRole,
    replace: Option<Vec<String>>,
    key_type: Option<KeyType>,
    activates_at: Option<i64>,
    overlap_until: Option<i64>,
    auto_retire: bool,
    label: Option<String>,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
}

fn time(raw: &Value, member: &str) -> Result<Option<i64>, KeyRoleRotateError> {
    match raw.get(member).and_then(Value::as_str) {
        None => Ok(None),
        Some(s) => affinidi_time::parse_rfc3339(s)
            .map(|t| Some(crate::clock::unix_secs(t)))
            .map_err(|e| malformed(format!("{member}: {e}"))),
    }
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
) -> Result<Request<'a>, KeyRoleRotateError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let role: IdentityKeyRole =
        serde_json::from_value(raw["role"].clone()).map_err(|e| malformed(format!("role: {e}")))?;
    let key_type: Option<KeyType> = match raw.get("keyType") {
        None => None,
        // Named since `vta/dids/_shared/0.7`; no identity here has one, and it
        // replaces nothing else (CONVENTIONS §14 item 7).
        Some(v) if v == "mlkem1024p384" => {
            return Err(RoleKeyRefusal::UnsupportedKeyType {
                role: role.to_string(),
                key_type: "mlkem1024p384".into(),
            }
            .into());
        }
        Some(v) => Some(
            serde_json::from_value(v.clone()).map_err(|e| malformed(format!("keyType: {e}")))?,
        ),
    };
    let replace = match raw.get("replace") {
        None => None,
        Some(v) => Some(
            serde_json::from_value::<Vec<String>>(v.clone())
                .map_err(|e| malformed(format!("replace: {e}")))?,
        ),
    };
    Ok(Request {
        raw,
        type_uri,
        did,
        role,
        replace,
        key_type,
        activates_at: time(raw, "activatesAt")?,
        overlap_until: time(raw, "overlapUntil")?,
        auto_retire: raw
            .get("autoRetire")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        label: s("label").map(str::to_string),
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
    })
}

/// The members of the request that replace a recovery commitment, checked as
/// the schema states them but cannot enforce ("only with"): refused as the
/// framework's `malformedRequest`.
fn recovery_members(raw: &Value) -> Result<bool, KeyRoleRotateError> {
    let single = raw.get("recoveryCommitment").is_some();
    let threshold = raw.get("thresholdRecoveryCommitment").is_some();
    let use_recovery_key = raw.get("useRecoveryKey");
    let proof = raw.get("recoveryProof").is_some();
    if single && threshold {
        return Err(malformed(
            "recoveryCommitment and thresholdRecoveryCommitment are alternatives; send one",
        ));
    }
    let commitment = single || threshold;
    if !commitment && (use_recovery_key.is_some() || proof) {
        return Err(malformed(
            "useRecoveryKey and recoveryProof are only for replacing a recovery commitment \
             (recoveryCommitment or thresholdRecoveryCommitment)",
        ));
    }
    if proof && use_recovery_key.and_then(Value::as_bool) != Some(true) {
        return Err(malformed(
            "recoveryProof is only sent with useRecoveryKey: true",
        ));
    }
    Ok(commitment)
}

/// The members that are not for `update`, and the one that is only for it
/// (`vta/dids:notApplicableToRole`).
fn members_for_role(request: &Request<'_>, commitment: bool) -> Result<(), KeyRoleRotateError> {
    let not_for_update = [
        "replace",
        "keyType",
        "activatesAt",
        "overlapUntil",
        "autoRetire",
    ];
    if request.role == IdentityKeyRole::Update {
        if let Some(m) = not_for_update
            .iter()
            .find(|m| request.raw.get(**m).is_some())
        {
            return Err(refused(
                vta_key_roles::role_keys::NOT_APPLICABLE_TO_ROLE,
                format!(
                    "`{m}` is not for `update`: its authority moves to the committed successor \
                     in one change, with no overlap (CONVENTIONS §10.3)"
                ),
            ));
        }
    } else if commitment {
        return Err(refused(
            vta_key_roles::role_keys::NOT_APPLICABLE_TO_ROLE,
            format!(
                "a recovery commitment is replaced only by rotating `update`, not `{}`",
                request.role
            ),
        ));
    }
    Ok(())
}

/// `vta/dids/keys/rotate/1.1` speaks `vta/dids/_shared/0.2`, whose `KeyType`
/// has no `mldsa87`, and 1.1 and 1.2 speak no `_shared` with `mlkem1024`:
/// neither request nor response can name such a key, so a successor that
/// would be one is refused rather than answered.
fn refuse_unlisted_key_type(
    request: &Request<'_>,
    key_types: &[KeyType],
) -> Result<(), KeyRoleRotateError> {
    #[allow(deprecated)] // 1.1 is still served
    let before_shared_0_3 = request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_1;
    let before_shared_0_4 = !matches!(
        request.type_uri,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_3
            | vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6
    );
    let unlisted = key_types.iter().find(|t| {
        (before_shared_0_3 && **t == KeyType::Mldsa87)
            || (before_shared_0_4 && **t == KeyType::Mlkem1024)
    });
    if let Some(t) = unlisted {
        return Err(RoleKeyRefusal::UnsupportedKeyType {
            role: request.role.to_string(),
            key_type: t.to_string(),
        }
        .into());
    }
    Ok(())
}

async fn rotate(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    let request = read_request(raw, type_uri, did)?;
    let commitment = recovery_members(raw)?;
    rotatable(request.role)?;
    members_for_role(&request, commitment)?;
    // §7: `operational` and `messaging` are a context `admin`'s or a
    // super-admin's; `attestation` and `update` a super-admin's only. Read
    // through the act scope, never the context list.
    let super_admin_only = matches!(
        request.role,
        IdentityKeyRole::Attestation | IdentityKeyRole::Update
    );
    let may = if super_admin_only {
        auth.is_super_admin()
    } else {
        auth.role == Role::Admin && auth.has_context_access(&context_id)
    };
    if !may {
        return Err(KeyRoleRotateError::Denied(format!(
            "rotating the `{}` key of {did} needs {}",
            request.role,
            if super_admin_only {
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
        return Err(KeyRoleRotateError::Denied(why));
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
    refuse_own_identity(deps, did, &log_did).await?;
    let Some(head) = read_head(deps.webvh_ks, &log_did).await? else {
        return Err(not_found(did));
    };
    // Another owner's change to make (VTI-KEY-226): at the preview and again
    // at the apply.
    super::holder_guard::check_owner(deps.webvh_ks, &log_did, type_uri)
        .await
        .map_err(AppError::from)?;
    // CONVENTIONS §3.1: a level-1 identity is rotated by its method's own
    // tasks (`vta/webvh/dids/rotate-keys`) until it is raised; never guessed.
    let identity =
        vta_key_roles::check_key_role_identity(&head.document).map_err(KeyRoleRefusal::from)?;
    let level = identity.declared_level();
    if commitment && level < KeyAssuranceLevel::Recoverable {
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            format!(
                "{did} declares key assurance level {}; a recovery commitment belongs to a \
                 level-3 identity only (CONVENTIONS §5.3)",
                level.number()
            ),
        ));
    }
    if level != KeyAssuranceLevel::RoleSeparated {
        // Level 3: its routine successor must be generated under a role-key
        // KEK this VTA does not have, and the recovery-key paths need the
        // recovery commitment (step 6) and the approvals floor (step 12).
        return Err(refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "{did} declares key assurance level {}; this VTA cannot mint a key for that \
                 level's custody, so it rotates level-2 identities only. Replacing a recovery \
                 commitment — authorized by the current recovery key, or by a quorum with the \
                 recovery key lost — is not accepted here",
                level.number()
            ),
        ));
    }
    if let Some(t) = request.key_type {
        refuse_unlisted_key_type(&request, &[t])?;
    }
    // A plan delivered already is never applied again, whoever holds the keys
    // by now: it gets its change.
    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run)
        && let Some(change) = super::key_roles_held::started_by(deps, &log_did, preview_id).await?
    {
        return delivered(deps, auth, &request, preview_id, &change).await;
    }
    let holders = holders_of(deps, auth, &request, &log_did).await?;
    // §6.4, `keys/rotate/1.6` item 6: one rotation of the role at a time.
    if let Some(why) = super::key_roles_held::busy(deps, &log_did, request.role).await? {
        return Err(in_progress(why));
    }

    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        // The plan binds this request to the version it was computed against
        // (§6.1 item 2), and to the document it computed.
        return if holders.is_empty() {
            apply(deps, auth, &request, &head, preview_id, level).await
        } else {
            // Directly before its new keys are staged.
            crate::auth::standing::recheck(auth).await?;
            deliver(deps, auth, &request, &head, preview_id, level, holders).await
        };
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
    Ok(KeyRoleRotate::Previewed {
        held: !request.dry_run
            && requires_bound_step_up(KeyChange::AddRotateRetire(request.role), level),
        response,
    })
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleRotateError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

fn in_progress(why: impl Into<String>) -> KeyRoleRotateError {
    refused(ROTATION_IN_PROGRESS, why)
}

/// The role's keys the VTA uses now: neither `staged` nor `retiring` in a
/// planned rotation. Refused `rotationInProgress` while an earlier rotation of
/// the role is staged or overlapping (CONVENTIONS §6.4).
async fn active_keys(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    role: IdentityKeyRole,
    now: i64,
) -> Result<Vec<PublishedKey>, KeyRoleRotateError> {
    let did = &head.record.did;
    let schedules = schedules_for(deps.keys_ks, did, &role.to_string()).await?;
    if let Some(open) = schedules.iter().find(|s| s.holds_role_at(now)) {
        return Err(in_progress(format!(
            "the `{role}` role of {did} has a rotation (rotationId {}) {} until {}; rotate it \
             again once its overlap has ended",
            open.rotation_id,
            if now < open.switch_at {
                "staged"
            } else {
                "overlapping"
            },
            rfc3339(open.overlap_until)
        )));
    }
    let mut active = Vec::new();
    for key in role_keys(&head.document, role)? {
        let in_use = match schedule(deps.keys_ks, &key.verification_method).await? {
            None => true,
            Some(s) => s.state_at(now) == ScheduledState::Active,
        };
        if in_use {
            active.push(key);
        }
    }
    Ok(active)
}

/// Refuse a rotation whose end would take away the last key a service needs
/// (`vta/dids/_shared/0.7` CONVENTIONS §22.6): the predecessors stop being used
/// at the overlap's end, whatever becomes of their retirement. A service the
/// keys in use do not serve already is not this rotation's to refuse.
fn refuse_stranded_service(
    role: IdentityKeyRole,
    head: &IdentityHead,
    active: &[PublishedKey],
    predecessors: &[PublishedKey],
    successors: &[KeyType],
) -> Result<(), KeyRoleRotateError> {
    if role != IdentityKeyRole::Messaging {
        return Ok(());
    }
    let left: Vec<KeyType> = active
        .iter()
        .filter(|k| {
            !predecessors
                .iter()
                .any(|p| p.verification_method == k.verification_method)
        })
        .map(|k| k.key_type)
        .chain(successors.iter().copied())
        .collect();
    let Some((service, needs)) = vta_key_roles::posture::stranded_transport(&head.document, &left)
    else {
        return Ok(());
    };
    let in_use: Vec<KeyType> = active.iter().map(|k| k.key_type).collect();
    if vta_key_roles::posture::stranded_transport(&head.document, &in_use).is_some() {
        return Ok(());
    }
    // No version of the task declares the code: the conflict starts with it.
    Err(AppError::Conflict(format!(
        "{CAPABILITY_STRANDED}: the rotation would leave the service {service} without a key: \
         it needs {needs}. Send it without `keyType` to keep each key's algorithm, or take the \
         service out of the document first"
    ))
    .into())
}

/// Mint the successors, render the document, and hold the plan.
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    context_id: &str,
    method: &str,
    level: KeyAssuranceLevel,
) -> Result<Value, KeyRoleRotateError> {
    let did = &head.record.did;
    let plans = PlanStore::new(deps.plans_ks);
    let now = crate::clock::now_secs();
    // CONVENTIONS §6.4: a pending plan holds the role; a claimed one may
    // already have revealed the key this entry would.
    refuse_in_flight(&plans, did, &auth.did, None)
        .await
        .map_err(in_progress)?;
    let committed = committed_update_key(deps.keys_ks, head).await?;
    let horizon = horizon_secs(head.ttl);

    // The predecessors and the successors' algorithms, checked before
    // anything is minted.
    let (predecessors, types) = if request.role == IdentityKeyRole::Update {
        (Vec::new(), Vec::new())
    } else {
        let active = active_keys(deps, head, request.role, now).await?;
        let predecessors = choose_predecessors(request.role, &active, request.replace.as_deref())?;
        let types = successor_types(request.role, &predecessors, request.key_type)?;
        refuse_unlisted_key_type(request, &types)?;
        refuse_stranded_service(request.role, head, &active, &predecessors, &types)?;
        check_requested_schedule(now, horizon, request.activates_at, request.overlap_until)?;
        (predecessors, types)
    };
    let mut wanted: Vec<RoleKeyRequest> = types
        .iter()
        .map(|t| RoleKeyRequest {
            role: request.role,
            key_type: *t,
            slot: KeySlot::Current,
        })
        .collect();
    wanted.push(RoleKeyRequest {
        role: IdentityKeyRole::Update,
        // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
        key_type: KeyType::Ed25519,
        slot: KeySlot::Successor,
    });
    let mut minted = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        context_id,
        level,
        &wanted,
    )
    .await?;
    let successor_count = predecessors.len();
    for (key, predecessor) in minted.iter_mut().zip(&predecessors) {
        key.label = request.label.clone();
        key.switch = Some(Switch {
            replaces: predecessor.verification_method.clone(),
            activates_at: request.activates_at,
            overlap_until: request.overlap_until,
            horizon_secs: horizon,
            auto_retire: request.auto_retire,
        });
    }
    let update_successor = minted
        .last()
        .ok_or_else(|| AppError::Internal("no update successor was minted".into()))?;
    let commitment = commitment_of(&update_successor.public_key_multibase)?;

    let document = if request.role == IdentityKeyRole::Update {
        head.document.clone()
    } else {
        let staged = minted[..successor_count]
            .iter()
            .map(|k| Ok((k.key_type, k.raw_public_key()?)))
            .collect::<Result<Vec<_>, vta_key_roles::RenderError>>()
            .map_err(|e| AppError::Internal(format!("a minted key: {e}")))?;
        stage_successors(&head.document, request.role, &staged)?
    };

    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let protection = derived_protection(deps.config);
    let relationship =
        vta_key_roles::registry::registration(request.role).and_then(|r| r.relationship_name());
    let mut changes = Vec::new();
    let mut keys = Vec::new();
    for key in &minted[..successor_count] {
        let fragment = key
            .fragment()
            .map_err(|e| AppError::Internal(format!("a minted key's fragment: {e}")))?;
        changes.push(json!({
            "op": "addKey",
            "role": request.role,
            "keyType": key.key_type,
            "publicKeyMultibase": key.public_key_multibase,
            "verificationMethod": format!("{did}#{fragment}"),
            "relationships": relationship.map(|r| vec![r]).unwrap_or_default(),
        }));
        keys.push(role_key_view(
            did,
            key,
            level,
            false,
            &commitment,
            protection,
        )?);
    }
    changes.push(json!({
        "op": "rotateUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "publicKeyMultibase": committed.public_key,
    }));
    changes.push(json!({
        "op": "commitUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "commitment": commitment,
    }));
    keys.push(role_key_view(
        did,
        update_successor,
        level,
        false,
        &commitment,
        protection,
    )?);
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    if successor_count == 1 && role_keys(&head.document, request.role)?.len() == 1 {
        // The role holds one key, and will again once the predecessor goes.
        warnings.push("singleKeyRole");
    }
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
            "changes": changes,
            "document": document,
            "updateKeyRotates": true,
            "warnings": warnings,
        },
        "keys": keys,
    });

    let mut identity_keys: Vec<String> = bindings_for(deps.keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(_, r)| r.map(|r| r.public_key))
        .collect();
    identity_keys.extend(minted.iter().map(|k| k.public_key_multibase.clone()));
    let mut roles = vec![request.role];
    if request.role != IdentityKeyRole::Update {
        roles.push(IdentityKeyRole::Update);
    }
    let added = minted[..successor_count]
        .iter()
        .map(|k| k.public_key_multibase.clone())
        .collect::<Vec<_>>()
        .join(",");
    let replaces = predecessors
        .iter()
        .map(|p| p.verification_method.clone())
        .collect::<Vec<_>>()
        .join(",");
    let draft = PlanDraft {
        type_uri: request.type_uri.to_string(),
        subject: PlanSubject::Identity { did: did.clone() },
        caller: auth.did.clone(),
        roles,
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
            "task={} previewId={preview_id} baseVersionId={} role={} replaces={replaces} \
             stages={added} reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            request.role,
            committed.public_key
        )),
    )
    .await;
    Ok(response)
}

/// The entries of the services that hold the role and are given its new keys
/// first (CONVENTIONS §22.3); empty where nobody else holds it. Refused where
/// one cannot be taken through the change, where the caller is a party to it,
/// and on a version that cannot answer `waitingForHolder`.
async fn holders_of(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    log_did: &str,
) -> Result<Vec<String>, KeyRoleRotateError> {
    use super::holder_guard::{Family, Holding, Refusal, declares};
    use super::key_roles_held::{Held, Unable, held_by};

    let did = request.did;
    let role = request.role;
    let refuse = |code: &'static str, message: String, details: Value| {
        tracing::warn!(security_alert = true, actor = %auth.did, did, code,
            "a rotation of a role held outside this VTA was refused");
        let refusal = Refusal {
            code,
            message,
            details,
            declared: declares(request.type_uri, code),
        };
        Err(if refusal.declared {
            KeyRoleRotateError::Refused {
                code: refusal.code,
                message: refusal.message,
                details: Some(refusal.details),
            }
        } else {
            KeyRoleRotateError::App(refusal.into())
        })
    };
    let safe = |sequence: String| async move {
        let held = super::holder_guard::holding(deps.guard_stores(), did, log_did).await;
        let holders = held.unwrap_or_else(|_| Holding::default()).holders();
        json!({ "holders": holders, "safeSequence": sequence })
    };
    match held_by(deps, log_did, role, &auth.did).await? {
        Held::No => Ok(Vec::new()),
        Held::By(entries)
            if request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6 =>
        {
            Ok(entries)
        }
        Held::By(_) => {
            let sequence = "Send vta/dids/keys/rotate/1.6, which gives the service the new keys \
                            first and publishes them once it has them.";
            refuse(
                Family::Dids.held_elsewhere(),
                format!(
                    "a service holds the `{role}` keys of {did}, and this version of the request \
                     cannot say that the change waits for it. {sequence}"
                ),
                safe(sequence.into()).await,
            )
        }
        Held::Unable(Unable::Transport) => {
            let sequence = "Change its keys offline, with the VTA stopped.";
            refuse(
                Family::Dids.would_strand_transport(),
                format!(
                    "{did} is the mediator this VTA connects through (VTI-KEY-231). {sequence}"
                ),
                safe(sequence.into()).await,
            )
        }
        Held::Unable(Unable::Party) => refuse(
            super::key_roles_held::PARTY_TO_CHANGE,
            format!(
                "you hold the `{role}` keys of {did}, or are {did}: an administrator who does \
                 not rotates them"
            ),
            Value::Null,
        ),
        Held::Unable(Unable::Unreachable(why)) => refuse(
            Family::Dids.held_elsewhere(),
            format!("the `{role}` keys of {did} are held outside this VTA: {why}"),
            safe(why.clone()).await,
        ),
    }
}

/// Apply the plan `preview_id` of a role a service holds: give the service its
/// successors, and publish nothing (`keys/rotate/1.6`, *A role held outside the
/// VTA*; [`super::key_roles_held`]). Sent again, it answers the change it
/// started.
async fn deliver(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    holders: Vec<String>,
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    use super::key_role_append::Claim;
    let digest = digest(request)?;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: requires_bound_step_up(KeyChange::AddRotateRetire(request.role), level),
        authority: key_role_append::EntryAuthority::RoleKey,
    };
    let claimed = match key_role_append::claim(deps, auth, args).await {
        Ok(Claim::Claimed(claimed)) => *claimed,
        Ok(Claim::AwaitingStepUp(plan)) => {
            let mut named = Vec::new();
            for entry in &holders {
                named.extend(dids::held_change::credential_of(deps.acl_ks, entry).await?);
            }
            return Ok(KeyRoleRotate::AwaitingStepUpHeld {
                plan,
                holders: named,
            });
        }
        Err(e) => {
            // Its plan is spent: the answer to it, again.
            let started =
                super::key_roles_held::started_by(deps, &head.record.did, preview_id).await?;
            return match started {
                Some(change) => delivered(deps, auth, request, preview_id, &change).await,
                None => Err(apply_error(e, request.did)),
            };
        }
    };
    let plans = PlanStore::new(deps.plans_ks);
    let plan = claimed.plan().clone();
    let reason = request.raw.get("reason").and_then(Value::as_str);
    let opened = super::key_roles_held::deliver(
        deps,
        &plan,
        head,
        request.did,
        request.role,
        holders,
        reason,
    )
    .await;
    match opened {
        Ok(change) => {
            plans.complete(claimed).await?;
            waiting(deps, request, &change).await
        }
        // Another change came first, and this one cannot be made as approved:
        // its keys go at once. No holder was given them (`is_delivering`).
        Err(e @ (AppError::Conflict(_) | AppError::Validation(_))) => {
            plans.set_aside(claimed, crate::clock::now_secs()).await?;
            super::key_roles_held::destroy_staged(deps, &head.record.did, preview_id).await?;
            Err(e.into())
        }
        Err(e) => {
            plans.release(claimed).await?;
            Err(e.into())
        }
    }
}

/// Answer the request that applies `preview_id` with the `change` its plan
/// started before; one that ended unpublished leaves the preview stale. A plan
/// still there, because its apply died before spending it, is spent.
async fn delivered(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    preview_id: &str,
    change: &dids::held_change::HeldChange,
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    use dids::held_change::State;
    let stale = |reason: StaleReason| Err(refused(PREVIEW_STALE, reason.message()));
    if change.started_by != auth.did {
        return stale(StaleReason::Unknown);
    }
    let plans = PlanStore::new(deps.plans_ks);
    let same = match plans.get(preview_id).await? {
        Some(plan) => plan.request_digest == digest(request)?,
        None => request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6,
    };
    if !same {
        return stale(StaleReason::DifferentRequest);
    }
    plans
        .drop_spent(preview_id, crate::clock::now_secs(), APPLY_LEASE_SECS)
        .await?;
    if matches!(change.state, State::Aborted | State::Superseded) {
        return Err(refused(
            PREVIEW_STALE,
            format!(
                "the change this preview started (changeId {}) has ended, and nothing of it was \
                 published; preview the rotation again",
                change.change_id
            ),
        ));
    }
    waiting(deps, request, change).await
}

async fn waiting(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    change: &dids::held_change::HeldChange,
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    Ok(KeyRoleRotate::WaitingForHolder(json!({
        "did": request.did,
        "outcome": "waitingForHolder",
        "change": super::key_roles_held::view(deps, change).await?,
    })))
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
) -> Result<KeyRoleRotate, KeyRoleRotateError> {
    let digest = digest(request)?;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: requires_bound_step_up(KeyChange::AddRotateRetire(request.role), level),
        authority: key_role_append::EntryAuthority::RoleKey,
    };
    let update_only = request.role == IdentityKeyRole::Update;
    let change = |plan: &Plan| {
        if update_only {
            // The authority's movement alone: the document as it stands.
            return Ok(EntryChange { document: None });
        }
        match plan.preview.get("document") {
            Some(doc) if doc.is_object() => Ok(EntryChange {
                document: Some(doc.clone()),
            }),
            _ => Err(AppError::Internal(
                "the plan holds no document to publish".into(),
            )),
        }
    };
    let (plan, appended) =
        match key_role_append::claim_and_append(deps, auth, args, change, CHANNEL).await {
            Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
                return Ok(KeyRoleRotate::AwaitingStepUp(plan));
            }
            Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
            Err(e) => return Err(apply_error(e, request.did)),
        };
    let did = &appended.entry.did;
    let version = &appended.entry.version_id;
    let protection = derived_protection(deps.config);
    let commitment = appended.entry.successor_commitment.clone();
    let mut keys = Vec::new();
    let rotation = if update_only {
        keys.push(json!({
            "role": "update",
            "keyType": "ed25519",
            "state": "active",
            "updateKeyClass": "routine",
            "publicKeyMultibase": appended.entry.revealed_multibase,
            "publishedInVersionId": version,
            "rotationId": plan.preview_id,
        }));
        let successor = key_role_append::successor_of(&plan)?;
        let mut view = role_key_view(did, successor, level, true, &commitment, protection)?;
        view["publishedInVersionId"] = json!(version);
        view["rotationId"] = json!(plan.preview_id);
        keys.push(view);
        json!({
            "rotationId": plan.preview_id,
            "role": "update",
            "kind": "planned",
            "state": "completed",
            "startedInVersionId": version,
            "endedInVersionId": version,
            "predecessors": head.active_update_keys,
            "successors": [appended.entry.revealed_multibase],
            "initiatedBy": auth.did,
        })
    } else {
        let mut predecessors = Vec::new();
        let mut successors = Vec::new();
        let mut first_schedule = None;
        for key in plan.pending_keys.iter().filter(|k| k.switch.is_some()) {
            let mut view = role_key_view(did, key, level, true, &commitment, protection)?;
            let key_id = view["custody"]["keyId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let scheduled = schedule(deps.keys_ks, &key_id).await?.ok_or_else(|| {
                AppError::Internal(format!("the rotation schedule of {key_id} is missing"))
            })?;
            view["publishedInVersionId"] = json!(version);
            view["rotationId"] = json!(plan.preview_id);
            view["state"] = json!(scheduled.state_at(crate::clock::now_secs()).as_str());
            view["activatesAt"] = json!(rfc3339(scheduled.switch_at));
            keys.push(view);
            successors.push(key_id);
            predecessors.push(scheduled.counterpart.clone());
            first_schedule.get_or_insert(scheduled);
        }
        let s = first_schedule
            .ok_or_else(|| AppError::Internal("a rotation applied with no successor".into()))?;
        let mut rotation = json!({
            "rotationId": plan.preview_id,
            "role": request.role,
            "kind": "planned",
            "state": if crate::clock::now_secs() < s.switch_at { "staged" } else { "overlapping" },
            "startedInVersionId": version,
            "cacheHorizonAt": rfc3339(s.cache_horizon_at),
            "activatesAt": rfc3339(s.switch_at),
            "overlapUntil": rfc3339(s.overlap_until),
            "autoRetire": s.auto_retire,
            "predecessors": predecessors,
            "successors": successors,
            "initiatedBy": auth.did,
        });
        if let Some(reason) = request.raw.get("reason").and_then(Value::as_str) {
            rotation["reason"] = json!(reason);
        }
        rotation
    };
    tracing::info!(
        did = %request.did,
        version = %version,
        role = %request.role,
        "a role of a key-role identity was rotated"
    );
    Ok(KeyRoleRotate::Applied(json!({
        "did": request.did,
        "outcome": "applied",
        "newVersionId": version,
        "publication": key_role_append::publication(&appended),
        "keys": keys,
        "rotation": rotation,
    })))
}

/// An apply that applied nothing, as `vta/dids/keys/rotate` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleRotateError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRoleRotateError::Denied("the step-up bound to this preview was declined".into())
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
