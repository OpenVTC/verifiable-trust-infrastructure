//! `vta/dids/keys/retire/1.1`, `1.2` and `1.3` under the did:webvh profile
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
//! - **aborts** it, retiring the successor. Before the switch — at least
//!   [`ABORT_BEFORE_SWITCH_SECS`] before it, or refused — the successor goes
//!   out of force while still `staged`, so the predecessor stays the key in
//!   use however late the entry is published or resumed; after it, the
//!   predecessor stays `retiring` (from the successor's first use it never
//!   signs again, VTI-KEY-122), so such a retirement is refused
//!   `vta/dids:wouldEmptyRole` unless another key of the role is in use;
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
//! any door, and never comes back (VTI-KEY-125).
//!
//! **Not destroyed.** The task asks a retired `attestation` or `messaging` key
//! to be destroyed (*Conformance* item 4, CONVENTIONS §5.5 item 4,
//! VTI-KEY-125). A level-2 key is derived, and the seed re-derives it, so it
//! is not: its record — kept, so its past signatures stay attributable — is
//! what holds it out of every door and its path out of every new record
//! (`key_custody::refuse_retired_path`). The response never states
//! `custody.destroyed`, no `did.keys.destroy` row is written, and the
//! `did.keys.retire` row says `destroyed=false`. The divergence is in the
//! specification's Appendix F (VTI-KEY-120 – VTI-KEY-127).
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

use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, StaleReason, new_preview_id,
    request_digest, requires_bound_step_up,
};
use vta_key_roles::retire::{
    PublishedRoleKey, RetireError, Retirement, decide, published_key, retirable, retire_key,
    would_empty,
};
use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleKeyRequest};
use vta_key_roles::rotate::{KeySchedule, ScheduleSide, ScheduledState, role_keys};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::holder_guard::{self, AcknowledgedBreak, Break, Family};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, read_head, refuse_in_flight,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use super::key_roles_held::RetireGate;
use super::key_roles_revoke::{REASON_AUDIT_CHARS, bounded};
use super::key_roles_rotate::is_own_identity;
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::{
    MintError, bindings_for, mint_pending, removal_scope, schedule,
};
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::operations::key_custody::key_out_of_force;
use crate::webvh_store;

/// The audit action of a retirement (CONVENTIONS §12).
pub const DID_KEYS_RETIRE_ACTION: &str = "did.keys.retire";

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const CAPABILITY_STRANDED: &str = "vta/dids:capabilityStranded";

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
    /// The VTA's own identity, which this build does not change
    /// ([`OWN_IDENTITY_REFUSAL`]): the framework's `taskFailed` (`conflict`).
    OwnIdentity,
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
    /// A scheduled retirement ([`Mode::Scheduled`]) met a state it waits out
    /// rather than a refusal: another change to the identity in flight or
    /// outstanding, its own plan being applied or its publish not yet
    /// confirmed (the reconciler finishes it), a plan the head has moved
    /// past, or the rotation ended meanwhile. Tried again next pass; never
    /// alerted (#3275 review, S3). A request never meets it.
    Wait(String),
    /// A scheduled retirement handed a row that is not due on the
    /// initiator's authority: a fault of the caller, never a request to
    /// answer, reported in its own class (#3281 review, L1).
    NotDue(String),
}

impl From<AppError> for KeyRoleRetireError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A held-key refusal as the request's version takes it: the declared code
/// with its `details` on a `vta/dids/_shared/0.6` §22 version, the conflict
/// before it (`holder_guard`).
impl From<holder_guard::CheckError> for KeyRoleRetireError {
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

/// `code` where `type_uri` declares it, else the conflict that says the same.
fn waits_for_holder(code: &'static str, type_uri: &str, why: &str) -> KeyRoleRetireError {
    if holder_guard::declares(type_uri, code) {
        refused(code, why)
    } else {
        holder_guard::refusal(code, why).into()
    }
}

fn conflict(why: impl Into<String>) -> KeyRoleRetireError {
    KeyRoleRetireError::App(AppError::Conflict(why.into()))
}

/// `vta/dids/keys/retire` 1.1 and 1.2 speak `vta/dids/_shared` 0.2 and 0.3,
/// whose `KeyType` has no `mlkem1024`: the response cannot name such a key, so
/// retiring one is refused rather than answered — with `vta/dids:unsupportedKeyType`, as
/// CONVENTIONS §14 item 6 (`_shared` 0.4) requires, not a conflict. 1.3 speaks
/// 0.4 and takes one ([`names_ml_kem`]).
fn refuse_mlkem1024(key: &str, key_type: KeyType) -> Result<(), KeyRoleRetireError> {
    if key_type == KeyType::Mlkem1024 {
        return Err(refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "{key} is an mlkem1024 key, which vta/dids/keys/retire/1.1 and 1.2 cannot name; \
                 send vta/dids/keys/retire/1.3"
            ),
        ));
    }
    Ok(())
}

/// Whether a retirement may name an ML-KEM key: one sent as
/// `vta/dids/keys/retire/1.3` or 1.5, whose `_shared` 0.4 and 0.6 can, or one the VTA makes
/// itself at the end of an `autoRetire` overlap ([`Mode::Scheduled`]), which
/// has no wire to name it on.
fn names_ml_kem(type_uri: &str, mode: Mode) -> bool {
    matches!(mode, Mode::Scheduled)
        || type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_3
        || type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_5
}

/// The key's holder of record has not confirmed the switch to its successor
/// (VTI-KEY-229).
const HOLDER_NOT_CONFIRMED: &str = "vta/dids:holderNotConfirmed";
const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";

/// What a refusal to retire a key of the VTA's own identity says, on the wire
/// and in the audit row.
pub(crate) const OWN_IDENTITY_REFUSAL: &str = "the VTA's own identity is not changed by vta/dids/keys/retire in this build: \
     the VTA signs as itself with the first key of each role, loaded at boot, and does not yet \
     follow a change to its own keys (VTI-KEY-122, VTI-KEY-125)";

/// Who asks for a retirement: a caller's request, or the VTA itself at a
/// rotation's `overlapUntil`, on the initiator's authority
/// ([`super::key_roles_auto_retire`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `vta/dids/keys/retire`, as a caller sent it.
    ByRequest,
    /// CONVENTIONS §10.2 phase 4: the predecessor of a rotation that asked
    /// for `autoRetire`, retired by the VTA once its overlap has ended. The
    /// rotation's own approval bound `autoRetire` (it is part of the previewed
    /// request, and the rotation's step-up words state it), so no second
    /// step-up is asked for; the initiator's authority over the role is
    /// checked afresh, as for a request, and the policy rules by the caller
    /// (`key_roles_auto_retire`). It never supersedes a plan of the
    /// initiator's, and a state it waits out is `Wait`, never a refusal.
    Scheduled,
}

impl Mode {
    fn channel(self) -> &'static str {
        match self {
            Self::ByRequest => CHANNEL,
            Self::Scheduled => SCHEDULED_CHANNEL,
        }
    }
}

/// The audit channel of a retirement the VTA made on schedule.
pub(crate) const SCHEDULED_CHANNEL: &str = "scheduled";

/// `vta/dids/keys/retire/1.1`, `1.2` or `1.3` for `auth`. `raw` has already been
/// read against the task's schema.
pub async fn retire_key_role_key(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let mut seen = Seen::of(raw);
    let outcome = retire(
        deps,
        stores,
        auth,
        type_uri,
        did,
        raw,
        Mode::ByRequest,
        &mut seen,
    )
    .await;
    if let Some((result, detail)) = audit_row(&outcome, &seen, raw) {
        if matches!(outcome, Err(KeyRoleRetireError::OwnIdentity)) {
            tracing::warn!(
                security_alert = true,
                actor = %auth.did,
                did,
                "a retirement of a key of the VTA's own identity was refused"
            );
        }
        // A refused attestation change is the row an incident review reads
        // first (CONVENTIONS §12).
        if result == "denied" && seen.role == "attestation" {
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
            seen.context_id.as_deref(),
            Some(&detail),
        )
        .await;
    }
    outcome
}

/// The retirement `raw` names (a `vta/dids/keys/retire/1.2` payload), made by
/// the VTA on schedule for the rotation's initiator `auth`
/// ([`Mode::Scheduled`]). Not audited here: the caller audits it as
/// `did.keys.autoRetire` ([`audit_row`]).
pub(crate) async fn retire_scheduled(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    raw: &Value,
) -> (Result<KeyRoleRetire, KeyRoleRetireError>, Seen) {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let mut seen = Seen::of(raw);
    if let Err(e) = require_due(deps, auth, did, raw).await {
        return (Err(e), seen);
    }
    let outcome = retire(
        deps,
        stores,
        auth,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_RETIRE_1_2,
        did,
        raw,
        Mode::Scheduled,
        &mut seen,
    )
    .await;
    (outcome, seen)
}

/// The schedule row the scheduled retirement `raw` acts on, read again: the
/// key is a rotation's predecessor whose `autoRetire` overlap has ended, in
/// the rotation `raw` names, of the identity it names, initiated by `auth` —
/// so nothing but a due row gets a retirement without a step-up (#3275
/// review, L2). A row already ended (the rotation completed meanwhile, by
/// request) is waited out, never refused.
async fn require_due(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    raw: &Value,
) -> Result<(), KeyRoleRetireError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str).unwrap_or_default();
    let Some(row) = schedule(deps.keys_ks, s("verificationMethod")).await? else {
        return Err(KeyRoleRetireError::Wait(
            "the rotation ended meanwhile".into(),
        ));
    };
    if row.rotation_id != s("rotationId") {
        return Err(KeyRoleRetireError::Wait(
            "the rotation ended meanwhile".into(),
        ));
    }
    let due = row.auto_retire_due(crate::clock::now_secs())
        && row.did == did
        && row.initiated_by.as_deref() == Some(auth.did.as_str());
    if !due {
        // Only `key_roles_auto_retire` calls this, with the request its due
        // row fixes: anything else is a fault, never a request to answer.
        return Err(KeyRoleRetireError::NotDue(format!(
            "{} is not a predecessor due for retirement on schedule on {}'s authority",
            s("verificationMethod"),
            auth.did
        )));
    }
    Ok(())
}

/// The audit row's result and detail for `outcome`; `None` for a dry run or
/// a stored preview, which changes nothing (its plan is audited
/// `did.keys.preview`).
pub(crate) fn audit_row(
    outcome: &Result<KeyRoleRetire, KeyRoleRetireError>,
    seen: &Seen,
    raw: &Value,
) -> Option<(&'static str, String)> {
    let vm = raw
        .get("verificationMethod")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let role = &seen.role;
    let (result, mut detail) = match outcome {
        Ok(KeyRoleRetire::Applied(r)) => (
            "success",
            format!(
                "role={role} verificationMethod={vm} previewId={} newVersionId={} rotationId={} \
                 state={}{}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or(""),
                r["rotation"]["rotationId"].as_str().unwrap_or("-"),
                r["rotation"]["state"].as_str().unwrap_or("-"),
                // CONVENTIONS §5.5 item 4 asks a retired attestation or
                // messaging key to be destroyed; a level-2 key is derived and
                // is not (see `retired_view`), and the row says so.
                if matches!(role.as_str(), "attestation" | "messaging") {
                    " destroyed=false reason=derivedFromSeed"
                } else {
                    ""
                },
            ),
        ),
        Ok(KeyRoleRetire::Previewed { held: true, .. } | KeyRoleRetire::AwaitingStepUp(_)) => (
            "pending",
            format!("role={role} verificationMethod={vm} held for the plan-bound step-up"),
        ),
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return None,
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
        Err(KeyRoleRetireError::OwnIdentity) => (
            "denied",
            format!("role={role} verificationMethod={vm} code=taskFailed reason=ownIdentity"),
        ),
        Err(KeyRoleRetireError::App(e)) => (
            "failure",
            format!("role={role} verificationMethod={vm} error={e}"),
        ),
        Err(KeyRoleRetireError::Wait(why)) => (
            "failure",
            format!("role={role} verificationMethod={vm} waits={why}"),
        ),
        Err(KeyRoleRetireError::NotDue(why)) => (
            "failure",
            format!("role={role} verificationMethod={vm} notDue={why}"),
        ),
    };
    // The caller's words (CONVENTIONS §12), last and under a name of their own:
    // `reason=` above is the VTA's.
    if let Some(reason) = raw.get("reason").and_then(Value::as_str) {
        detail.push_str(" statedReason=");
        detail.push_str(&bounded(reason, REASON_AUDIT_CHARS));
    }
    Some((result, detail))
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
    mode: Mode,
}

impl Request<'_> {
    /// Whether this request's plan is held for a step-up bound to it: a
    /// request's, at `role` and `level` (CONVENTIONS §6.5); never a scheduled
    /// retirement's, whose rotation was approved with `autoRetire`.
    fn step_up(&self, role: IdentityKeyRole, level: KeyAssuranceLevel) -> bool {
        self.mode == Mode::ByRequest
            && requires_bound_step_up(KeyChange::AddRotateRetire(role), level)
    }
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    mode: Mode,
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
        mode,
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

/// How long before a rotation's switch an abort must be applied: the
/// successor must go out of force while it is still `staged`, so that the
/// predecessor is given back however late the entry is then published
/// (`role_keys::end_schedules`). Closer to the switch than this, the request
/// is refused; once the switch has passed it is an abort after it, which needs
/// another key of the role in use (`wouldEmptyRole`). Judged here, and again
/// just before the pending retirement is marked
/// (`role_keys::mark_pending_retirements`, #3272 review).
pub use crate::operations::dids::role_keys::ABORT_BEFORE_SWITCH_SECS;

/// Find the key the request names: published in a role of the identity, a
/// role the task retires, and the stated one if a role is stated. Nothing
/// about its rotation is read here: that is [`judge`]'s, after the caller's
/// authority over the key's role has been checked.
fn find_key(
    request: &Request<'_>,
    head: &IdentityHead,
) -> Result<PublishedRoleKey, KeyRoleRetireError> {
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
    Ok(key)
}

/// Decide what retiring `key` does now: the rotation rules and the role's
/// keys in use (`notYetActive`, `wouldEmptyRole`), read afresh, so the apply
/// checks them again before anything is signed.
async fn judge(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    head: &IdentityHead,
    key: PublishedRoleKey,
) -> Result<Target, KeyRoleRetireError> {
    let now = crate::clock::now_secs();
    let schedule = schedule(deps.keys_ks, &key.verification_method).await?;
    let retirement = decide(schedule.as_ref(), request.rotation_id, now)?;
    if let (
        Retirement::Aborts {
            before_switch: true,
        },
        Some(s),
    ) = (retirement, &schedule)
        && s.switch_at.saturating_sub(now) < ABORT_BEFORE_SWITCH_SECS
    {
        return Err(conflict(format!(
            "the rotation {} switches to {} at {}, too soon to abort it before the switch; send \
             the request again after it, when the role must keep another key in use",
            s.rotation_id,
            key.verification_method,
            rfc3339(s.switch_at)
        )));
    }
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
    refuse_stranded_service(deps, head, &key, retirement, now).await?;
    Ok(Target {
        key,
        schedule,
        retirement,
        remaining,
    })
}

/// Refuse a retirement that takes away the last key a service needs
/// (`vta/dids/_shared/0.7` CONVENTIONS §22.6): it changes no service, and the
/// role's other keys may not serve it. An ML-KEM-1024 key serves neither plain
/// `didcomm/v2` nor TSP.
///
/// Judged on the keys the role is left with once its rotations have ended: a
/// staged successor counts and the predecessor it replaces does not, unless
/// this retirement aborts that rotation before its switch, which gives the
/// predecessor back. A service that has no such key already is not this
/// retirement's to refuse.
async fn refuse_stranded_service(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    key: &PublishedRoleKey,
    retirement: Retirement,
    now: i64,
) -> Result<(), KeyRoleRetireError> {
    if key.role != IdentityKeyRole::Messaging {
        return Ok(());
    }
    let aborts = matches!(
        retirement,
        Retirement::Aborts {
            before_switch: true
        }
    );
    let mut staying = Vec::new();
    for other in role_keys(&head.document, key.role)
        .map_err(|e| AppError::Internal(format!("the identity's `{}` keys: {e}", key.role)))?
    {
        if other.verification_method == key.verification_method {
            continue;
        }
        let stays = match schedule(deps.keys_ks, &other.verification_method).await? {
            Some(s) if s.side == ScheduleSide::Predecessor => {
                aborts && s.counterpart == key.verification_method
            }
            Some(s) if s.state_at(now) == ScheduledState::Staged => true,
            _ => key_out_of_force(deps.keys_ks, &other.verification_method)
                .await
                .is_none(),
        };
        if stays {
            staying.push(other.key_type);
        }
    }
    let mut before = staying.clone();
    before.push(key.key_type);
    let Some((service, needs)) =
        vta_key_roles::posture::newly_stranded_transport(&head.document, &before, &staying)
    else {
        return Ok(());
    };
    // No version of the task declares the code: the conflict starts with it.
    Err(conflict(format!(
        "{CAPABILITY_STRANDED}: retiring {} would leave the service {service} without a key: it \
         needs {needs}. Add such a key to `messaging` first, or take the service out of the \
         document",
        key.verification_method
    )))
}

/// What a plan holding a signed entry retires, read from its own previewed
/// change: the entry is signed and may be published, so it is finished, never
/// re-judged (R2.1). What it does to a rotation is the key's side in it.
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
    let retirement = match schedule.as_ref().map(|s| s.side) {
        Some(ScheduleSide::Predecessor) => Retirement::Completes,
        Some(ScheduleSide::Successor) => Retirement::Aborts {
            before_switch: false,
        },
        _ => Retirement::Plain,
    };
    Ok(Target {
        key,
        schedule,
        retirement,
        remaining: 0,
    })
}

/// What the audit row of a request names, learnt as it is read.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    pub(crate) role: String,
    pub(crate) context_id: Option<String>,
}

impl Seen {
    fn of(raw: &Value) -> Self {
        Self {
            role: raw
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            context_id: None,
        }
    }
}

/// Whether `auth` may retire a key of `role` of an identity in `context_id`
/// (CONVENTIONS §7): `operational` and `messaging` are a context `admin`'s or
/// a super-admin's, `attestation` a super-admin's only. Read through the act
/// scope, never the context list.
fn may_retire(auth: &AuthClaims, role: IdentityKeyRole, context_id: &str) -> bool {
    match role {
        IdentityKeyRole::Attestation => auth.is_super_admin(),
        _ => auth.role == Role::Admin && auth.has_context_access(context_id),
    }
}

fn denied(role: IdentityKeyRole, did: &str, context_id: &str) -> KeyRoleRetireError {
    KeyRoleRetireError::Denied(format!(
        "retiring an `{role}` key of {did} needs {}",
        if role == IdentityKeyRole::Attestation {
            "the super-admin role".to_string()
        } else {
            format!("the admin role in context `{context_id}`")
        }
    ))
}

#[allow(clippy::too_many_arguments)]
async fn retire(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
    mode: Mode,
    seen: &mut Seen,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    seen.context_id = Some(context_id.clone());
    let request = read_request(raw, type_uri, did, mode)?;
    // The caller's authority comes before anything about the key — where it
    // is, its rotation, its role's other keys — is read (#3271 review): over
    // the stated role, or, with none stated, over the least a retirement
    // needs (a context `admin`); the key's own role is checked once found.
    match request.role {
        Some(role) => {
            retirable(role)?;
            if !may_retire(auth, role, &context_id) {
                return Err(denied(role, did, &context_id));
            }
        }
        None if !may_retire(auth, IdentityKeyRole::Operational, &context_id) => {
            return Err(denied(IdentityKeyRole::Operational, did, &context_id));
        }
        None => {}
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
        return Err(KeyRoleRetireError::Denied(why));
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
    holder_guard::check_owner(deps.webvh_ks, &log_did, type_uri).await?;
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
    let resumed = match &resuming {
        Some(plan) => Some(target_of_plan(deps, plan).await?),
        None => None,
    };
    let key = match &resumed {
        Some(t) => t.key.clone(),
        None => find_key(&request, &head)?,
    };
    let role = key.role;
    seen.role = role.to_string();
    if !may_retire(auth, role, &context_id) {
        return Err(denied(role, did, &context_id));
    }
    if is_own_identity(deps, did, &log_did).await? {
        return Err(KeyRoleRetireError::OwnIdentity);
    }
    // An apply that resumes its own signed entry was judged before it was
    // signed, and the end of a rotation's overlap is the rotation's.
    if mode == Mode::ByRequest
        && resuming.is_none()
        && let Some(why) =
            super::key_roles_held::refuse_party(deps, &log_did, role, &auth.did).await?
    {
        return Err(KeyRoleRetireError::Denied(why));
    }
    // A retirement removes the key from the document at once; a holder
    // outside this VTA still decrypting with it, or signing as it, is stranded
    // (VTI-KEY-233, VTI-KEY-231; `holder_guard`). Asked by request only: an
    // apply resuming its own signed entry finishes what was checked (R2.1),
    // and the end of a rotation's overlap (`Mode::Scheduled`) is the
    // rotation's, approved with it.
    //
    // A key of a rotation its holder is being taken through waits for that
    // holder, whoever asks (VTI-KEY-229, CONVENTIONS §22.8): no
    // acknowledgement overrides it, and once every holder has switched there
    // is nobody left to strand.
    let gate = if resuming.is_some() {
        RetireGate::Free
    } else {
        super::key_roles_held::may_retire(deps, &log_did, role, &key.verification_method).await?
    };
    match &gate {
        RetireGate::Free | RetireGate::Ready => {}
        // Asked again by a later pass.
        RetireGate::NotConfirmed(why) if mode == Mode::Scheduled => {
            return Err(KeyRoleRetireError::Wait(why.clone()));
        }
        RetireGate::NotConfirmed(why) => {
            return Err(waits_for_holder(HOLDER_NOT_CONFIRMED, type_uri, why));
        }
        RetireGate::Busy(why) => {
            return Err(waits_for_holder(ROTATION_IN_PROGRESS, type_uri, why));
        }
    }
    let mut holder_break = None;
    if mode == Mode::ByRequest
        && resuming.is_none()
        && gate == RetireGate::Free
        && holder_guard::holder_may_hold(role)
    {
        holder_break = holder_guard::check(
            deps.guard_stores(),
            Family::Dids,
            &auth.did,
            did,
            &log_did,
            type_uri,
            raw,
            Break::Planned {
                what: format!(
                    "retiring `{}` removes it from the document now",
                    key.verification_method
                ),
                safe: "Retire it only once the holder has loaded its successor (restart the \
                       holder, or re-deliver its keys with `vta contexts reprovision`)."
                    .into(),
            },
        )
        .await?;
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
    if before_shared_0_3 && key.key_type == KeyType::Mldsa87 {
        // 1.1 speaks `vta/dids/_shared/0.2`, whose `KeyType` cannot name it.
        return Err(conflict(format!(
            "{} is an mldsa87 key, which vta/dids/keys/retire/1.1 cannot name; send \
             vta/dids/keys/retire/1.2",
            key.verification_method
        )));
    }
    if !names_ml_kem(type_uri, request.mode) {
        refuse_mlkem1024(&key.verification_method, key.key_type)?;
    }
    // The precondition holds for every request but a resume, whose entry may
    // already have moved the head (R2.1).
    if resuming.is_none()
        && let Some(expected) = request.expected_version_id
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
    let target = match resumed {
        Some(t) => t,
        None => judge(deps, &request, &head, key).await?,
    };

    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        return apply(
            deps,
            auth,
            &request,
            &head,
            preview_id,
            level,
            target,
            holder_break.as_ref(),
        )
        .await;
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
        held: !request.dry_run && request.step_up(role, level),
        response,
    })
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleRetireError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

/// The retired key, as the response states it after the change.
///
/// `custody.destroyed` is never stated. The task (*Conformance* item 4,
/// CONVENTIONS §5.5 item 4, VTI-KEY-125) asks a retired `attestation` or
/// `messaging` key's private half to be destroyed and its record kept with
/// `destroyed: true` — "true once the private half has been destroyed". A
/// level-2 key is derived from the seed, which re-derives it, so nothing is
/// destroyed: its record is retired and kept, which refuses it at every door
/// and its path at `keys/create`, and that is all the response claims. The
/// divergence is recorded in the specification's Appendix F (VTI-KEY-120 –
/// VTI-KEY-127, "a derived key cannot be destroyed").
///
/// `held_until`: the key is a `messaging` key a holder of record holds, whose
/// decryption hold the change recorded (VTI-KEY-236; 1.5 *Conformance* item
/// 4): reported `retiring`, not `retired`, with its `holdUntil` as its
/// `retireAfter`, as `keys/list` states it.
fn retired_view(
    key: &PublishedRoleKey,
    level: KeyAssuranceLevel,
    protection: &'static str,
    removed_in: Option<&str>,
    rotation_id: Option<&str>,
    held_until: Option<i64>,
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
        "state": if held_until.is_some() { "retiring" } else { "retired" },
        "publicKeyMultibase": key.public_key_multibase,
        "verificationMethod": key.verification_method,
        "relationships": [],
    });
    if let Some(version) = removed_in {
        custody["keyId"] = json!(key.verification_method);
        view["removedInVersionId"] = json!(version);
    }
    if let Some(r) = rotation_id {
        view["rotationId"] = json!(r);
    }
    if let Some(until) = held_until {
        view["retireAfter"] = json!(rfc3339(until));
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
        .map_err(|why| match request.mode {
            Mode::Scheduled => KeyRoleRetireError::Wait(why),
            Mode::ByRequest => conflict(why),
        })?;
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
    if let Some(refusal) = scope.refusal(did) {
        return Err(refusal.into());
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

    let now = crate::clock::now_secs();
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
            retired_view(key, level, protection, None, rotation_id, None),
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
    // A scheduled retirement never supersedes a plan of its initiator's,
    // which they may have had approved (#3275 review, S4).
    let held = match request.mode {
        Mode::ByRequest => {
            plans
                .preview_with_id(draft, preview_id.clone(), None, now, DEFAULT_PLAN_TTL_SECS)
                .await
        }
        Mode::Scheduled => {
            plans
                .preview_beside(draft, preview_id.clone(), now, DEFAULT_PLAN_TTL_SECS)
                .await
        }
    };
    match held {
        Ok(_) => {}
        Err(PreviewError::RotationInProgress) if request.mode == Mode::Scheduled => {
            return Err(KeyRoleRetireError::Wait(format!(
                "an earlier change of the initiator's to {did} is being applied"
            )));
        }
        Err(PreviewError::RotationInProgress) => {
            return Err(conflict(format!(
                "an earlier change of yours to {did} is being applied; wait for it to finish"
            )));
        }
        Err(PreviewError::RevocationPending) if request.mode == Mode::Scheduled => {
            return Err(KeyRoleRetireError::Wait(format!(
                "a revocation for compromise of a key of {did} awaits its step-up"
            )));
        }
        Err(PreviewError::RevocationPending) => {
            return Err(AppError::Conflict(
                "a revocation for compromise of a key of this identity awaits its step-up; approve it, or let it lapse, then preview this change again".into(),
            )
            .into());
        }
        Err(PreviewError::Outstanding) => {
            return Err(KeyRoleRetireError::Wait(format!(
                "another change of the initiator's to {did} is outstanding"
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
        Some(request.mode.channel()),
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
#[allow(clippy::too_many_arguments)]
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    target: Target,
    holder_break: Option<&AcknowledgedBreak>,
) -> Result<KeyRoleRetire, KeyRoleRetireError> {
    let digest = digest(request)?;
    let role = target.key.role;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: request.step_up(role, level),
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
    let appended =
        match key_role_append::claim_and_append(deps, auth, args, change, request.mode.channel())
            .await
        {
            Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
                return Ok(KeyRoleRetire::AwaitingStepUp(plan));
            }
            Ok(ApplyOutcome::Applied { appended, .. }) => appended,
            Err(e) if request.mode == Mode::Scheduled => {
                return Err(scheduled_apply_error(deps, e, request.did, preview_id).await);
            }
            Err(e) => return Err(apply_error(e, request.did)),
        };
    let version = &appended.entry.version_id;
    let protection = derived_protection(deps.config);
    let key = &target.key;
    let rotation_id = target.schedule.as_ref().map(|s| s.rotation_id.clone());
    // A held `messaging` key is `retiring` until its recorded `holdUntil`
    // (1.5 *Conformance* item 4, VTI-KEY-236), read back from what the
    // activation recorded.
    let held_until = match crate::operations::dids::role_keys::decryption_hold(
        deps.keys_ks,
        &key.verification_method,
    )
    .await
    {
        Ok(Some(h)) if h.stands_at(crate::clock::now_secs()) => Some(h.hold_until),
        _ => None,
    };
    let mut keys = vec![retired_view(
        key,
        level,
        protection,
        Some(version),
        rotation_id.as_deref(),
        held_until,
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
        let now = crate::clock::now_secs();
        let (predecessor, successor) = match s.side {
            ScheduleSide::Predecessor => (key.verification_method.clone(), s.counterpart.clone()),
            _ => (s.counterpart.clone(), key.verification_method.clone()),
        };
        // The counterpart, as the change left it — read back from what the
        // activation stored, never inferred from the clock: the successor in
        // use once the rotation completes; the predecessor in use again if
        // the aborted successor was never usable, `retiring` (then `retired`)
        // otherwise (`role_keys::end_schedules`).
        if let Ok(Some(other)) = published_key(&head.document, &s.counterpart) {
            let row = schedule(deps.keys_ks, &s.counterpart)
                .await?
                .filter(|c| c.rotation_id == s.rotation_id);
            let state = match &row {
                Some(c) => c.state_at(now).as_str(),
                None if key_out_of_force(deps.keys_ks, &s.counterpart)
                    .await
                    .is_none() =>
                {
                    "active"
                }
                None => "retired",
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
            if let Some(c) = row.as_ref().filter(|_| state == "retiring") {
                view["retireAfter"] = json!(rfc3339(c.overlap_until));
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
    // No `did.keys.destroy` row: nothing is destroyed at level 2 (see
    // `retired_view`), and the `did.keys.retire` row says so.
    tracing::info!(
        did = %request.did,
        version = %version,
        role = %role,
        key = %key.verification_method,
        "a key of a key-role identity was retired"
    );
    Ok(KeyRoleRetire::Applied(response))
}

/// [`apply_error`] for a scheduled retirement: a state the next pass gets
/// past is waited out, never refused (#3275 review, S3) — a plan the head
/// moved past, that lapsed, was superseded or applied (the next pass plans it
/// afresh, or finds nothing due), its claim held by an attempt still within
/// its lease, another change in flight, a publish not yet confirmed (the
/// reconciler finishes it). A plan computed for a different request is no
/// race — the pass applies the `previewId` it found or made, from the request
/// its row fixes — so it is refused, never waited out (#3275 re-review, L-b).
///
/// `Unknown` is both: a plan that is gone — superseded by the initiator's own
/// preview and swept between the pass reading it and claiming it — which the
/// next pass re-plans, and so waits (#3278 review, L1); and a plan that is
/// there but not the initiator's, which no pass can make, and so is refused.
/// The plan is read again to tell them apart.
async fn scheduled_apply_error(
    deps: &AppendDeps<'_>,
    e: ApplyError,
    did: &str,
    preview_id: &str,
) -> KeyRoleRetireError {
    match e {
        ApplyError::Stale(StaleReason::Unknown) => {
            match PlanStore::new(deps.plans_ks).get(preview_id).await {
                Ok(None) => KeyRoleRetireError::Wait(format!(
                    "the plan {preview_id} is gone (superseded and swept); the next pass plans \
                     the retirement again"
                )),
                Ok(Some(_)) => apply_error(ApplyError::Stale(StaleReason::Unknown), did),
                Err(e) => e.into(),
            }
        }
        ApplyError::Stale(StaleReason::DifferentRequest) => {
            apply_error(ApplyError::Stale(StaleReason::DifferentRequest), did)
        }
        ApplyError::Stale(reason) => KeyRoleRetireError::Wait(reason.message().to_string()),
        ApplyError::BeingApplied => {
            KeyRoleRetireError::Wait(format!("this change to {did} is being applied"))
        }
        ApplyError::InFlight(why) => KeyRoleRetireError::Wait(why),
        ApplyError::Unconfirmed(_) => KeyRoleRetireError::Wait(format!(
            "the hosting service did not confirm the new version of {did}; the reconciler \
             finishes it"
        )),
        e => apply_error(e, did),
    }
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

#[cfg(test)]
mod mlkem1024_refusal_tests {
    use super::*;

    #[test]
    fn test_refuse_mlkem1024_names_the_key_as_unsupported_key_type() {
        match refuse_mlkem1024("did:webvh:x#k", KeyType::Mlkem1024) {
            Err(KeyRoleRetireError::Refused {
                code, message: why, ..
            }) => {
                assert_eq!(code, "vta/dids:unsupportedKeyType");
                assert!(
                    why.contains("did:webvh:x#k") && why.contains("mlkem1024"),
                    "{why}"
                );
            }
            other => panic!("expected unsupportedKeyType, got {other:?}"),
        }
    }

    #[test]
    fn test_refuse_mlkem1024_leaves_other_key_types_alone() {
        for t in [KeyType::Ed25519, KeyType::Mldsa87] {
            assert!(refuse_mlkem1024("k", t).is_ok());
        }
    }
}
