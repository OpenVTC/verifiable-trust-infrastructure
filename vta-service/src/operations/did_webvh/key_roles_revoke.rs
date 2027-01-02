//! `vta/dids/keys/revoke/1.1`, `1.2` and `1.3` under the did:webvh profile
//! (key-roles plan, step 10c; `vta/dids/keys/revoke/1.2`, *Conformance*;
//! CONVENTIONS §6.4, §7, §9, §12).
//!
//! A key believed to be in someone else's hands is withdrawn from a level-2
//! key-role identity by one log entry appended through
//! [`super::key_role_append`] for [`ChangePurpose::CompromiseRevocation`],
//! with the same two requests, preview plan and bound step-up as every change
//! (CONVENTIONS §6.5: a bound step-up MUST, a quorum MUST NOT be required).
//!
//! - **The compromise time is published** (VTI-KEY-121, VTI-KEY-126): the
//!   method leaves its relationship and `keyRoles` and stays in
//!   `verificationMethod` with `revoked` set to `compromisedSince`, for the
//!   identity's life ([`vta_key_roles::revoke::revoke_key`]). A
//!   `compromisedSince` later than the request's `issuedAt` is
//!   `compromiseTimeInFuture`.
//! - **No overlap** (VTI-KEY-123): the key's records are out of force from
//!   the moment its approved apply marks them, before the entry is published
//!   (`role_keys::mark_pending_retirements`), and retired with the change.
//!   Revoked means refused for every use, at every door, never to return.
//! - **Never blocked** (VTI-KEY-182, §6.4): the preview is held past any plan
//!   in flight, and the apply sets aside every plan being applied — claimed,
//!   or holding a signed entry (`key_role_reconcile::set_aside_for_compromise`).
//!   A pending preview of the same caller is superseded at the preview; one of
//!   another caller goes stale when the revocation moves the head. A routine
//!   preview never supersedes a pending revocation (#3279 review, L5).
//! - **Whoever else holds the material** (#3279 review, M1): every active
//!   record of the revoked key's material — another context's, an imported
//!   one, another identity's — is out of force from the mark and revoked in
//!   the activating batch, each alerted and audited naming its context.
//!   Refusing would let the key's holder veto its revocation by importing it.
//! - **Rotations it supersedes**: a planned rotation the key is on is aborted
//!   in the batch that activates the revocation
//!   (`role_keys::end_schedules`): a revoked successor's schedule never
//!   outlives it, and the staged successor of a revoked predecessor leaves the
//!   document in the same change (`retireKey`), so it never activates. The
//!   timing guard of a routine abort (`refuse_late_abort`) does not apply to
//!   it.
//! - **Emergency replacement** (§9.3): where the role would otherwise have no
//!   key in use — neither the staged successor leaving with it nor a revoked
//!   successor's predecessor counted (#3279 re-review, R1) — or
//!   the caller asks (`replacement`), a key is minted at a fresh path and
//!   published `active` in the same change, with no cache-horizon wait.
//! - **`update`** (§9.4): `scope: key` moves the authority to its committed
//!   routine successor and commits a fresh one — what every entry does — and
//!   records the exposed routine key revoked; with no sound committed
//!   successor it is `noSoundSuccessor`. `scope: boundary` needs the recovery
//!   key, so below level 3 it is `assuranceLevelMismatch`, with the
//!   instruction to deactivate the identity and create a successor.
//!
//! **Not reported.** `followUp` (VTI-KEY-133, *Conformance* item 7): this
//! VTA's signing record holds which key signed and for whom, not what the
//! signed bytes were, so it cannot count the status lists or artefacts a
//! revoked attestation key signed (as `vta/dids/upgrade`, design note step
//! 8c-iii). The preview warns `attestationReissuanceRequired`.
//!
//! **Refused, with a declared code where the task declares one:** an
//! `authenticator` key, or a member the role does not take
//! (`notApplicableToRole`); a key not published in the stated role
//! (`keyNotFound`); a level-1 identity or a method with no key-role profile
//! (`notKeyRoleIdentity`). The task declares no code for a level-3 identity,
//! the VTA's own identity, or (1.1 only) an `mldsa87` key it cannot name:
//! those are the framework's `taskFailed` (`conflict`), with the reason in
//! words. The VTA's own identity is refused for the reason `keys/rotate` and
//! `keys/retire` refuse it: the VTA signs as itself with the first key of
//! each role, loaded at boot, and does not follow a change to its own keys.
//!
//! Every outcome is audited `did.keys.revoke` — applied, held, or refused with
//! its code, and the request's `reason`, bounded — every refusal and every
//! applied revocation alerted (`security_alert`) once, and a stored preview
//! `did.keys.preview`. No key material is in any response, plan or audit row.

use serde_json::{Value, json};
use std::time::SystemTime;
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::RoleKey;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::retire::{PublishedRoleKey, published_key};
use vta_key_roles::revoke::{
    Members, RevokeError, Scope, check_compromise_time, check_members, check_scope,
    needs_replacement, replacement_type, revoke_key,
};
use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleKeyRequest};
use vta_key_roles::rotate::{KeySchedule, ScheduleSide, role_keys};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::KeyRecord;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::holder_guard::{self, Break, Family};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, ChangePurpose, EntryChange,
    IdentityHead, commitment_of, committed_update_key, read_head, refuse_in_flight_for,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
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

/// The audit action of a revocation (CONVENTIONS §12). Defined beside the
/// key-role records, which are not behind `webvh`, because the activation that
/// revokes a foreign record audits it there.
pub use crate::operations::dids::role_keys::DID_KEYS_REVOKE_ACTION;

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";

/// What a revocation request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRevoke {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied, `outcome: "applied"`.
    Applied(Value),
}

/// What a revocation request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleRevokeError {
    /// A family code `vta/dids/keys/revoke` declares.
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
}

impl From<AppError> for KeyRoleRevokeError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A held-key refusal as the request's version takes it: the declared code
/// with its `details` on a `vta/dids/_shared/0.6` §22 version, the conflict
/// before it (`holder_guard`).
impl From<holder_guard::CheckError> for KeyRoleRevokeError {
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

impl From<KeyRoleRefusal> for KeyRoleRevokeError {
    fn from(r: KeyRoleRefusal) -> Self {
        // `vta/dids/keys/revoke` declares `notKeyRoleIdentity`, not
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

impl From<MintError> for KeyRoleRevokeError {
    fn from(e: MintError) -> Self {
        match e {
            // A replacement's algorithm the role does not take, or cannot be
            // minted: the code the task declares for it.
            MintError::Refused(r) if r.code() == vta_key_roles::UNSUPPORTED_KEY_TYPE => {
                refused(vta_key_roles::UNSUPPORTED_KEY_TYPE, r.to_string())
            }
            MintError::Refused(r) => Self::App(AppError::Conflict(r.to_string())),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<RevokeError> for KeyRoleRevokeError {
    fn from(e: RevokeError) -> Self {
        match (&e, e.code()) {
            (RevokeError::Malformed(why), _) => Self::App(AppError::Validation(why.clone())),
            // Only the codes `vta/dids/keys/revoke` declares reach the caller
            // as codes; the document half's others are a level other than 2.
            (
                _,
                Some(
                    code @ (vta_key_roles::revoke::COMPROMISE_TIME_IN_FUTURE
                    | vta_key_roles::role_keys::ASSURANCE_LEVEL_MISMATCH
                    | vta_key_roles::rotate::KEY_NOT_FOUND
                    | vta_key_roles::role_keys::NOT_APPLICABLE_TO_ROLE
                    | vta_key_roles::UNSUPPORTED_KEY_TYPE
                    | vta_key_roles::NOT_KEY_ROLE_IDENTITY),
                ),
            ) => refused(code, e.to_string()),
            _ => Self::App(AppError::Conflict(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleRevokeError {
    KeyRoleRevokeError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRoleRevokeError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

fn conflict(why: impl Into<String>) -> KeyRoleRevokeError {
    KeyRoleRevokeError::App(AppError::Conflict(why.into()))
}

/// `vta/dids/keys/revoke` 1.1 and 1.2 speak `vta/dids/_shared` 0.2 and 0.3,
/// whose `KeyType` has no `mlkem1024`: neither request nor response can name
/// such a key, so one is refused rather than answered — with `vta/dids:unsupportedKeyType`, as
/// CONVENTIONS §14 item 6 (`_shared` 0.4) requires, not a conflict.
fn refuse_mlkem1024(what: &str, key_type: KeyType) -> Result<(), KeyRoleRevokeError> {
    if key_type == KeyType::Mlkem1024 {
        return Err(refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "{what} is an mlkem1024 key, which vta/dids/keys/revoke/1.1 and 1.2 cannot name; \
                 send vta/dids/keys/revoke/1.3"
            ),
        ));
    }
    Ok(())
}

/// What a refusal to revoke a key of the VTA's own identity says, on the wire
/// and in the audit row.
pub(crate) const OWN_IDENTITY_REFUSAL: &str = "the VTA's own identity is not changed by vta/dids/keys/revoke in this build: \
     the VTA signs as itself with the first key of each role, loaded at boot, and does not yet \
     follow a change to its own keys (VTI-KEY-122, VTI-KEY-123). If a key of this VTA's own \
     identity may be compromised, take this VTA out of service and provision a successor";

/// `vta/dids/keys/revoke/1.1`, `1.2` or `1.3` for `auth`. `raw` has already been read
/// against the task's schema; `issued_at` is the request's, against which
/// `compromisedSince` is judged.
pub async fn revoke_key_role_key(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    issued_at: Option<SystemTime>,
    raw: &Value,
) -> Result<KeyRoleRevoke, KeyRoleRevokeError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let mut seen = Seen::of(raw);
    let outcome = revoke(deps, stores, auth, type_uri, issued_at, did, raw, &mut seen).await;
    if let Some((result, detail)) = audit_row(&outcome, &seen, raw) {
        // A revocation, applied or refused, is the row an incident review
        // reads first (CONVENTIONS §12).
        if result != "pending" {
            tracing::warn!(
                security_alert = true,
                actor = %auth.did,
                did,
                result,
                detail = %detail,
                "a key of a key-role identity was revoked for compromise, or the revocation was \
                 refused"
            );
        }
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            DID_KEYS_REVOKE_ACTION,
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

/// The audit row's result and detail for `outcome`; `None` for a dry run or
/// a stored preview, which changes nothing (its plan is audited
/// `did.keys.preview`).
fn audit_row(
    outcome: &Result<KeyRoleRevoke, KeyRoleRevokeError>,
    seen: &Seen,
    raw: &Value,
) -> Option<(&'static str, String)> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str).unwrap_or("");
    let head = format!(
        "role={} verificationMethod={} scope={} compromisedSince={} reason={}",
        bounded(&seen.role, 32),
        bounded(s("verificationMethod"), 160),
        bounded(s("scope"), 16),
        bounded(s("compromisedSince"), 40),
        bounded(s("reason"), REASON_AUDIT_CHARS),
    );
    Some(match outcome {
        Ok(KeyRoleRevoke::Applied(r)) => (
            "success",
            format!(
                "{head} previewId={} newVersionId={} replaced={} aborted={}",
                s("previewId"),
                r["newVersionId"].as_str().unwrap_or(""),
                seen.replaced,
                r["rotation"]["rotationId"].as_str().unwrap_or("-"),
            ),
        ),
        Ok(KeyRoleRevoke::Previewed { held: true, .. } | KeyRoleRevoke::AwaitingStepUp(_)) => {
            ("pending", format!("{head} held for the plan-bound step-up"))
        }
        Ok(_) => return None,
        Err(KeyRoleRevokeError::Refused { code, .. }) => ("denied", format!("{head} code={code}")),
        Err(KeyRoleRevokeError::Denied(_)) => ("denied", format!("{head} code=permissionDenied")),
        Err(KeyRoleRevokeError::App(AppError::Validation(_))) => {
            ("denied", format!("{head} code=malformedRequest"))
        }
        Err(KeyRoleRevokeError::OwnIdentity) => (
            "denied",
            format!("{head} code=taskFailed reason=ownIdentity"),
        ),
        Err(KeyRoleRevokeError::App(e)) => ("failure", format!("{head} error={e}")),
    })
}

/// The most of a request's `reason` an audit row carries (CONVENTIONS §12):
/// the operator's words for the audit trail, not a channel for anything else.
pub(super) const REASON_AUDIT_CHARS: usize = 200;

/// `value` as an audit row carries a member the caller wrote (#3279 review,
/// N4, L9): control characters dropped, so no row is split or forged, and at
/// most `max` characters, the middle elided.
pub(super) fn bounded(value: &str, max: usize) -> String {
    let clean: Vec<char> = value.chars().filter(|c| !c.is_control()).collect();
    if clean.len() <= max {
        return clean.into_iter().collect();
    }
    let keep = max.saturating_sub(1) / 2;
    let head: String = clean[..keep].iter().collect();
    let tail: String = clean[clean.len() - keep..].iter().collect();
    format!("{head}…{tail}")
}

/// What the audit row of a request names, learnt as it is read.
#[derive(Debug, Default)]
struct Seen {
    role: String,
    context_id: Option<String>,
    replaced: bool,
}

impl Seen {
    fn of(raw: &Value) -> Self {
        Self {
            role: raw
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            ..Self::default()
        }
    }
}

/// The request, read.
struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    role: IdentityKeyRole,
    verification_method: Option<&'a str>,
    scope: Option<Scope>,
    replacement: Option<Option<KeyType>>,
    compromised_since: SystemTime,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
) -> Result<Request<'a>, KeyRoleRevokeError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let role =
        serde_json::from_value::<IdentityKeyRole>(raw.get("role").cloned().unwrap_or_default())
            .map_err(|e| AppError::Validation(format!("role: {e}")))?;
    let compromised_since = affinidi_time::parse_rfc3339(s("compromisedSince").unwrap_or_default())
        .map_err(|e| AppError::Validation(format!("compromisedSince: {e}")))?;
    let scope = match s("scope") {
        None => None,
        Some(v) => {
            Some(Scope::parse(v).ok_or_else(|| AppError::Validation(format!("scope: `{v}`")))?)
        }
    };
    let replacement = match raw.get("replacement") {
        None => None,
        Some(r) => Some(match r.get("keyType") {
            None => None,
            Some(t) => Some(
                serde_json::from_value::<KeyType>(t.clone())
                    .map_err(|e| AppError::Validation(format!("replacement.keyType: {e}")))?,
            ),
        }),
    };
    Ok(Request {
        raw,
        type_uri,
        did,
        role,
        verification_method: s("verificationMethod"),
        scope,
        replacement,
        compromised_since,
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
    })
}

/// What the request revokes, found and checked.
enum Target {
    /// A key of `attestation`, `operational` or `messaging`.
    Key {
        key: PublishedRoleKey,
        /// The key's place in a planned rotation, which the revocation aborts.
        schedule: Option<KeySchedule>,
        /// The staged successor of the rotation the revoked predecessor is on:
        /// it leaves the document in the same change, never to activate.
        retire: Option<PublishedRoleKey>,
        /// How many of the role's keys the VTA would use after the change,
        /// the keys of the revoked key's rotation never counted.
        remaining: usize,
    },
    /// `update` with `scope: key`: the exposed routine keys — the head's
    /// update keys in force, by multibase — and the committed successor the
    /// authority moves to.
    Update {
        exposed: Vec<String>,
        committed: KeyRecord,
    },
}

/// Whether `auth` may revoke a key of `role` of an identity in `context_id`
/// (`vta/dids/keys/revoke/1.2`, *Authorization*): `attestation`,
/// `operational` and `messaging` are a context `admin`'s or a super-admin's —
/// revocation is deliberately easier to reach than addition (§6.5) — and
/// `update` a super-admin's only. Read through the act scope, never the
/// context list.
fn may_revoke(auth: &AuthClaims, role: IdentityKeyRole, context_id: &str) -> bool {
    match role {
        IdentityKeyRole::Update => auth.is_super_admin(),
        _ => auth.role == Role::Admin && auth.has_context_access(context_id),
    }
}

fn denied(role: IdentityKeyRole, did: &str, context_id: &str) -> KeyRoleRevokeError {
    KeyRoleRevokeError::Denied(format!(
        "revoking an `{role}` key of {did} needs {}",
        if role == IdentityKeyRole::Update {
            "the super-admin role".to_string()
        } else {
            format!("the admin role in context `{context_id}`")
        }
    ))
}

#[allow(clippy::too_many_arguments)]
async fn revoke(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    issued_at: Option<SystemTime>,
    did: &str,
    raw: &Value,
    seen: &mut Seen,
) -> Result<KeyRoleRevoke, KeyRoleRevokeError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    seen.context_id = Some(context_id.clone());
    let request = read_request(raw, type_uri, did)?;
    let role = request.role;
    // The caller's authority over the role comes before anything about the
    // key is read (#3271 review).
    if !may_revoke(auth, role, &context_id) {
        return Err(denied(role, did, &context_id));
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
        return Err(KeyRoleRevokeError::Denied(why));
    }
    check_members(
        role,
        Members {
            verification_method: request.verification_method.is_some(),
            replacement: request.replacement.is_some(),
            scope: request.scope.is_some(),
            recovery: recovery_members(raw),
        },
    )?;
    // §9.2, *Conformance* item 2: never later than the request.
    check_compromise_time(
        request.compromised_since,
        issued_at.unwrap_or_else(crate::clock::now),
    )?;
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
    if is_own_identity(deps, did, &log_did).await? {
        return Err(KeyRoleRevokeError::OwnIdentity);
    }
    if let Some(scope) = request.scope {
        check_scope(scope, level)?;
        // §9.4: a recovery member is the boundary revocation's, never
        // dropped beside `scope: key` (#3279 review, L6).
        vta_key_roles::revoke::check_recovery_members(scope, recovery_members(raw), level)?;
    }
    if level != KeyAssuranceLevel::RoleSeparated {
        // Level 3 keys are generated under a role-key KEK this VTA does not
        // have, and the boundary revocation needs the recovery path (step 6).
        // The task declares no code for this.
        return Err(conflict(format!(
            "{did} declares key assurance level {}; this VTA changes only level-2 identities",
            level.number()
        )));
    }
    #[allow(deprecated)] // 1.1 is still served
    let before_shared_0_3 = type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_1;
    if before_shared_0_3 && request.replacement == Some(Some(KeyType::Mldsa87)) {
        return Err(conflict(
            "vta/dids/keys/revoke/1.1 cannot name an mldsa87 replacement; send \
             vta/dids/keys/revoke/1.2",
        ));
    }
    // 1.3 and 1.5 speak `_shared` 0.4 / 0.6 and name an ML-KEM key; 1.1 and
    // 1.2 do not.
    let names_ml_kem = type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_3
        || type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5;
    if !names_ml_kem && let Some(Some(replacement)) = request.replacement {
        refuse_mlkem1024("the replacement", replacement)?;
    }
    // An apply resuming its own signed entry finishes what was checked and
    // signed: the entry may already be published (R2.1), and the key may
    // already be gone from its role. Only this caller's plan for this very
    // request (§6.1 item 2) is resumed.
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
    // An apply publishes its plan's document, so it states the plan's
    // change: approval latency can carry a staged successor past its switch,
    // and the entry still retires it as the approver was shown (#3279 review,
    // L2). Judged afresh only where no plan of this caller for this request
    // is held (a preview, or an apply the claim then refuses).
    let applying = match (&resuming, request.preview_id.filter(|_| !request.dry_run)) {
        (None, Some(preview_id)) => {
            let wanted = digest(&request)?;
            PlanStore::new(deps.plans_ks)
                .get(preview_id)
                .await?
                .filter(|p| {
                    p.type_uri == type_uri && p.caller == auth.did && p.request_digest == wanted
                })
        }
        _ => None,
    };
    let target = match resuming.as_ref().or(applying.as_ref()) {
        Some(plan) => {
            let planned = target_of_plan(deps, plan, &head).await?;
            if resuming.is_none()
                && let (Ok(Target::Key { retire: now, .. }), Target::Key { retire: then, .. }) =
                    (judge(deps, &request, &head).await, &planned)
                && now.as_ref().map(|k| &k.verification_method)
                    != then.as_ref().map(|k| &k.verification_method)
            {
                tracing::warn!(
                    did,
                    preview_id = %plan.preview_id,
                    "the rotation the revoked key is on moved since the preview; the entry \
                     publishes the change the approver was shown"
                );
            }
            planned
        }
        None => judge(deps, &request, &head).await?,
    };
    if let Target::Key { key, .. } = &target
        && before_shared_0_3
        && key.key_type == KeyType::Mldsa87
    {
        // 1.1 speaks `vta/dids/_shared/0.2`, whose `KeyType` cannot name it.
        return Err(conflict(format!(
            "{} is an mldsa87 key, which vta/dids/keys/revoke/1.1 cannot name; send \
             vta/dids/keys/revoke/1.2",
            key.verification_method
        )));
    }
    if let Target::Key { key, .. } = &target {
        if !names_ml_kem {
            refuse_mlkem1024(&key.verification_method, key.key_type)?;
        }
        // CONVENTIONS 0.4 §14 item 7: a revoked ML-KEM key's replacement is an
        // ML-KEM key of the same or a higher parameter set, and X25519 and
        // ML-KEM never replace each other.
        let replacement = replacement_type(request.replacement.flatten(), key.key_type);
        if request.replacement.flatten().is_some()
            && !vta_key_roles::revoke::replacement_keeps_family(key.key_type, replacement)
        {
            return Err(refused(
                vta_key_roles::UNSUPPORTED_KEY_TYPE,
                format!(
                    "{} is an {} key; its replacement cannot be an {replacement} key: an ML-KEM \
                     key is replaced by an ML-KEM key of the same or a higher parameter set, \
                     and an X25519 key never by an ML-KEM one",
                    key.verification_method, key.key_type
                ),
            ));
        }
    }
    // A held DID's holder signs and decrypts with the revoked key: a role
    // left with no other key of its type in force strands it until it
    // reloads, which online is the last-key case — refused with no override
    // (VTI-KEY-230); offline only. One that leaves another is never blocked
    // (VTI-KEY-182) but on the transport DID (VTI-KEY-231). A revocation of
    // update keys (`scope: key`) touches no key the holder holds. Checked at
    // the preview and the apply; an apply resuming its own signed entry
    // finishes what was checked (R2.1).
    if resuming.is_none()
        && let Target::Key {
            key,
            schedule,
            retire,
            ..
        } = &target
        && holder_guard::holder_may_hold(key.role)
    {
        let left = remaining_of_type(deps, &head, key, schedule.as_ref(), retire.as_ref()).await?;
        let what = format!(
            "revoking `{}` leaves its `{}` role {} other {} key",
            key.verification_method,
            key.role,
            if left == 0 { "no" } else { "an" },
            key.key_type
        );
        let brk = if left == 0 {
            Break::LastKey { what }
        } else {
            Break::Revocation { what }
        };
        holder_guard::check(
            deps.guard_stores(),
            Family::Dids,
            &auth.did,
            did,
            &log_did,
            type_uri,
            raw,
            brk,
        )
        .await?;
    }
    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        return apply(
            deps, auth, &request, &head, preview_id, level, &target, seen,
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
    Ok(KeyRoleRevoke::Previewed {
        held: !request.dry_run && step_up(role, level),
        response,
    })
}

/// Whether the request carries a recovery member.
fn recovery_members(raw: &Value) -> bool {
    [
        "recoveryCommitment",
        "thresholdRecoveryCommitment",
        "recoveryProof",
    ]
    .iter()
    .any(|k| raw.get(*k).is_some())
}

/// CONVENTIONS §6.5: a revocation is held for a bound step-up (MUST), never
/// for a quorum.
fn step_up(role: IdentityKeyRole, level: KeyAssuranceLevel) -> bool {
    requires_bound_step_up(KeyChange::Revoke(role), level)
}

/// Find and judge what the request revokes, read afresh.
async fn judge(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    head: &IdentityHead,
) -> Result<Target, KeyRoleRevokeError> {
    if request.role == IdentityKeyRole::Update {
        // §9.4 `scope: key`: the authority moves to the committed routine
        // successor, which must be sound — held, in force, never itself
        // marked for retirement.
        let no_sound = |why: String| {
            refused(
                vta_key_roles::revoke::NO_SOUND_SUCCESSOR,
                format!(
                    "{why}; send scope `boundary` (level 3 only), or deactivate {} and create a \
                     successor identity",
                    request.did
                ),
            )
        };
        let committed = match committed_update_key(deps.keys_ks, head).await {
            Ok(r) => r,
            Err(AppError::Conflict(why)) => return Err(no_sound(why)),
            Err(e) => return Err(e.into()),
        };
        if let Some(why) = key_out_of_force(deps.keys_ks, &committed.key_id).await {
            return Err(no_sound(format!(
                "the committed routine successor of {} is out of force ({why})",
                request.did
            )));
        }
        return Ok(Target::Update {
            exposed: head.active_update_keys.clone(),
            committed,
        });
    }
    let vm = request.verification_method.unwrap_or_default();
    let Some(key) = published_key(&head.document, vm).map_err(|e| conflict(e.to_string()))? else {
        return Err(refused(
            vta_key_roles::rotate::KEY_NOT_FOUND,
            format!(
                "{vm} is not a published key of {} in any role (a key already revoked is in \
                 none)",
                request.did
            ),
        ));
    };
    if key.role != request.role {
        return Err(refused(
            vta_key_roles::rotate::KEY_NOT_FOUND,
            format!(
                "{} is not a `{}` key of {}",
                key.verification_method, request.role, request.did
            ),
        ));
    }
    let now = crate::clock::now_secs();
    let schedule = schedule(deps.keys_ks, &key.verification_method)
        .await?
        .filter(|s| s.did == head.record.did);
    // The staged successor of a revoked predecessor never activates
    // (VTI-KEY-182, §6.4 `aborted`): it leaves the document with the change.
    let retire = match &schedule {
        Some(s) if s.side == ScheduleSide::Predecessor && now < s.switch_at => {
            published_key(&head.document, &s.counterpart).map_err(|e| conflict(e.to_string()))?
        }
        _ => None,
    };
    // Never counted (#3279 re-review, R1): the staged successor leaving with
    // the change, and the predecessor of a revoked successor — whether it is
    // given back turns on when the approved apply marks the successor
    // (`end_schedules`), which the preview cannot know, and a role given back
    // its predecessor and a replacement is harmless where an empty one is
    // not. The active successor in a revoked predecessor's overlap is in no
    // abort decision, and counts by whether it is in force (N2).
    let leaving = match &schedule {
        Some(s) if s.side == ScheduleSide::Successor => Some(s.counterpart.as_str()),
        _ => retire.as_ref().map(|r| r.verification_method.as_str()),
    };
    let mut remaining = 0;
    for other in role_keys(&head.document, key.role)
        .map_err(|e| AppError::Internal(format!("the identity's `{}` keys: {e}", key.role)))?
    {
        if other.verification_method == key.verification_method
            || Some(other.verification_method.as_str()) == leaving
        {
            continue;
        }
        if key_out_of_force(deps.keys_ks, &other.verification_method)
            .await
            .is_none()
        {
            remaining += 1;
        }
    }
    Ok(Target::Key {
        key,
        schedule,
        retire,
        remaining,
    })
}

/// What a plan holding a signed entry revokes, read from its own previewed
/// change: the entry is signed and may be published, so it is finished,
/// never re-judged (R2.1).
async fn target_of_plan(
    deps: &AppendDeps<'_>,
    plan: &Plan,
    head: &IdentityHead,
) -> Result<Target, KeyRoleRevokeError> {
    let changes: Vec<&Value> = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let revoked = changes
        .iter()
        .find(|c| c["op"] == "revokeKey")
        .ok_or_else(|| AppError::Internal("the plan revokes no key".into()))?;
    if revoked["role"] == "update" {
        let committed = changes
            .iter()
            .find(|c| c["op"] == "rotateUpdateKey")
            .and_then(|c| c["publicKeyMultibase"].as_str())
            .unwrap_or_default();
        let record = bindings_for(deps.keys_ks, &head.record.did)
            .await?
            .into_iter()
            .filter_map(|(_, r)| r)
            .find(|r| r.public_key == committed)
            .ok_or_else(|| AppError::Internal("the plan's update successor is not held".into()))?;
        return Ok(Target::Update {
            exposed: changes
                .iter()
                .filter(|c| c["op"] == "revokeKey" && c["role"] == "update")
                .filter_map(|c| c["publicKeyMultibase"].as_str().map(str::to_string))
                .collect(),
            committed: record,
        });
    }
    let key_of = |c: &Value| -> Result<PublishedRoleKey, AppError> {
        let field = |k: &str| {
            c[k].as_str()
                .map(str::to_string)
                .ok_or_else(|| AppError::Internal(format!("the plan's change has no {k}")))
        };
        Ok(PublishedRoleKey {
            verification_method: field("verificationMethod")?,
            role: serde_json::from_value(c["role"].clone())
                .map_err(|e| AppError::Internal(format!("the plan's change role: {e}")))?,
            key_type: serde_json::from_value(c["keyType"].clone())
                .map_err(|e| AppError::Internal(format!("the plan's change keyType: {e}")))?,
            public_key_multibase: field("publicKeyMultibase")?,
        })
    };
    let key = key_of(revoked)?;
    let retire = match changes.iter().find(|c| c["op"] == "retireKey") {
        Some(c) => Some(key_of(c)?),
        None => None,
    };
    let schedule = schedule(deps.keys_ks, &key.verification_method)
        .await?
        .filter(|s| s.did == head.record.did);
    Ok(Target::Key {
        key,
        schedule,
        retire,
        remaining: 1,
    })
}

/// How many of the revoked key's role keys of its own type stay in force
/// after the change — the keys a holder outside this VTA could still use.
/// The replacement is never counted: the holder does not hold it. The key's
/// rotation counterpart that leaves with the change is not counted either,
/// as in [`judge`].
async fn remaining_of_type(
    deps: &AppendDeps<'_>,
    head: &IdentityHead,
    key: &PublishedRoleKey,
    schedule: Option<&KeySchedule>,
    retire: Option<&PublishedRoleKey>,
) -> Result<usize, AppError> {
    let leaving = match schedule {
        Some(s) if s.side == ScheduleSide::Successor => Some(s.counterpart.as_str()),
        _ => retire.map(|r| r.verification_method.as_str()),
    };
    let mut left = 0;
    for other in role_keys(&head.document, key.role)
        .map_err(|e| AppError::Internal(format!("the identity's `{}` keys: {e}", key.role)))?
    {
        if other.verification_method == key.verification_method
            || Some(other.verification_method.as_str()) == leaving
            || other.key_type != key.key_type
        {
            continue;
        }
        if key_out_of_force(deps.keys_ks, &other.verification_method)
            .await
            .is_none()
        {
            left += 1;
        }
    }
    Ok(left)
}

/// The `publicKeyMultibase` of each key `target` revokes: never the staged
/// successor it only retires.
fn revoked_pks(target: &Target) -> Vec<String> {
    match target {
        Target::Key { key, .. } => vec![key.public_key_multibase.clone()],
        Target::Update { exposed, .. } => exposed.clone(),
    }
}

/// `keyId@context` of each record, for an audit row; `-` for none.
fn foreign_list(records: &[KeyRecord]) -> String {
    if records.is_empty() {
        return "-".into();
    }
    records
        .iter()
        .map(|r| format!("{}@{}", r.key_id, r.context_id.as_deref().unwrap_or("-")))
        .collect::<Vec<_>>()
        .join(",")
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleRevokeError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

/// The revoked key, as the response states it: `revoked`, from
/// `compromisedSince`, in no relationship. Never `destroyed`: a level-2 key is
/// derived from the seed, which re-derives it; its record is revoked and kept
/// (*Conformance* item 7: never destroy a revoked key's record), which refuses
/// it at every door.
fn revoked_view(
    role: IdentityKeyRole,
    key_type: KeyType,
    public_key_multibase: &str,
    verification_method: Option<&str>,
    compromised_since: SystemTime,
    level: KeyAssuranceLevel,
    protection: &'static str,
) -> Value {
    let export = ExportPolicy::of(role, level);
    let mut view = json!({
        "role": role,
        "keyType": key_type,
        "state": "revoked",
        "publicKeyMultibase": public_key_multibase,
        "compromisedSince": crate::clock::rfc3339_secs(compromised_since),
        "relationships": [],
        "custody": {
            "exportable": false,
            "neverExportable": export.never_exportable,
            "inBackups": export.in_backups,
            "protection": protection,
            "origin": "derived",
        },
    });
    if let Some(vm) = verification_method {
        view["verificationMethod"] = json!(vm);
    }
    if role == IdentityKeyRole::Update {
        view["updateKeyClass"] = json!("routine");
    }
    view
}

/// The staged successor the revocation takes out with its rotation.
fn retired_view(
    key: &PublishedRoleKey,
    level: KeyAssuranceLevel,
    protection: &'static str,
    removed_in: Option<&str>,
    rotation_id: &str,
) -> Value {
    let export = ExportPolicy::of(key.role, level);
    let mut view = json!({
        "role": key.role,
        "keyType": key.key_type,
        "state": "retired",
        "publicKeyMultibase": key.public_key_multibase,
        "verificationMethod": key.verification_method,
        "relationships": [],
        "rotationId": rotation_id,
        "custody": {
            "exportable": false,
            "neverExportable": export.never_exportable,
            "inBackups": export.in_backups,
            "protection": protection,
            "origin": "derived",
        },
    });
    if let Some(version) = removed_in {
        view["removedInVersionId"] = json!(version);
        view["custody"]["keyId"] = json!(key.verification_method);
    }
    view
}

/// Mint the replacement (where needed) and the update successor, render the
/// document, and hold the plan — past any plan in flight (VTI-KEY-182).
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
) -> Result<Value, KeyRoleRevokeError> {
    let did = &head.record.did;
    let plans = PlanStore::new(deps.plans_ks);
    // Never refused: the plans it finds are named in the operator's log and
    // set aside when this is applied.
    refuse_in_flight_for(
        &plans,
        did,
        &auth.did,
        None,
        ChangePurpose::CompromiseRevocation,
    )
    .await
    .map_err(conflict)?;
    let protection = derived_protection(deps.config);
    let compromised = request.compromised_since;

    // What leaves its role: `(verificationMethod, publicKeyMultibase)`, the
    // verification method empty for an update key, which the document does
    // not list — its records are found by their material.
    let removed: Vec<(String, String)> = match target {
        Target::Key { key, retire, .. } => std::iter::once(key)
            .chain(retire.iter())
            .map(|k| {
                (
                    k.verification_method.clone(),
                    k.public_key_multibase.clone(),
                )
            })
            .collect(),
        Target::Update { exposed, .. } => {
            exposed.iter().map(|k| (String::new(), k.clone())).collect()
        }
    };
    // Every record of the key goes with it. One of the revoked material that
    // another context, an import or another identity holds is revoked with it
    // (#3279 review, M1): refusing would hand the key's holder a veto. One of
    // what the change only retires (the staged successor) still refuses it.
    let mut scope = removal_scope(deps.keys_ks, did, Some(context_id), &removed, &[]).await?;
    let also_revoked = scope
        .take_compromised(deps.keys_ks, did, &revoked_pks(target))
        .await?;
    if let Some(refusal) = scope.refusal(did) {
        return Err(refusal.into());
    }
    for record in &also_revoked {
        // Another identity's role key: its operator must revoke it there too
        // (#3279 re-review, R3).
        let bound_did = crate::operations::dids::role_keys::binding(deps.keys_ks, &record.key_id)
            .await?
            .map(|b| b.did);
        tracing::error!(
            security_alert = true,
            did,
            key_id = %record.key_id,
            context_id = record.context_id.as_deref().unwrap_or("-"),
            bound_did = bound_did.as_deref().unwrap_or("-"),
            "another record holds the material of a key revoked for compromise; the revocation \
             revokes it too"
        );
    }

    let (replace, replacement_type) = match target {
        Target::Key { key, remaining, .. } => (
            needs_replacement(request.replacement.is_some(), *remaining),
            replacement_type(request.replacement.flatten(), key.key_type),
        ),
        Target::Update { .. } => (false, KeyType::Ed25519),
    };
    let mut wanted = Vec::with_capacity(2);
    if replace {
        wanted.push(RoleKeyRequest {
            role: request.role,
            key_type: replacement_type,
            slot: KeySlot::Current,
        });
    }
    wanted.push(RoleKeyRequest {
        role: IdentityKeyRole::Update,
        // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
        key_type: KeyType::Ed25519,
        slot: KeySlot::Successor,
    });
    let committed = match target {
        Target::Update { committed, .. } => committed.clone(),
        Target::Key { .. } => committed_update_key(deps.keys_ks, head).await?,
    };
    // A fresh path for each key (`mint_pending` never re-derives one), so a
    // replacement is never the revoked key's path (§9.3).
    let minted = mint_pending(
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
    let successor = minted
        .iter()
        .find(|k| k.slot == KeySlot::Successor)
        .ok_or_else(|| AppError::Internal("no update successor was minted".into()))?;
    let replacement = minted.iter().find(|k| k.slot == KeySlot::Current);
    let commitment = commitment_of(&successor.public_key_multibase)?;

    let mut changes = Vec::new();
    let mut keys = Vec::new();
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    let document = match target {
        Target::Key {
            key,
            retire,
            remaining,
            schedule,
        } => {
            let relationship = vta_key_roles::registry::registration(key.role)
                .and_then(|r| r.relationship_name())
                .ok_or_else(|| {
                    AppError::Internal(format!("role `{}` has no relationship", key.role))
                })?;
            let added = match replacement {
                Some(r) => Some(RoleKey {
                    role: key.role,
                    key_type: r.key_type,
                    public_key: r
                        .raw_public_key()
                        .map_err(|e| AppError::Internal(format!("a replacement: {e}")))?,
                }),
                None => None,
            };
            let document = revoke_key(
                &head.document,
                &key.verification_method,
                compromised,
                retire.as_ref().map(|r| r.verification_method.as_str()),
                added,
            )?;
            changes.push(json!({
                "op": "revokeKey",
                "role": key.role,
                "keyType": key.key_type,
                "publicKeyMultibase": key.public_key_multibase,
                "verificationMethod": key.verification_method,
                "relationships": [relationship],
            }));
            keys.push(revoked_view(
                key.role,
                key.key_type,
                &key.public_key_multibase,
                Some(&key.verification_method),
                compromised,
                level,
                protection,
            ));
            if let (Some(r), Some(s)) = (retire, schedule) {
                changes.push(json!({
                    "op": "retireKey",
                    "role": r.role,
                    "keyType": r.key_type,
                    "publicKeyMultibase": r.public_key_multibase,
                    "verificationMethod": r.verification_method,
                    "relationships": [relationship],
                }));
                keys.push(retired_view(r, level, protection, None, &s.rotation_id));
            }
            if let Some(r) = replacement {
                changes.push(json!({
                    "op": "addKey",
                    "role": key.role,
                    "keyType": r.key_type,
                    "publicKeyMultibase": r.public_key_multibase,
                    "verificationMethod": format!(
                        "{did}#{}",
                        r.fragment().map_err(|e| AppError::Internal(e.to_string()))?
                    ),
                    "relationships": [relationship],
                }));
                keys.push(role_key_view(
                    did,
                    r,
                    level,
                    false,
                    &commitment,
                    protection,
                )?);
            }
            if remaining + usize::from(replace) == 1 {
                warnings.push("singleKeyRole");
            }
            if key.role == IdentityKeyRole::Attestation {
                warnings.push("attestationReissuanceRequired");
            }
            document
        }
        Target::Update { exposed, .. } => {
            for k in exposed {
                changes.push(json!({
                    "op": "revokeKey",
                    "role": IdentityKeyRole::Update,
                    "keyType": "ed25519",
                    "publicKeyMultibase": k,
                }));
                keys.push(revoked_view(
                    IdentityKeyRole::Update,
                    KeyType::Ed25519,
                    k,
                    None,
                    compromised,
                    level,
                    protection,
                ));
            }
            head.document.clone()
        }
    };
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
        successor,
        level,
        false,
        &commitment,
        protection,
    )?);
    if head.record.server_id == "serverless" {
        warnings.push("selfPublish");
    }

    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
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
        pending_keys: minted.clone(),
    };
    match plans
        .preview_with_id_for(
            draft,
            preview_id.clone(),
            None,
            now,
            DEFAULT_PLAN_TTL_SECS,
            true,
        )
        .await
    {
        Ok(_) => {}
        Err(PreviewError::RotationInProgress) => {
            return Err(conflict(format!(
                "an earlier change of yours to {did} is being applied; wait for it to finish"
            )));
        }
        Err(PreviewError::Outstanding | PreviewError::RevocationPending) => {
            return Err(AppError::Internal(
                "a preview that supersedes was refused as one that does not".into(),
            )
            .into());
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
            "task={} previewId={preview_id} baseVersionId={} role={} revokes={} \
             compromisedSince={} replacement={} reveals={} commits={commitment} \
             alsoRevokes={}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            request.role,
            removed
                .iter()
                .map(|(vm, pk)| if vm.is_empty() {
                    pk.as_str()
                } else {
                    vm.as_str()
                })
                .collect::<Vec<_>>()
                .join(","),
            crate::clock::rfc3339_secs(compromised),
            replace,
            committed.public_key,
            foreign_list(&also_revoked),
        )),
    )
    .await;
    Ok(response)
}

/// Apply the plan `preview_id`: the entry publishes the plan's own document,
/// the one the approver was shown (CONVENTIONS §6.1 item 1), past every other
/// plan in flight ([`ChangePurpose::CompromiseRevocation`]).
#[allow(clippy::too_many_arguments)]
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    target: &Target,
    seen: &mut Seen,
) -> Result<KeyRoleRevoke, KeyRoleRevokeError> {
    let digest = digest(request)?;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: step_up(request.role, level),
        authority: key_role_append::EntryAuthority::RoleKey,
        holder_break: None,
    };
    let change = |plan: &Plan| match plan.preview.get("document") {
        Some(doc) if doc.is_object() => Ok(EntryChange {
            document: Some(doc.clone()),
        }),
        _ => Err(AppError::Internal(
            "the plan holds no document to publish".into(),
        )),
    };
    let (plan, appended) = match key_role_append::claim_and_append_for(
        deps,
        auth,
        args,
        ChangePurpose::CompromiseRevocation,
        change,
        CHANNEL,
    )
    .await
    {
        Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
            // Its step-up is asked for now: from here a routine preview of
            // this caller's never supersedes it (`RevocationPending`); a dry
            // run never asked for one does not block them (#3279 re-review,
            // R6).
            PlanStore::new(deps.plans_ks)
                .mark_step_up_held(&plan.preview_id, crate::clock::now_secs())
                .await?;
            return Ok(KeyRoleRevoke::AwaitingStepUp(plan));
        }
        Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
        Err(e) => return Err(apply_error(e, request.did)),
    };
    let did = &appended.entry.did;
    let version = &appended.entry.version_id;
    let protection = derived_protection(deps.config);
    let compromised = request.compromised_since;
    let commitment = appended.entry.successor_commitment.clone();
    let mut keys = Vec::new();
    let mut response = json!({
        "did": request.did,
        "outcome": "applied",
        "newVersionId": version,
        "publication": key_role_append::publication(&appended),
    });
    match target {
        Target::Key {
            key,
            schedule,
            retire,
            ..
        } => {
            keys.push(revoked_view(
                key.role,
                key.key_type,
                &key.public_key_multibase,
                Some(&key.verification_method),
                compromised,
                level,
                protection,
            ));
            if let (Some(r), Some(s)) = (retire, schedule) {
                keys.push(retired_view(
                    r,
                    level,
                    protection,
                    Some(version),
                    &s.rotation_id,
                ));
            }
            if let Some(s) = schedule {
                // The rotation the revocation superseded, recorded `aborted`
                // (§6.4): both its rows ended in the activating batch.
                let (predecessors, successors) = match s.side {
                    ScheduleSide::Predecessor => (
                        vec![key.verification_method.clone()],
                        vec![s.counterpart.clone()],
                    ),
                    _ => (
                        vec![s.counterpart.clone()],
                        vec![key.verification_method.clone()],
                    ),
                };
                response["rotation"] = json!({
                    "rotationId": s.rotation_id,
                    "role": key.role,
                    "kind": "planned",
                    "state": "aborted",
                    "startedInVersionId": s.started_in_version_id,
                    "endedInVersionId": version,
                    "endedAt": rfc3339(crate::clock::now_secs()),
                    "cacheHorizonAt": rfc3339(s.cache_horizon_at),
                    "activatesAt": rfc3339(s.switch_at),
                    "overlapUntil": rfc3339(s.overlap_until),
                    "autoRetire": s.auto_retire,
                    "predecessors": predecessors,
                    "successors": successors,
                    "initiatedBy": auth.did,
                });
            }
        }
        Target::Update { exposed, .. } => {
            for k in exposed {
                keys.push(revoked_view(
                    IdentityKeyRole::Update,
                    KeyType::Ed25519,
                    k,
                    None,
                    compromised,
                    level,
                    protection,
                ));
            }
        }
    }
    for k in &plan.pending_keys {
        let mut view = role_key_view(did, k, level, true, &commitment, protection)?;
        if view["state"] == "active" {
            view["publishedInVersionId"] = json!(version);
            seen.replaced = true;
        }
        keys.push(view);
    }
    response["keys"] = json!(keys);
    // The applied revocation itself is alerted once, by
    // `revoke_key_role_key` (#3279 review, N3); each record outside the
    // identity it revoked is audited by whoever completed the plan
    // (`role_keys::audit_compromised_revoked`, R5).
    Ok(KeyRoleRevoke::Applied(response))
}

/// An apply that applied nothing, as `vta/dids/keys/revoke` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleRevokeError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRoleRevokeError::Denied("the step-up bound to this preview was declined".into())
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
    fn test_refuse_mlkem1024_names_what_as_unsupported_key_type() {
        match refuse_mlkem1024("the replacement", KeyType::Mlkem1024) {
            Err(KeyRoleRevokeError::Refused {
                code, message: why, ..
            }) => {
                assert_eq!(code, "vta/dids:unsupportedKeyType");
                assert!(
                    why.contains("the replacement") && why.contains("mlkem1024"),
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
