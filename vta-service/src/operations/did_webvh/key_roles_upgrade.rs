//! `vta/dids/upgrade/1.1` and `1.2` under the did:webvh profile (key-roles
//! plan, step 8c; `vta/dids/upgrade/1.2`, *Conformance*; CONVENTIONS §3.5,
//! §4, §6, §7, §9.1, §12).
//!
//! A level-1 identity — one key in `authentication` and `assertionMethod`,
//! as every DID created before key roles has — is raised to level 2 in place,
//! by one log entry, without its identifier changing. Two requests bound by a
//! preview plan, as every change is:
//!
//! 1. **The preview** (no `previewId`, or `dryRun`): a super-admin's only
//!    (§7). The identity's level is established as a verifier would
//!    (VTI-KEY-199) and `toLevel` must be higher
//!    (`vta/dids:assuranceLevelMismatch`); the method must be eligible
//!    (`vta/dids:methodNotEligible`). The layout — or the default: one
//!    `attestation` key and one `operational` key of the level-1 key's
//!    algorithm and one `x25519` `messaging` key — is **minted** then, at
//!    level 2's origins (derived), with the routine update successor, through
//!    `mint_pending` and `key_custody::mint_role_key`; the document is
//!    **rendered** from them with `keyAssurance: {level: 2}`, every member
//!    other than the keys kept. The single key is settled as `previousKeys`
//!    says: retired (removed), revoked (kept with `revoked` set to
//!    `compromisedSince`), or kept as the `operational` key and nothing else.
//!    An ML-KEM-1024 key-agreement key is never dropped with nothing in its
//!    place: under `retire` and `keep` it is carried into `messaging` where
//!    this VTA holds it, and otherwise a fresh one is minted there, so a
//!    `didcomm/v2;env=pq-hybrid` advertisement stays served; one the raised
//!    document cannot serve is taken out (CONVENTIONS §14 item 8).
//!    Nothing is signed.
//! 2. **The apply** (the same request with the `previewId`), held for the
//!    plan-bound step-up (§6.5: MUST for a raise): the plan is claimed and its
//!    own document is published by an entry signed by the **level-1 head's
//!    own update key**, the one key no role holds. That key is admitted by
//!    `key_custody::require_raise_key_use` as `KeyUse::RaiseEntry`, once,
//!    only while the head is level 1 (`key_role_append::EntryAuthority`); the
//!    entry commits the routine successor, so the change authority moves to a
//!    level-2 key in the same entry, and the level-1 key's webvh handles are
//!    superseded once it is committed.
//!
//! **Level 3 is refused.** Its `attestation` and update keys are generated
//! under a role-key KEK this build does not hold, so a raise to it is
//! `vta/dids:unsupportedKeyType`, as a level-3 creation is — after the checks
//! that hold whatever the custody (`toLevel` higher, a recovery commitment
//! only at level 3). A level-2 identity can therefore not be raised at all
//! yet: its only higher level is 3.
//!
//! **Method parameters** are refused as `vta/dids/update` refuses them
//! (`vta/dids:methodParameterUnsupported`): a preview cannot show their
//! change (design note, step 8b).
//!
//! **What the node re-signs** (`followUp`, VTI-KEY-149) is not reported: this
//! VTA's signing record holds which key signed and for whom, not what the
//! signed bytes were, so it cannot count the status lists or artefacts the
//! replaced key signed (design note, step 8c-iii).
//!
//! Every outcome is audited `did.upgrade` — applied, held, or refused with its
//! code (CONVENTIONS §12), every refusal alerted — and a stored preview
//! `did.keys.preview`.

use serde_json::{Value, json};
use std::time::SystemTime;
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::role_keys::{KeySlot, PendingKey, PendingMaterial, RoleKeyRequest};
use vta_key_roles::{Assurance, render};
use vta_key_roles::{RevokedKey, RoleKey, key_type_of_multikey};
use vta_sdk::key_assurance::{KeyAssuranceLevel, establish_levels};
use vta_sdk::keys::KeyOrigin;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::holder_guard::{self, AcknowledgedBreak, Break, Family, redeliver_after};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, ChangePurpose, EntryAuthority,
    EntryChange, IdentityHead, commitment_of, read_head, refuse_in_flight_for,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::mint_pending;
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::webvh_store;

/// The audit action of a raise (CONVENTIONS §12).
pub const DID_UPGRADE_ACTION: &str = "did.upgrade";

const CHANNEL: &str = "trust-task";
/// `vta did-mgmt dids upgrade` (`offline_key_change`): the held-key guard and
/// the step-up are left to the operator.
pub(super) const OFFLINE_CHANNEL: &str = "vta-cli-offline";

/// What a refusal to raise the VTA's own identity at an earlier version says,
/// on the wire and in the audit row: only `vta/dids/upgrade/1.3` and 1.5 raise
/// it — the ones whose `_shared` (0.4, 0.6) names the ML-KEM-1024 key the raise
/// carries into `messaging` (VTI-KEY-147).
pub(crate) const OWN_IDENTITY_UPGRADE_REFUSAL: &str = "the VTA's own identity is raised only by vta/dids/upgrade/1.5 or \
     vta/dids/upgrade/1.3, which name every key it holds (its ML-KEM-1024 key among \
     them) and carry them into the raised document: send the same request as \
     https://trusttasks.org/spec/vta/dids/upgrade/1.5 (VTI-KEY-147)";

/// What a refusal to start raising the VTA's own identity while another
/// change of its keys is settling says (#3342 review, L2).
pub(crate) const OWN_IDENTITY_KEYS_SETTLING: &str = "the VTA's own keys are still settling — a \
     rotation of its own DID is pending, or its switch to the keys its document lists is owed \
     — and its identity is not raised over that: wait until GET /readyz answers 200, then \
     preview the raise again (VTI-KEY-147, VTI-KEY-125)";

/// The built-in template whose key roles the VTA's own identity is raised to
/// (VTI-KEY-196): the layout a new VTA is created with.
pub(crate) const OWN_IDENTITY_TEMPLATE: &str = "vta-key-roles";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";
const ASSURANCE_LEVEL_MISMATCH: &str = "vta/dids:assuranceLevelMismatch";
const NOT_APPLICABLE_TO_ROLE: &str = "vta/dids:notApplicableToRole";
/// The raise would leave a service of the identity with no key to serve it
/// (CONVENTIONS §22.6).
const CAPABILITY_STRANDED: &str = "vta/dids:capabilityStranded";
const COMPROMISE_TIME_IN_FUTURE: &str = "vta/dids/upgrade:compromiseTimeInFuture";

/// What a raise request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleUpgrade {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied, `outcome: "applied"`.
    Applied(Value),
}

/// What a raise request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleUpgradeError {
    /// A code `vta/dids/upgrade` declares, in every served version.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: not a super-admin, or the plan's step-up was
    /// declined.
    Denied(String),
    /// The apply signed and held its entry and published it, and the
    /// hosting service did not confirm it: nothing more is changed until it
    /// does, and the same request resumes it. Answered as `conflict`; for the
    /// VTA's own identity only; its supervisor settles the raise
    /// (`own_raise::settle`).
    Unconfirmed(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl std::fmt::Display for KeyRoleUpgradeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, message, .. } => write!(f, "{code}: {message}"),
            Self::Denied(why) | Self::Unconfirmed(why) => f.write_str(why),
            Self::App(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KeyRoleUpgradeError {}

impl From<AppError> for KeyRoleUpgradeError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A held-key refusal as the request's version takes it: the declared code
/// with its `details` on a `vta/dids/_shared/0.6` §22 version, the conflict
/// before it (`holder_guard`).
impl From<holder_guard::CheckError> for KeyRoleUpgradeError {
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

impl From<KeyRoleRefusal> for KeyRoleUpgradeError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

impl From<vta_key_roles::role_keys::RoleKeyRefusal> for KeyRoleUpgradeError {
    fn from(r: vta_key_roles::role_keys::RoleKeyRefusal) -> Self {
        refused(r.code(), r.to_string())
    }
}

impl From<crate::operations::dids::role_keys::MintError> for KeyRoleUpgradeError {
    fn from(e: crate::operations::dids::role_keys::MintError) -> Self {
        use crate::operations::dids::role_keys::MintError;
        match e {
            MintError::Refused(r) => r.into(),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<vta_key_roles::RenderError> for KeyRoleUpgradeError {
    fn from(e: vta_key_roles::RenderError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None => Self::App(AppError::Internal(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleUpgradeError {
    KeyRoleUpgradeError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRoleUpgradeError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

/// `vta/dids/upgrade/1.1` or `1.2` for `auth`. `raw` has already been read
/// against the task's schema; `issued_at` is the request's, against which
/// `compromisedSince` is judged.
pub async fn upgrade_identity(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    issued_at: Option<SystemTime>,
    raw: &Value,
) -> Result<KeyRoleUpgrade, KeyRoleUpgradeError> {
    upgrade_from(deps, stores, auth, type_uri, issued_at, raw, CHANNEL).await
}

/// [`upgrade_identity`], asked for over `channel`.
pub(super) async fn upgrade_from(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    issued_at: Option<SystemTime>,
    raw: &Value,
    channel: &'static str,
) -> Result<KeyRoleUpgrade, KeyRoleUpgradeError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let outcome = upgrade(deps, stores, auth, type_uri, issued_at, did, raw, channel).await;
    let to_level = raw.get("toLevel").and_then(Value::as_u64).unwrap_or(0);
    let previous = raw
        .get("previousKeys")
        .and_then(Value::as_str)
        .unwrap_or("");
    let (result, detail) = match &outcome {
        Ok(KeyRoleUpgrade::Applied(r)) => (
            "success",
            format!(
                "toLevel={to_level} previousKeys={previous} previewId={} newVersionId={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or(""),
            ),
        ),
        Ok(KeyRoleUpgrade::Previewed { held: true, .. } | KeyRoleUpgrade::AwaitingStepUp(_)) => (
            "pending",
            format!("toLevel={to_level} previousKeys={previous} held for the plan-bound step-up"),
        ),
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return outcome,
        Err(KeyRoleUpgradeError::Refused { code, .. }) => (
            "denied",
            format!("toLevel={to_level} previousKeys={previous} code={code}"),
        ),
        Err(KeyRoleUpgradeError::Denied(_)) => (
            "denied",
            format!("toLevel={to_level} previousKeys={previous} code=permissionDenied"),
        ),
        Err(KeyRoleUpgradeError::App(AppError::Conflict(m)))
            if m == OWN_IDENTITY_UPGRADE_REFUSAL =>
        {
            (
                "denied",
                format!(
                    "toLevel={to_level} previousKeys={previous} code=taskFailed reason=ownIdentity"
                ),
            )
        }
        Err(KeyRoleUpgradeError::Unconfirmed(m)) => {
            ("failure", format!("toLevel={to_level} error={m}"))
        }
        Err(KeyRoleUpgradeError::App(e)) => ("failure", format!("toLevel={to_level} error={e}")),
    };
    // A raise replaces the keys that sign the identity's credentials and moves
    // its change authority: a refused one is a row an incident review reads
    // first (CONVENTIONS §12).
    if result == "denied" {
        tracing::warn!(
            security_alert = true,
            actor = %auth.did,
            did,
            detail = %detail,
            "a key assurance raise was refused"
        );
    }
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_UPGRADE_ACTION,
        &auth.did,
        Some(did),
        result,
        Some(channel),
        None,
        Some(&detail),
    )
    .await;
    outcome
}

/// What becomes of the keys the raise replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviousKeys {
    Retire,
    Revoke(SystemTime),
    Keep,
}

impl Request<'_> {
    /// A raise that revokes the replaced keys for compromise
    /// (`previousKeys: revoke` with `compromisedSince`) is a revocation for
    /// compromise: no pending change blocks it, which it supersedes
    /// (VTI-KEY-182).
    fn purpose(&self) -> ChangePurpose {
        match self.previous {
            PreviousKeys::Revoke(_) => ChangePurpose::CompromiseRevocation,
            PreviousKeys::Retire | PreviousKeys::Keep => ChangePurpose::Routine,
        }
    }

    fn offline(&self) -> bool {
        self.channel == OFFLINE_CHANNEL
    }

    /// Whether the raise waits for its plan-bound step-up.
    fn step_up(&self) -> bool {
        !self.offline() && requires_bound_step_up(KeyChange::Upgrade, self.to_level)
    }
}

/// The request, read.
struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    to_level: KeyAssuranceLevel,
    previous: PreviousKeys,
    layout: Option<Vec<(IdentityKeyRole, Vec<KeyType>)>>,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
    channel: &'static str,
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    issued_at: Option<SystemTime>,
    channel: &'static str,
) -> Result<Request<'a>, KeyRoleUpgradeError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let to_level = raw
        .get("toLevel")
        .and_then(Value::as_u64)
        .and_then(KeyAssuranceLevel::from_number)
        .ok_or_else(|| AppError::Validation("toLevel: 2 or 3".into()))?;
    let compromised = match s("compromisedSince") {
        None => None,
        Some(t) => Some(
            affinidi_time::parse_rfc3339(t)
                .map_err(|e| AppError::Validation(format!("compromisedSince: {e}")))?,
        ),
    };
    let previous = match (s("previousKeys"), compromised) {
        (Some("retire"), None) => PreviousKeys::Retire,
        (Some("keep"), None) => PreviousKeys::Keep,
        (Some("revoke"), Some(at)) => {
            // VTI-KEY-121: never later than the request.
            let now = issued_at.unwrap_or_else(crate::clock::now);
            if at > now {
                return Err(refused(
                    COMPROMISE_TIME_IN_FUTURE,
                    format!(
                        "compromisedSince {} is later than the request ({})",
                        crate::clock::rfc3339_secs(at),
                        crate::clock::rfc3339_secs(now)
                    ),
                ));
            }
            PreviousKeys::Revoke(at)
        }
        (Some("revoke"), None) => {
            return Err(AppError::Validation(
                "compromisedSince is required when previousKeys is `revoke`".into(),
            )
            .into());
        }
        (Some(_), Some(_)) => {
            return Err(AppError::Validation(
                "compromisedSince is given only when previousKeys is `revoke`".into(),
            )
            .into());
        }
        _ => {
            return Err(AppError::Validation("previousKeys: retire, revoke or keep".into()).into());
        }
    };
    let layout = match raw.get("layout") {
        None => None,
        Some(v) => {
            let entries: Vec<Value> = serde_json::from_value(v.clone())
                .map_err(|e| AppError::Validation(format!("layout: {e}")))?;
            let mut out = Vec::with_capacity(entries.len());
            for e in entries {
                let role: IdentityKeyRole = serde_json::from_value(e["role"].clone())
                    .map_err(|e| AppError::Validation(format!("layout role: {e}")))?;
                let algorithms: Vec<KeyType> = serde_json::from_value(e["algorithms"].clone())
                    .map_err(|e| AppError::Validation(format!("layout algorithms: {e}")))?;
                out.push((role, algorithms));
            }
            Some(out)
        }
    };
    Ok(Request {
        raw,
        type_uri,
        did,
        to_level,
        previous,
        layout,
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
        channel,
    })
}

/// `methodParameters` as `vta/dids/update` takes them: validated against the
/// profile's `UpdateParameters`, then every member refused, because a preview
/// cannot show a change of them (VTI-KEY-180; design note, step 8b).
fn refuse_method_parameters(
    raw: &Value,
    profile: &vta_key_roles::MethodProfile,
) -> Result<(), KeyRoleUpgradeError> {
    let params = raw.get("methodParameters");
    profile.validate_update_parameters(params)?;
    if let Some(Value::Object(members)) = params
        && let Some((name, _)) = members.iter().find(|(_, v)| !v.is_null())
    {
        return Err(KeyRoleRefusal::MethodParameterUnsupported {
            reason: format!(
                "`{name}`: the preview a step-up approves cannot yet show a change of method \
                 parameters, and this VTA applies no change the approver cannot see \
                 (VTI-KEY-180)"
            ),
        }
        .into());
    }
    Ok(())
}

/// The identity's level as a verifier establishes it over the whole log
/// (VTI-KEY-199).
fn established_level(head: &IdentityHead, did: &str) -> Result<KeyAssuranceLevel, AppError> {
    let state = super::update::state_from_jsonl_pub(&head.log)
        .map_err(|e| AppError::Internal(format!("read the log of {did}: {e}")))?;
    let history = vta_sdk::key_assurance::webvh::history(&state)
        .map_err(|e| AppError::Internal(format!("read the history of {did}: {e}")))?;
    Ok(establish_levels(&history)
        .last()
        .map(|l| l.level())
        .unwrap_or(KeyAssuranceLevel::SingleKey))
}

#[allow(clippy::too_many_arguments)]
async fn upgrade(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    issued_at: Option<SystemTime>,
    did: &str,
    raw: &Value,
    channel: &'static str,
) -> Result<KeyRoleUpgrade, KeyRoleUpgradeError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    // §7: a raise mints `attestation` keys and moves the update authority —
    // a super-admin's cells.
    if !auth.is_super_admin() {
        return Err(KeyRoleUpgradeError::Denied(format!(
            "raising the key assurance level of {did} needs the super-admin role"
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
        return Err(KeyRoleUpgradeError::Denied(why));
    }
    let profile = vta_key_roles::require_eligible(summary.method)?;
    if !matches!(summary.method, "webvh" | "scid:vh") {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: summary.method.to_string(),
            missing: None,
        }
        .into());
    }
    let request = read_request(raw, type_uri, did, issued_at, channel)?;
    let Some(log_did) = webvh_store::log_did_for(deps.webvh_ks, did).await? else {
        return Err(not_found(did));
    };
    // The VTA's own identity is raised in place (VTI-KEY-147, decision B:
    // opt-in), only at 1.3: the raised document carries every key it holds,
    // and its ML-KEM-1024 key is named only from `_shared/0.4`. What the raise
    // does to the running VTA — the level-1 keys refused from the publish,
    // the level-2 keys switched in once it is confirmed — is `own_raise`'s.
    let own = super::key_roles_rotate::is_own_identity(deps, did, &log_did).await?;
    if own && !speaks_shared_0_4(request.type_uri) {
        return Err(KeyRoleUpgradeError::App(AppError::Conflict(
            OWN_IDENTITY_UPGRADE_REFUSAL.into(),
        )));
    }
    // Never started over another change of the own keys still settling: an
    // own rotation's completion would promote successors the raised document
    // does not list, and an owed switch has not yet installed what the
    // document lists (#3342 review, L2). A raise already in flight is resumed.
    if own
        && let Some(vta_did) = deps.config.vta_did.as_deref()
        && !crate::operations::own_identity::own_raise_in_flight(vta_did)
        && (super::update::own_rotation_pending(vta_did)
            || crate::operations::own_key_switch::switch_owed(vta_did))
    {
        return Err(KeyRoleUpgradeError::App(AppError::Conflict(
            OWN_IDENTITY_KEYS_SETTLING.into(),
        )));
    }
    let Some(head) = read_head(deps.webvh_ks, &log_did).await? else {
        return Err(not_found(did));
    };
    // Another owner's change to make (VTI-KEY-226): at the preview and again
    // at the apply.
    holder_guard::check_owner(deps.webvh_ks, &log_did, type_uri).await?;
    // A raise replaces every level-1 key in the entry that publishes the new
    // ones — the key-agreement key a holder outside this VTA decrypts with
    // included — so it strands that holder until it reloads (VTI-KEY-233,
    // VTI-KEY-231; `holder_guard`). At the preview and again at the apply.
    // The VTA's own identity is its own holder (`own_raise`).
    let brk = raise_break(request.previous);
    let holder_break = if own {
        None
    } else if request.offline() {
        // The one raise `check` does not judge. It would refuse the connected
        // mediator whatever is acknowledged, as its keys cannot be delivered
        // over the connection the raise cuts. The operator of the stopped VTA
        // delivers them, and answers for the break (`offline_key_change`).
        let stores = deps.guard_stores();
        Some(holder_guard::answered_offline(stores, auth, did, &log_did, brk).await?)
    } else {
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
        .await?
    };

    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run) {
        // The plan binds this request to the version it was computed against
        // (§6.1 item 2) and to the document it computed.
        return apply(
            deps,
            auth,
            &request,
            &head,
            preview_id,
            own,
            holder_break.as_ref(),
        )
        .await;
    }

    // Item 1: the level as a verifier establishes it; never lowered, never
    // restated.
    let from = established_level(&head, did)?;
    if request.to_level <= from {
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            format!(
                "{did} is at key assurance level {}; a raise is to a higher level, and a level \
                 is never lowered",
                from.number()
            ),
        ));
    }
    if raw.get("recoveryCommitment").is_some() && request.to_level != KeyAssuranceLevel::Recoverable
    {
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            "a recovery commitment is given only for a raise to level 3",
        ));
    }
    if request.to_level == KeyAssuranceLevel::Recoverable {
        // Level 3's keys are generated under a role-key KEK this build does
        // not hold: it cannot mint for the role's custody at that level.
        return Err(refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "this VTA cannot yet hold level-3 keys (generated, under a role-key KEK), so it \
                 cannot raise {did} to level 3"
            ),
        ));
    }
    // From here the raise is 1 → 2. The head must be the single-key form,
    // which is what the level-1 key's one admission signs against.
    if !vta_key_roles::is_single_key_identity(&head.document) {
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            format!("{did} is not a single-key identity, so it is not raised from level 1"),
        ));
    }
    refuse_method_parameters(raw, profile)?;
    if let Some(expected) = request.expected_version_id
        && expected != head.version_id
    {
        return Err(refused(
            VERSION_CONFLICT,
            format!(
                "{did} is at {}, not {expected}; read it again and preview the raise again",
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
        own,
    )
    .await?;
    Ok(KeyRoleUpgrade::Previewed {
        held: !request.dry_run && request.step_up(),
        response,
    })
}

/// What a raise does to a holder's keys, by what becomes of the replaced
/// ones.
fn raise_break(previous: PreviousKeys) -> Break {
    match previous {
        // Every level-1 key revoked, and the holder holds none of the new
        // ones: the last key of every role (VTI-KEY-230).
        PreviousKeys::Revoke(_) => Break::LastKey {
            what: "a raise with `previousKeys: revoke` revokes every level-1 key in one entry"
                .into(),
        },
        PreviousKeys::Retire | PreviousKeys::Keep => Break::Planned {
            what: "a raise replaces its level-1 keys, its key-agreement key included, in the \
                   entry that publishes the new ones"
                .into(),
            safe: redeliver_after("a raise"),
        },
    }
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleUpgradeError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

fn in_progress(why: impl Into<String>) -> KeyRoleUpgradeError {
    refused(ROTATION_IN_PROGRESS, why)
}

/// A method the level-1 document defines, every one of which the raise
/// replaces: its single key — the one in `authentication` — and any other
/// it lists (a `keyAgreement` key, say).
struct PreviousKey {
    id: String,
    public_key_multibase: String,
    key_type: KeyType,
    /// Listed in `authentication`: the single key `keep` keeps.
    authenticates: bool,
}

fn previous_keys(document: &Value, did: &str) -> Result<Vec<PreviousKey>, KeyRoleUpgradeError> {
    let mut out = Vec::new();
    for vm in document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let id = vm.get("id").and_then(Value::as_str).unwrap_or_default();
        let id = if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        };
        let Some(pkmb) = vm.get("publicKeyMultibase").and_then(Value::as_str) else {
            return Err(AppError::Validation(format!(
                "{id} carries no publicKeyMultibase; this VTA settles only Multikey methods"
            ))
            .into());
        };
        let key_type = key_type_of_multikey(pkmb).ok_or_else(|| {
            AppError::Validation(format!(
                "{id}: a key of an algorithm this VTA does not hold"
            ))
        })?;
        let authenticates = document
            .get("authentication")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|e| e.as_str().or_else(|| e.get("id").and_then(Value::as_str)))
            .any(|r| r == id || (r.starts_with('#') && format!("{did}{r}") == id));
        out.push(PreviousKey {
            id,
            public_key_multibase: pkmb.to_string(),
            key_type,
            authenticates,
        });
    }
    if out.is_empty() {
        return Err(AppError::Validation(format!("{did} defines no verification method")).into());
    }
    Ok(out)
}

/// `vta/dids/upgrade/1.1` speaks `vta/dids/_shared/0.2`, whose `KeyType` has
/// no `mldsa87`, and 1.1 and 1.2 speak no `_shared` with `mlkem1024`: a
/// response settling such a key cannot name it, so the raise is refused before
/// anything is minted or a plan stored.
/// Whether `type_uri` speaks `vta/dids/_shared` 0.4 or later — 1.3, or 1.5
/// (`_shared` 0.6, with the held-key acknowledgement) — and so names an
/// ML-KEM-1024 key.
fn speaks_shared_0_4(type_uri: &str) -> bool {
    type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3
        || type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5
}

fn refuse_unlisted_key_type(
    request: &Request<'_>,
    previous: &[PreviousKey],
) -> Result<(), KeyRoleUpgradeError> {
    #[allow(deprecated)] // 1.1 is still served
    let before_shared_0_3 = request.type_uri == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_1;
    let before_shared_0_4 = !speaks_shared_0_4(request.type_uri);
    let unlisted = previous.iter().find(|p| {
        (before_shared_0_3 && p.key_type == KeyType::Mldsa87)
            || (before_shared_0_4 && p.key_type == KeyType::Mlkem1024)
    });
    if let Some(p) = unlisted {
        return Err(refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "{} is a {} key, which {} cannot name; raise it with a later version",
                p.id, p.key_type, request.type_uri
            ),
        ));
    }
    Ok(())
}

/// The roles and algorithms to mint (item 2): the layout, or the default —
/// one `attestation` key and one `operational` key of the level-1 key's
/// algorithm, and one `x25519` `messaging` key. `keep` mints no other
/// `operational` key of the kept key's algorithm. `mint_ml_kem`: the level-1
/// document's ML-KEM-1024 capability is not carried by a kept key, so a fresh
/// `mlkem1024` `messaging` key is minted, unless the layout names one.
fn layout_to_mint(
    request: &Request<'_>,
    own_layout: Option<Vec<(IdentityKeyRole, Vec<KeyType>)>>,
    level_one: KeyType,
    mint_ml_kem: bool,
) -> Result<Vec<RoleKeyRequest>, KeyRoleUpgradeError> {
    let layout = own_layout
        .or_else(|| request.layout.clone())
        .unwrap_or_else(|| {
            vec![
                (IdentityKeyRole::Attestation, vec![level_one]),
                (IdentityKeyRole::Operational, vec![level_one]),
                (IdentityKeyRole::Messaging, vec![KeyType::X25519]),
            ]
        });
    let has = |role| layout.iter().any(|(r, a)| *r == role && !a.is_empty());
    if let Some((role, _)) = layout
        .iter()
        .find(|(r, _)| matches!(r, IdentityKeyRole::Update | IdentityKeyRole::Authenticator))
    {
        return Err(refused(
            NOT_APPLICABLE_TO_ROLE,
            format!("a raise's layout does not name `{role}` keys"),
        ));
    }
    if !has(IdentityKeyRole::Operational) || !has(IdentityKeyRole::Messaging) {
        return Err(refused(
            NOT_APPLICABLE_TO_ROLE,
            "a raise's layout names `operational` and `messaging` keys",
        ));
    }
    let mut requests = Vec::new();
    for (role, algorithms) in layout {
        for key_type in algorithms {
            if request.previous == PreviousKeys::Keep
                && role == IdentityKeyRole::Operational
                && key_type == level_one
            {
                continue;
            }
            requests.push(RoleKeyRequest {
                role,
                key_type,
                slot: KeySlot::Current,
            });
        }
    }
    if mint_ml_kem
        && !requests
            .iter()
            .any(|r| r.role == IdentityKeyRole::Messaging && r.key_type == KeyType::Mlkem1024)
    {
        requests.push(RoleKeyRequest {
            role: IdentityKeyRole::Messaging,
            key_type: KeyType::Mlkem1024,
            slot: KeySlot::Current,
        });
    }
    requests.push(RoleKeyRequest {
        role: IdentityKeyRole::Update,
        // did:webvh's update authority signs eddsa-jcs-2022 log proofs.
        key_type: KeyType::Ed25519,
        slot: KeySlot::Successor,
    });
    Ok(requests)
}

/// A level-1 key kept in `role` — the single key as the `operational` key,
/// or the VTA's own ML-KEM-1024 key carried into `messaging` — its own record,
/// as this VTA derived it, carried into the plan with its recorded derivation
/// path so activation binds it to the role.
async fn kept_key(
    deps: &AppendDeps<'_>,
    context_id: &str,
    previous: &PreviousKey,
    role: IdentityKeyRole,
) -> Result<PendingKey, KeyRoleUpgradeError> {
    let cannot = || {
        refused(
            vta_key_roles::UNSUPPORTED_KEY_TYPE,
            format!(
                "{} is not held here as a derived key in context `{context_id}`, so it cannot be \
                 kept in the `{role}` role's custody; retire or revoke it",
                previous.id
            ),
        )
    };
    held_key(deps, context_id, previous, role)
        .await?
        .ok_or_else(cannot)
}

/// [`kept_key`], or `None` where this VTA does not hold `previous` as a
/// derived key in `context_id` it can carry.
async fn held_key(
    deps: &AppendDeps<'_>,
    context_id: &str,
    previous: &PreviousKey,
    role: IdentityKeyRole,
) -> Result<Option<PendingKey>, KeyRoleUpgradeError> {
    // Scoped to the identity's context and active: a key of another context
    // with the same public half is never reached.
    let Some(record) = crate::operations::keys::find_key_by_public_multibase_in_context(
        deps.keys_ks,
        &previous.public_key_multibase,
        context_id,
    )
    .await?
    .filter(|r| r.origin == KeyOrigin::Derived) else {
        return Ok(None);
    };
    // The seed generation it was derived from: a record naming none cannot be
    // re-derived by a pending key, which always names one.
    let Some(seed_id) = record.seed_id else {
        return Ok(None);
    };
    Ok(Some(PendingKey {
        role: role.to_string(),
        slot: KeySlot::Current,
        key_type: previous.key_type,
        public_key_multibase: previous.public_key_multibase.clone(),
        material: PendingMaterial::Derived {
            context_id: context_id.to_string(),
            derivation_path: record.derivation_path.clone(),
            seed_id,
        },
        label: record.label.clone(),
        switch: None,
    }))
}

/// The key roles of [`OWN_IDENTITY_TEMPLATE`] but `update` (the raise's own
/// successor), as a raise's layout reads.
fn own_identity_layout() -> Result<Vec<(IdentityKeyRole, Vec<KeyType>)>, KeyRoleUpgradeError> {
    let template = vta_sdk::did_templates::load_embedded(OWN_IDENTITY_TEMPLATE)
        .map_err(|e| AppError::Internal(format!("{OWN_IDENTITY_TEMPLATE}: {e}")))?;
    let roles = template.key_roles.ok_or_else(|| {
        AppError::Internal(format!("{OWN_IDENTITY_TEMPLATE} declares no key roles"))
    })?;
    let mut out = Vec::new();
    for layout in roles {
        let v = serde_json::to_value(&layout)
            .map_err(|e| AppError::Internal(format!("{OWN_IDENTITY_TEMPLATE}: {e}")))?;
        let role: IdentityKeyRole = serde_json::from_value(v["role"].clone())
            .map_err(|e| AppError::Internal(format!("{OWN_IDENTITY_TEMPLATE} role: {e}")))?;
        if role == IdentityKeyRole::Update {
            continue;
        }
        let algorithms: Vec<KeyType> = serde_json::from_value(v["algorithms"].clone())
            .map_err(|e| AppError::Internal(format!("{OWN_IDENTITY_TEMPLATE} algorithms: {e}")))?;
        out.push((role, algorithms));
    }
    Ok(out)
}

/// Mint the layout and the successor, render the document, and hold the plan.
///
/// The VTA's own identity (`own`) is raised to [`OWN_IDENTITY_TEMPLATE`]'s
/// layout, the one a new VTA is created with (VTI-KEY-196); a different
/// layout is refused. Its ML-KEM-1024 key-agreement keys are carried into
/// `messaging` with their recorded derivation paths (VTI-KEY-147,
/// VTI-KEY-150), not retired and minted again: the mediator and every
/// sender encapsulating to them keep working. Under `previousKeys: revoke`
/// they are revoked with the rest, and a fresh one is minted.
#[allow(clippy::too_many_arguments)]
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    context_id: &str,
    method: &str,
    own: bool,
) -> Result<Value, KeyRoleUpgradeError> {
    let did = &head.record.did;
    let to = request.to_level;
    let plans = PlanStore::new(deps.plans_ks);
    refuse_in_flight_for(&plans, did, &auth.did, None, request.purpose())
        .await
        .map_err(in_progress)?;
    let previous = previous_keys(&head.document, did)?;
    refuse_unlisted_key_type(request, &previous)?;
    let signing: Vec<&PreviousKey> = previous.iter().filter(|p| p.authenticates).collect();
    let [single] = signing.as_slice() else {
        return Err(AppError::Validation(format!(
            "{did} lists {} keys in `authentication`; a single-key identity lists one",
            signing.len()
        ))
        .into());
    };
    let level_one = single.key_type;
    let kept = match request.previous {
        PreviousKeys::Keep => {
            Some(kept_key(deps, context_id, single, IdentityKeyRole::Operational).await?)
        }
        _ => None,
    };
    let own_layout = if own {
        let template = own_identity_layout()?;
        if request
            .layout
            .as_ref()
            .is_some_and(|asked| *asked != template)
        {
            return Err(refused(
                NOT_APPLICABLE_TO_ROLE,
                format!(
                    "this VTA's own identity is raised to the `{OWN_IDENTITY_TEMPLATE}` layout a \
                     new VTA is created with (VTI-KEY-196); send the request without `layout`"
                ),
            ));
        }
        Some(template)
    } else {
        None
    };
    // The post-quantum key agreement capability is carried across, never
    // dropped: a level-1 document's ML-KEM-1024 keys are what its
    // `didcomm/v2;env=pq-hybrid` advertisement needs, and the raise keeps every
    // member but the keys (design note did-key-change-lifecycle, "A raise
    // carries the PQ KEM keys across"; `vta/dids/_shared/0.4` CONVENTIONS §14
    // item 8). Under `retire` and `keep` the VTA's own go into `messaging` as
    // they are (VTI-KEY-147), and any other identity's are carried the same way
    // where this VTA holds them as derived keys, so the holder keeps the
    // secret it already has; under `revoke`, or for a key not held so, a fresh
    // ML-KEM-1024 `messaging` key is minted with the other role keys and
    // reaches the holder as they do.
    let ml_kem_previous: Vec<&PreviousKey> = previous
        .iter()
        .filter(|p| p.key_type == KeyType::Mlkem1024)
        .collect();
    let layout_mints_ml_kem = request.layout.as_ref().is_some_and(|l| {
        l.iter().any(|(role, algorithms)| {
            *role == IdentityKeyRole::Messaging && algorithms.contains(&KeyType::Mlkem1024)
        })
    });
    let mut carried = Vec::new();
    // Under `revoke` nothing is carried, the VTA's own included: a key the
    // document lists as compromised cannot stay in use beside that entry.
    if !matches!(request.previous, PreviousKeys::Revoke(_)) {
        for p in &ml_kem_previous {
            if own {
                carried.push(kept_key(deps, context_id, p, IdentityKeyRole::Messaging).await?);
            } else if !layout_mints_ml_kem {
                carried.extend(held_key(deps, context_id, p, IdentityKeyRole::Messaging).await?);
            }
        }
    }
    let mint_ml_kem = !ml_kem_previous.is_empty() && carried.is_empty();
    let held_over: Vec<PendingKey> = kept.iter().chain(&carried).cloned().collect();
    // A previous method a held-over key keeps under its own id: no change
    // names it. One renamed (VTI-KEY-150) is retired under its old id.
    let kept_as_is = |k: &PendingKey, p: &PreviousKey| {
        k.public_key_multibase == p.public_key_multibase
            && k.fragment()
                .ok()
                .is_some_and(|f| format!("{did}#{f}") == p.id)
    };
    // Every record of the material the raise takes out or keeps must go with
    // it, or the key stays usable under another record (VTI-KEY-125,
    // VTI-KEY-071). One the identity does not hold — another context's, an
    // imported key, the VTA's own, another identity's — is never retired by
    // this identity's change: the raise is refused before anything is
    // minted (#3244 re-review).
    let removed: Vec<(String, String)> = previous
        .iter()
        .filter(|p| !held_over.iter().any(|k| kept_as_is(k, p)))
        .map(|p| (p.id.clone(), p.public_key_multibase.clone()))
        .collect();
    let scope = crate::operations::dids::role_keys::removal_scope(
        deps.keys_ks,
        did,
        Some(context_id),
        &removed,
        &held_over,
    )
    .await?;
    if let Some(refusal) = scope.refusal(did) {
        return Err(refusal.into());
    }
    // The level-1 update authority this entry reveals, resolved now so the
    // preview names it and an identity this VTA cannot sign for is refused
    // before anything is minted.
    let authority = key_role_append::level_one_authority(deps, head).await?;
    // `keep` must not leave one key in two roles. A level-1 identity's
    // single key is usually also its update key in force. With pre-rotation
    // the raise reveals a committed key and the single key stops being one;
    // without it the raise restates no update keys, so the key kept as
    // `operational` would stay the update key of the published version —
    // reused across roles (VTI-KEY-071), the single key become an update key
    // (VTI-KEY-147). Refused then (#3238 review).
    if let Some(k) = &kept
        && head.next_key_hashes.is_empty()
        && (k.public_key_multibase == authority.public_key
            || head.active_update_keys.contains(&k.public_key_multibase))
    {
        return Err(refused(
            NOT_APPLICABLE_TO_ROLE,
            format!(
                "{did}'s single key is also its update key in force, so `keep` would leave one \
                 key as both its `operational` and its update key (VTI-KEY-071, VTI-KEY-147); \
                 send `previousKeys: retire` (or `revoke`), or rotate its update key first \
                 with vta/webvh/dids/rotate-keys and preview again"
            ),
        ));
    }

    let requests = layout_to_mint(request, own_layout, level_one, mint_ml_kem)?;
    // A raise changes no service, so a layout that takes away the last key one
    // needs is refused, before anything is minted (CONVENTIONS §22.6).
    let messaging: Vec<KeyType> = requests
        .iter()
        .filter(|r| r.role == IdentityKeyRole::Messaging)
        .map(|r| r.key_type)
        .chain(
            held_over
                .iter()
                .filter(|k| k.role == IdentityKeyRole::Messaging.to_string())
                .map(|k| k.key_type),
        )
        .collect();
    if let Some((service, needs)) =
        vta_key_roles::posture::stranded_transport(&head.document, &messaging)
    {
        let message = format!(
            "the raise would leave the service {service} of {did} without a key: it needs {needs}. \
             Name that algorithm for `messaging` in `layout` too, send the request without \
             `layout`, or take the service out of the document first"
        );
        return Err(
            if holder_guard::declares(request.type_uri, CAPABILITY_STRANDED) {
                refused(CAPABILITY_STRANDED, message)
            } else {
                AppError::Conflict(format!("{CAPABILITY_STRANDED}: {message}")).into()
            },
        );
    }
    let mut minted = mint_pending(
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        auth,
        context_id,
        to,
        &requests,
    )
    .await?;
    let successor = minted
        .iter()
        .find(|k| k.slot == KeySlot::Successor)
        .cloned()
        .ok_or_else(|| AppError::Internal("no successor was minted".into()))?;
    if let Some(kept) = &kept {
        // The kept key leads its role, as it led the document.
        let at = minted
            .iter()
            .position(|k| k.role == IdentityKeyRole::Operational.to_string())
            .unwrap_or(minted.len());
        minted.insert(at, kept.clone());
    }
    // A carried key follows its role's minted keys, so the classical
    // key-agreement key leads `messaging`.
    for key in &carried {
        let at = minted
            .iter()
            .rposition(|k| k.role == key.role && k.slot != KeySlot::Successor)
            .map_or(minted.len(), |i| i + 1);
        minted.insert(at, key.clone());
    }

    // The document: every member but the keys kept; the keys rendered from
    // the roles, in registry order.
    let mut role_keys = Vec::new();
    for k in minted.iter().filter(|k| k.slot != KeySlot::Successor) {
        let role = vta_key_roles::registry::registration_by_name(&k.role)
            .map(|r| r.role())
            .ok_or_else(|| AppError::Internal(format!("unregistered role `{}`", k.role)))?;
        role_keys.push(RoleKey {
            role,
            key_type: k.key_type,
            public_key: k.raw_public_key()?,
        });
    }
    role_keys.sort_by_key(|k| {
        vta_key_roles::registry::ROLES
            .iter()
            .position(|r| *r == k.role)
            .unwrap_or(usize::MAX)
    });
    let revoked: Vec<RevokedKey> = match request.previous {
        PreviousKeys::Revoke(at) => previous
            .iter()
            .map(|p| {
                Ok(RevokedKey {
                    key_type: p.key_type,
                    public_key: vta_key_roles::role_keys::raw_public_key(
                        p.key_type,
                        &p.public_key_multibase,
                    )?,
                    compromised_since: at,
                })
            })
            .collect::<Result<_, vta_key_roles::RenderError>>()?,
        _ => Vec::new(),
    };
    let mut document = render(
        &head.document,
        &role_keys,
        &revoked,
        &Assurance::RoleSeparated,
    )?;
    // Never an advertisement its keys cannot serve: a profile the raised
    // document has no ML-KEM-1024 `keyAgreement` key for is taken out in the
    // same entry, and the preview shows it (CONVENTIONS §14 item 8).
    vta_key_roles::posture::drop_unservable_pq_accept(&mut document);
    let commitment = commitment_of(&successor.public_key_multibase)?;

    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let protection = derived_protection(deps.config);

    // Every change the entry makes (VTI-KEY-180). The level-1 key was bound to
    // no role; it is named under `operational`, the role of the
    // `authentication` relationship it held (upgrade/1.2, *Response*).
    let mut changes = Vec::new();
    for p in &previous {
        if held_over.iter().any(|k| kept_as_is(k, p)) {
            continue;
        }
        // A held-over key renamed is retired under its old id whatever
        // `previousKeys` says: its material stays in force under the new id.
        let renamed = held_over
            .iter()
            .any(|k| k.public_key_multibase == p.public_key_multibase);
        let role = if p.key_type == KeyType::Mlkem1024 {
            IdentityKeyRole::Messaging
        } else {
            IdentityKeyRole::Operational
        };
        match request.previous {
            _ if renamed => changes.push(json!({
                "op": "retireKey",
                "role": role,
                "verificationMethod": p.id,
                "keyType": p.key_type,
                "publicKeyMultibase": p.public_key_multibase,
            })),
            PreviousKeys::Revoke(_) => changes.push(json!({
                "op": "revokeKey",
                "role": role,
                "verificationMethod": p.id,
                "keyType": p.key_type,
                "publicKeyMultibase": p.public_key_multibase,
            })),
            _ => changes.push(json!({
                "op": "retireKey",
                "role": role,
                "verificationMethod": p.id,
                "keyType": p.key_type,
                "publicKeyMultibase": p.public_key_multibase,
            })),
        }
    }
    for k in minted.iter().filter(|k| k.slot != KeySlot::Successor) {
        let relationship = vta_key_roles::registry::registration_by_name(&k.role)
            .and_then(|r| r.relationship_name())
            .ok_or_else(|| AppError::Internal(format!("role `{}` has no relationship", k.role)))?;
        changes.push(json!({
            "op": "addKey",
            "role": k.role,
            "keyType": k.key_type,
            "publicKeyMultibase": k.public_key_multibase,
            "verificationMethod": format!("{did}#{}", k.fragment()?),
            "relationships": [relationship],
        }));
    }
    changes.push(json!({
        "op": "rotateUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "publicKeyMultibase": authority.public_key,
    }));
    changes.push(json!({
        "op": "commitUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "commitment": commitment,
    }));
    changes.push(json!({
        "op": "declareAssuranceLevel",
        "role": IdentityKeyRole::Update,
        "assuranceLevel": to.number(),
    }));

    let mut warnings = vec!["roleKeysInBackups", "noWitnesses"];
    let single_role =
        |role: IdentityKeyRole| role_keys.iter().filter(|k| k.role == role).count() == 1;
    if [
        IdentityKeyRole::Attestation,
        IdentityKeyRole::Operational,
        IdentityKeyRole::Messaging,
    ]
    .into_iter()
    .any(single_role)
    {
        warnings.push("singleKeyRole");
    }
    if matches!(request.previous, PreviousKeys::Revoke(_)) {
        warnings.push("attestationReissuanceRequired");
    }
    if head.record.server_id == "serverless" {
        warnings.push("selfPublish");
    }

    let mut keys = Vec::new();
    for k in &minted {
        keys.push(role_key_view(did, k, to, false, &commitment, protection)?);
    }
    let response = json!({
        "did": request.did,
        "outcome": "preview",
        "fromLevel": KeyAssuranceLevel::SingleKey.number(),
        "assuranceLevel": to.number(),
        "preview": {
            "previewId": preview_id,
            "method": method,
            "expiresAt": rfc3339(expires_at),
            "baseVersionId": head.version_id,
            "assuranceLevel": to.number(),
            "changes": changes,
            "document": document,
            "updateKeyRotates": true,
            "warnings": warnings,
        },
        "keys": keys,
    });
    let mut response = response;
    if own {
        // What raising the VTA's own identity changes beyond the identity —
        // consumers, provisioning, the document — which the spec's
        // `PreviewWarning` cannot name: under `ext`, for the operator's
        // surface to say before it approves (decision D).
        response["ext"] = json!({
            super::own_raise::PREVIEW_EXT: super::own_raise::preview_notes(
                matches!(request.previous, PreviousKeys::Revoke(_)),
            ),
        });
    }

    let mut identity_keys: Vec<String> = previous
        .iter()
        .map(|p| p.public_key_multibase.clone())
        .collect();
    identity_keys.push(authority.public_key.clone());
    identity_keys.extend(minted.iter().map(|k| k.public_key_multibase.clone()));
    identity_keys.sort();
    identity_keys.dedup();
    let draft = PlanDraft {
        type_uri: request.type_uri.to_string(),
        subject: PlanSubject::Identity { did: did.clone() },
        caller: auth.did.clone(),
        roles: vec![
            IdentityKeyRole::Attestation,
            IdentityKeyRole::Operational,
            IdentityKeyRole::Messaging,
            IdentityKeyRole::Update,
        ],
        assurance_level: to,
        request_digest: digest(request)?,
        base_version_id: Some(head.version_id.clone()),
        identity_keys,
        preview: response["preview"].clone(),
        pending_keys: minted,
    };
    match plans
        .preview_with_id_for(
            draft,
            preview_id.clone(),
            None,
            now,
            DEFAULT_PLAN_TTL_SECS,
            request.purpose() == ChangePurpose::CompromiseRevocation,
        )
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
        Some(request.channel),
        Some(context_id),
        Some(&format!(
            "task={} previewId={preview_id} baseVersionId={} toLevel={} previousKeys={} \
             reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            to.number(),
            request.raw["previousKeys"].as_str().unwrap_or(""),
            authority.public_key
        )),
    )
    .await;
    Ok(response)
}

/// Apply the plan `preview_id`: the entry publishes the plan's own document,
/// the one the approver was shown (CONVENTIONS §6.1 item 1), signed by the
/// level-1 head's own update key ([`EntryAuthority::RaiseFromLevelOne`]).
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    own: bool,
    holder_break: Option<&AcknowledgedBreak>,
) -> Result<KeyRoleUpgrade, KeyRoleUpgradeError> {
    let digest = digest(request)?;
    // Again at apply, before anything is signed: a record of the material
    // the plan removes or keeps that the identity does not hold refuses the
    // raise (see `preview`).
    if let Some(plan) = PlanStore::new(deps.plans_ks).get(preview_id).await? {
        let scope = crate::operations::dids::role_keys::plan_removal_scope(
            deps.keys_ks,
            &plan,
            &head.record.did,
        )
        .await?;
        if let Some(refusal) = scope.refusal(&head.record.did) {
            return Err(refusal.into());
        }
    }
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: request.step_up(),
        authority: EntryAuthority::RaiseFromLevelOne,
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
    let (plan, appended) = match key_role_append::claim_and_append_for(
        deps,
        auth,
        args,
        request.purpose(),
        change,
        request.channel,
    )
    .await
    {
        Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
            return Ok(KeyRoleUpgrade::AwaitingStepUp(plan));
        }
        Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
        // The VTA's own raise, published and unconfirmed: its keys are
        // refused (`own_raise`), and the caller settles it before answering.
        Err(ApplyError::Unconfirmed(e)) if own => {
            return Err(KeyRoleUpgradeError::Unconfirmed(format!(
                "the hosting service did not confirm the raise of {}: {e}",
                request.did
            )));
        }
        Err(e) => return Err(apply_error(e, request.did)),
    };
    let did = &appended.entry.did;
    let level = KeyAssuranceLevel::from_number(u64::from(plan.assurance_level))
        .unwrap_or(KeyAssuranceLevel::RoleSeparated);
    let protection = derived_protection(deps.config);
    let commitment = appended.entry.successor_commitment.clone();
    let mut keys = plan
        .pending_keys
        .iter()
        .map(|k| role_key_view(did, k, level, true, &commitment, protection))
        .collect::<Result<Vec<_>, _>>()?;
    for key in &mut keys {
        if key["state"] == "active" {
            key["publishedInVersionId"] = json!(appended.entry.version_id);
        }
    }
    tracing::info!(
        did = %request.did,
        version = %appended.entry.version_id,
        level = level.number(),
        "a single-key identity was raised to a key-role identity"
    );
    Ok(KeyRoleUpgrade::Applied(json!({
        "did": request.did,
        "outcome": "applied",
        "fromLevel": KeyAssuranceLevel::SingleKey.number(),
        "assuranceLevel": level.number(),
        "newVersionId": appended.entry.version_id,
        "publication": key_role_append::publication(&appended),
        "keys": keys,
    })))
}

/// An apply that applied nothing, as `vta/dids/upgrade` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleUpgradeError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRoleUpgradeError::Denied("the step-up bound to this preview was declined".into())
        }
        ApplyError::BeingApplied => in_progress(format!(
            "this raise of {did} is being applied; if that was interrupted, send this same \
             request again after {APPLY_LEASE_SECS} seconds"
        )),
        ApplyError::InFlight(why) => in_progress(why),
        ApplyError::Unconfirmed(_) => AppError::Conflict(format!(
            "the hosting service did not confirm the new version of {did}; nothing more is \
             changed until it does. Send this same request again after {APPLY_LEASE_SECS} \
             seconds to resume"
        ))
        .into(),
        // The plan is set aside and cannot be applied again: stale, with the
        // recovery named (#3241).
        ApplyError::PreviewMismatch(why) => refused(PREVIEW_STALE, why),
        ApplyError::App(e) => e.into(),
    }
}
