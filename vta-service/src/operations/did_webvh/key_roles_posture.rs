//! `vta/dids/posture/set/1.0` under the did:webvh profile: move an identity to
//! a cryptographic posture — `classical`, `hybrid` or `pq` — as one version
//! (`vta/dids/_shared/0.5` CONVENTIONS §21.7). Preview, then apply, over the
//! shared key-role log append (`key_role_append`), as `vta/dids/keys/add` is.
//!
//! The plan is `vta_key_roles::posture::plan`, pure: which keys each role
//! mints, carries and retires, the DIDComm `accept` lists and the
//! declaration. This module mints what it names (held `pending` in the plan,
//! CONVENTIONS §6), renders the next document
//! (`vta_key_roles::posture::render_change`) and stores the preview.
//!
//! **The VTA's own identity** is raised in place from `classical` to
//! `hybrid`: that change only adds keys (the suite's ML-DSA-65, ML-KEM-1024
//! and `mlkem768x25519` keys, minted by this VTA) and the hybrid `accept`
//! entry, so every key the running VTA signs and decrypts with stays listed,
//! first in its role, across the publish, and no session ends. Once the entry
//! applies, the running VTA loads the secrets of the keys it added into every
//! holder of its own secrets (`install_own_posture_keys`), as boot and a
//! switch to its document load them. The plan is computed here from the
//! document the VTA holds, never taken from a request.
//!
//! What it does not do yet, refused rather than half-done:
//!
//! - **An own-identity change that retires a key, or `pq`.** Lowering the own
//!   posture retires keys the running VTA holds, and `pq` turns classical
//!   peers away from it: both need a two-step change (add, settle, then
//!   remove) this build does not run. Refused with
//!   [`OWN_IDENTITY_POSTURE_REFUSAL`] (`vta/dids:ownIdentityPostureUnsupported`),
//!   the plan attached for display (`details.change`).
//! - **A level-1 identity** asked for `hybrid` or `pq` (conformance item 3):
//!   the raise is `vta/dids/upgrade`'s machinery, whose signing door admits the
//!   level-1 key only for an upgrade plan (`keys::sign`, `role_keys::
//!   is_raise_plan`). Refused with `postureUnsupported`, naming the raise to
//!   run first.
//! - **The operational ML-DSA-65 key** and **the `mlkem768x25519` TSP key**:
//!   see `vta_key_roles::posture`.

use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::posture::{
    CryptoPosture, OWN_IDENTITY_CLASSICAL, POSTURE_UNSUPPORTED, PlanOptions, PlannedKey,
    PostureRefusal, RoleKeyChange,
};
use vta_key_roles::role_keys::{KeySlot, PendingKey, RoleKeyRefusal, RoleKeyRequest};
use vta_key_roles::{RoleKey, registry};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::holder_guard::{self, AcknowledgedBreak, Break, Family, redeliver_after};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, read_head, refuse_in_flight,
};
use super::key_roles::{APPLY_LEASE_SECS, derived_protection, role_key_view};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::{MintError, bindings_for, mint_pending};
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::webvh_store;

/// The audit action of every posture change and its refusals (conformance
/// item 9).
pub const DID_POSTURE_SET_ACTION: &str = "did.posture.set";

const CHANNEL: &str = "trust-task";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";

/// The refusal of a posture change of the VTA's own identity, naming the path
/// that is to carry it.
pub(crate) const OWN_IDENTITY_POSTURE_REFUSAL: &str = "the VTA's own identity is moved in place \
     only from classical to hybrid, a change that adds keys and retires none: lowering its \
     posture retires keys the running VTA holds, and pq turns classical peers away from it, so \
     both wait for a two-step change (add, settle, then remove) this build does not run. \
     Nothing was minted";

/// The refusal of a hybrid own identity while `[crypto]` turns the hybrid
/// DIDComm profile off for it (`CryptoConfig::own_pq_hybrid_didcomm`).
pub(crate) const OWN_IDENTITY_PROFILE_OFF: &str = "the VTA's own identity is not moved to hybrid \
     while [crypto] turns the hybrid DIDComm profile off for it ([crypto] posture = \
     \"classical\", or pq_hybrid_didcomm = false): the document would advertise what the \
     VTA's configuration withholds. Set [crypto] posture = \"hybrid\", restart, and preview \
     again. Nothing was minted";

/// The outcome of a posture request.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRolePosture {
    /// A preview; `held` when the request asked to apply and the plan needs
    /// its bound step-up first.
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up.
    AwaitingStepUp(Box<Plan>),
    /// Applied (or, for a posture already held, nothing to publish).
    Applied(Value),
}

/// Why a posture request did nothing.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRolePostureError {
    /// A `vta/dids` family code.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`.
    Denied(String),
    /// The VTA's own identity: its plan, for display only.
    OwnIdentity { message: String, change: Value },
    /// Anything else.
    App(AppError),
}

impl From<AppError> for KeyRolePostureError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

/// A held-key refusal as the request's version takes it: the declared code
/// with its `details` on a `vta/dids/_shared/0.6` §22 version, the conflict
/// before it (`holder_guard`).
impl From<holder_guard::CheckError> for KeyRolePostureError {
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

impl From<KeyRoleRefusal> for KeyRolePostureError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

impl From<RoleKeyRefusal> for KeyRolePostureError {
    fn from(r: RoleKeyRefusal) -> Self {
        refused(r.code(), r.to_string())
    }
}

impl From<MintError> for KeyRolePostureError {
    fn from(e: MintError) -> Self {
        match e {
            MintError::Refused(r) => r.into(),
            MintError::Store(e) => Self::App(e),
        }
    }
}

impl From<vta_key_roles::RenderError> for KeyRolePostureError {
    fn from(e: vta_key_roles::RenderError) -> Self {
        match e.code() {
            Some(code) => refused(code, e.to_string()),
            None => Self::App(AppError::Internal(e.to_string())),
        }
    }
}

impl From<PostureRefusal> for KeyRolePostureError {
    fn from(e: PostureRefusal) -> Self {
        let details = match &e {
            PostureRefusal::Unsupported { missing, .. } => Some(json!({ "missing": missing })),
            _ => None,
        };
        match e.code() {
            Some(code) => Self::Refused {
                code,
                message: e.to_string(),
                details,
            },
            None => Self::App(AppError::Validation(e.to_string())),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRolePostureError {
    KeyRolePostureError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRolePostureError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

fn in_progress(why: impl Into<String>) -> KeyRolePostureError {
    refused(ROTATION_IN_PROGRESS, why)
}

struct Request<'a> {
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    posture: CryptoPosture,
    attestation_key_type: Option<KeyType>,
    label: Option<String>,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
}

fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
) -> Result<Request<'a>, KeyRolePostureError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let posture: CryptoPosture = s("posture")
        .ok_or_else(|| AppError::Validation("posture: classical, hybrid or pq".into()))?
        .parse()
        .map_err(AppError::Validation)?;
    let attestation_key_type = match raw.get("attestationKeyType") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            serde_json::from_value::<KeyType>(v.clone())
                .map_err(|e| AppError::Validation(format!("attestationKeyType: {e}")))?,
        ),
    };
    Ok(Request {
        raw,
        type_uri,
        did,
        posture,
        attestation_key_type,
        label: s("label").map(str::to_string),
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
    })
}

/// `vta/dids/posture/set/1.0`, audited as [`DID_POSTURE_SET_ACTION`] —
/// refusals included.
pub async fn set_posture(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRolePosture, KeyRolePostureError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let posture = raw.get("posture").and_then(Value::as_str).unwrap_or("");
    let outcome = set(deps, stores, auth, type_uri, did, raw).await;
    let (result, detail) = match &outcome {
        Ok(KeyRolePosture::Applied(r)) => (
            "success",
            format!(
                "posture={posture} previewId={} newVersionId={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or("")
            ),
        ),
        Ok(KeyRolePosture::Previewed { held: true, .. } | KeyRolePosture::AwaitingStepUp(_)) => (
            "pending",
            format!("posture={posture} held for the plan-bound step-up"),
        ),
        Ok(KeyRolePosture::Previewed { response, .. }) => (
            "success",
            format!(
                "posture={posture} preview={}",
                response["preview"]["previewId"].as_str().unwrap_or("")
            ),
        ),
        Err(KeyRolePostureError::Refused { code, .. }) => {
            ("denied", format!("posture={posture} code={code}"))
        }
        Err(KeyRolePostureError::Denied(_)) => {
            ("denied", format!("posture={posture} code=permissionDenied"))
        }
        Err(KeyRolePostureError::OwnIdentity { .. }) => (
            "denied",
            format!("posture={posture} the VTA's own identity"),
        ),
        Err(KeyRolePostureError::App(e)) => ("failure", format!("posture={posture} error={e}")),
    };
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_POSTURE_SET_ACTION,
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

/// `vta/dids:pqRequired` (CONVENTIONS §21.5): under `[crypto] posture =
/// "pq"` a request must carry a verifying ML-DSA proof — a proof set with an
/// ML-DSA member, every member verified ([`crate::trust_tasks::received::pq_protected`]).
pub(crate) async fn refuse_unless_pq_protected(
    config: &crate::config::AppConfig,
    resolver: &vti_common::auth::TrustTaskVmResolver,
) -> Result<(), KeyRolePostureError> {
    if config.crypto.posture == Some(vti_common::config::CryptoPostureSetting::Pq)
        && !crate::trust_tasks::received::pq_protected(resolver).await
    {
        return Err(refused(
            vta_key_roles::posture::PQ_REQUIRED,
            "this VTA's own identity is `pq`, and the request carries no verifying ML-DSA proof: \
             sign it with a proof set that includes the signer's ML-DSA-65 key",
        ));
    }
    Ok(())
}

/// Whether the VTA's own identity reaches a `pq` identity: its document
/// speaks the hybrid DIDComm envelope (`ownIdentityClassical`, §21.5).
///
/// TODO(crypto-posture): read the own identity's posture with the shared
/// classifier (`affinidi-did-common`'s `crypto_posture`, §21.1 item 4) once
/// the TDK publishes it, and enforce the own posture on inbound traffic there.
async fn own_identity_reaches_pq(deps: &AppendDeps<'_>) -> Result<bool, AppError> {
    let Some(own) = deps.config.vta_did.as_deref() else {
        return Ok(false);
    };
    let Some(log_did) = webvh_store::log_did_for(deps.webvh_ks, own).await? else {
        return Ok(false);
    };
    Ok(read_head(deps.webvh_ks, &log_did)
        .await?
        .is_some_and(|head| vta_key_roles::posture::reaches_pq_hybrid(&head.document)))
}

async fn set(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
) -> Result<KeyRolePosture, KeyRolePostureError> {
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    // Every posture change can mint or retire `attestation` keys and moves
    // the update authority: a super-admin's.
    if !auth.is_super_admin() {
        return Err(KeyRolePostureError::Denied(format!(
            "setting the cryptographic posture of {did} needs the super-admin role"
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
        return Err(KeyRolePostureError::Denied(why));
    }
    let request = read_request(raw, type_uri, did)?;
    refuse_unless_pq_protected(
        deps.config,
        &vti_common::auth::TrustTaskVmResolver::new(deps.did_resolver.clone()),
    )
    .await?;
    if summary.method == "webs" {
        return Err(refused(
            POSTURE_UNSUPPORTED,
            format!(
                "{did} is a did:webs identity, whose key event log this VTA does not yet change \
                 by posture; its posture stays as created"
            ),
        ));
    }
    if request.posture.is_post_quantum() {
        vta_key_roles::require_eligible(summary.method)?;
    }
    if !matches!(summary.method, "webvh" | "scid:vh") {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: summary.method.to_string(),
            missing: None,
        }
        .into());
    }
    if request.posture == CryptoPosture::Pq {
        refuse_pq_for_vault_signer(deps, did).await?;
    }
    if request.posture == CryptoPosture::Pq && !own_identity_reaches_pq(deps).await? {
        return Err(refused(
            OWN_IDENTITY_CLASSICAL,
            format!(
                "{did} would accept only the post-quantum DIDComm envelope, and this VTA's own \
                 identity does not speak it, so the VTA could no longer reach {did}. Give the \
                 VTA's own identity an ML-KEM-1024 key-agreement key \
                 (`pnm did-mgmt dids keys add --role messaging --key-type mlkem1024` on it) with \
                 [crypto] posture = \"hybrid\" first, or set `hybrid` here"
            ),
        ));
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
    for role in [IdentityKeyRole::Operational, IdentityKeyRole::Messaging] {
        if let Some(why) = super::key_roles_held::busy(deps, &log_did, role).await? {
            return Err(in_progress(why));
        }
    }
    let opts = PlanOptions::new(
        request.attestation_key_type,
        !head.next_key_hashes.is_empty(),
    );
    let change =
        vta_key_roles::posture::plan(&head.document, &head.version_id, request.posture, &opts)?;

    let own = super::key_roles_rotate::is_own_identity(deps, did, &log_did).await?;
    if own {
        refuse_own_unless_additive(deps, &request, &change)?;
    }
    if change.raise_to.is_some() {
        return Err(KeyRolePostureError::Refused {
            code: POSTURE_UNSUPPORTED,
            message: format!(
                "{did} is a single-key (level-1) identity, and `{}` needs key roles. This VTA \
                 does not yet raise it within a posture change: raise it to level 2 \
                 first (`vta/dids/upgrade/1.3`, `previousKeys: keep`; from pnm: `pnm did-mgmt \
                 dids upgrade --did {did}`), then set the posture again",
                request.posture
            ),
            details: Some(json!({ "missing": ["key assurance level 2"] })),
        });
    }
    // At the preview and again at the apply. Never for the VTA's own identity,
    // whose holder is this process: it loads the new keys itself.
    let mut acknowledged = None;
    if !own && let Some(brk) = holder_break(&change, request.posture) {
        acknowledged = holder_guard::check(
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
            deps,
            auth,
            &request,
            &head,
            preview_id,
            &change,
            own,
            acknowledged.as_ref(),
        )
        .await;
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
        &change,
    )
    .await?;
    Ok(KeyRolePosture::Previewed {
        held: !request.dry_run && !change.is_empty() && step_up(&change),
        response,
    })
}

/// Refuse `pq` for an identity a vault entry signs as: `vault/sign-trust-task`
/// attaches one classical proof, and every verifier refuses that from a `pq`
/// signer, so each document it signs would be refused. `hybrid` is allowed:
/// only a `hybrid` or `pq` recipient asks for the second proof then.
async fn refuse_pq_for_vault_signer(
    deps: &AppendDeps<'_>,
    did: &str,
) -> Result<(), KeyRolePostureError> {
    let Some(log_did) = webvh_store::log_did_for(deps.webvh_ks, did).await? else {
        return Err(not_found(did));
    };
    let entries = crate::operations::vault::pq_principal::signing_entries(
        deps.vault_ks,
        deps.webvh_ks,
        &log_did,
    )
    .await?;
    if entries.is_empty() {
        return Ok(());
    }
    Err(refused(
        POSTURE_UNSUPPORTED,
        format!(
            "{did} signs through the vault ({}), and the vault signs with one classical proof, \
             which every recipient refuses from a `pq` identity. Set `hybrid` instead, or remove \
             or archive those entries first",
            entries.join(", ")
        ),
    ))
}

/// What `change` does to a holder outside this VTA (`holder_guard`), or `None`
/// when it touches no key one can hold.
///
/// - **Raising** a posture publishes keys the holder has never had, minted at
///   the apply: senders encrypt to an ML-KEM or hybrid key it cannot decrypt
///   with, and recipients that require the ML-DSA proof refuse what it signs
///   without one. A new key is delivered and acknowledged before it is
///   published (VTI-KEY-228); until this VTA can do that here, the change is
///   refused as one that removes a held key is.
/// - **Lowering** one retires a key the holder decrypts or signs with, in the
///   entry that publishes the change (VTI-KEY-233).
fn holder_break(change: &RoleKeyChange, posture: CryptoPosture) -> Option<Break> {
    let name = |(role, k): (IdentityKeyRole, &PlannedKey)| {
        holder_guard::holder_may_hold(role).then(|| match &k.verification_method {
            Some(vm) => format!("{vm} ({} in `{role}`)", k.key_type),
            None => format!("a new {} key in `{role}`", k.key_type),
        })
    };
    let minted: Vec<String> = change.mints().filter_map(name).collect();
    let retired: Vec<String> = change.retirements().filter_map(name).collect();
    let mut does = Vec::new();
    if !minted.is_empty() {
        does.push(format!("publishes {}", minted.join(", ")));
    }
    if !retired.is_empty() {
        does.push(format!("retires {}", retired.join(", ")));
    }
    if does.is_empty() {
        return None;
    }
    Some(Break::Planned {
        what: format!("moving it to `{posture}` {}", does.join(" and ")),
        safe: if minted.is_empty() {
            redeliver_after("a posture change")
        } else {
            holder_guard::deliver_before_raise()
        },
    })
}

/// Refuse a posture change of the VTA's own identity unless it is the one
/// this build runs in place: to `hybrid`, adding keys and retiring none, with
/// the own keys settled and `[crypto]` advertising the hybrid profile. A
/// level-1 own identity is refused after this, as any level-1 one is, naming
/// the raise.
fn refuse_own_unless_additive(
    deps: &AppendDeps<'_>,
    request: &Request<'_>,
    change: &RoleKeyChange,
) -> Result<(), KeyRolePostureError> {
    let own_refusal = |message: &str| {
        Ok::<_, KeyRolePostureError>(KeyRolePostureError::OwnIdentity {
            message: message.into(),
            change: serde_json::to_value(change)
                .map_err(|e| AppError::Internal(format!("serialise the plan: {e}")))?,
        })
    };
    if change.raise_to.is_some() || change.is_empty() {
        return Ok(());
    }
    if request.posture != CryptoPosture::Hybrid || change.retirements().next().is_some() {
        return Err(own_refusal(OWN_IDENTITY_POSTURE_REFUSAL)?);
    }
    if !deps.config.crypto.own_pq_hybrid_didcomm() {
        return Err(own_refusal(OWN_IDENTITY_PROFILE_OFF)?);
    }
    // Never over another change of the own keys still settling: a raise in
    // flight, an own rotation's completion or an owed switch would each
    // install keys of a document this change does not build on.
    if let Some(vta_did) = deps.config.vta_did.as_deref()
        && (crate::operations::own_identity::own_raise_in_flight(vta_did)
            || super::update::own_rotation_pending(vta_did)
            || crate::operations::own_key_switch::switch_owed(vta_did))
    {
        return Err(in_progress(
            "the VTA's own keys are still settling — a raise or rotation of its own DID is \
             pending, or its switch to the keys its document lists is owed: wait until GET \
             /readyz answers 200, then preview the posture change again",
        ));
    }
    Ok(())
}

/// After a posture change of the VTA's own identity applied: load the
/// secrets of the post-quantum keys its stored document now lists — the
/// ML-KEM-1024 key-agreement keys and the TSP keys (ML-DSA-65,
/// `mlkem768x25519`) — through the loaders boot uses, into every holder of
/// the VTA's own secrets (the shared resolver and the live session), so the
/// hybrid envelopes the entry invites open at once. Nothing is retired and
/// no session ends. A key that fails to load is logged by its loader, and
/// loaded at the next start or switch regardless.
async fn install_own_posture_keys(deps: &AppendDeps<'_>) {
    let Some(vta_did) = deps.config.vta_did.as_deref() else {
        return;
    };
    #[cfg(test)]
    if let Some(live) = deps.own_keys {
        AT_INSTALL.with(|at| *at.borrow_mut() = Some(live.snapshot()));
    }
    let webvh_ks = Some(deps.webvh_ks);
    let mut secrets = crate::server::load_own_ml_kem_secrets(
        vta_did,
        &crate::self_keys::ml_kem_keys(vta_did, webvh_ks, None).await,
        deps.contexts_ks,
        deps.keys_ks,
        deps.key_engine,
        deps.audit,
        CHANNEL,
    )
    .await;
    secrets.extend(
        crate::server::load_own_pq_tsp_secrets(
            vta_did,
            &crate::self_keys::pq_tsp_keys(vta_did, webvh_ks, None).await,
            deps.contexts_ks,
            deps.keys_ks,
            deps.key_engine,
            deps.audit,
            CHANNEL,
        )
        .await,
    );
    if secrets.is_empty() {
        return;
    }
    let held = secrets.len();
    crate::operations::own_identity::replace_own_secrets(
        &**deps.didcomm_bridge,
        &[],
        &secrets,
        false,
    )
    .await;
    tracing::info!(
        did = %vta_did,
        secrets = held,
        "the VTA's own post-quantum keys are held after its posture change"
    );
}

/// Set the live `OwnKeyIds::reply_pq` from the own document just published
/// (`self_keys::reply_pq_key`), unconditionally: this change is the newest
/// word on it, so a periodic pass that read the document before it does not
/// overwrite it (`LiveOwnKeys::set_reply_pq_if_current`). On the running
/// VTA's own ids (`AppState::own_keys`), so REST-only builds are covered too.
async fn set_own_reply_pq(deps: &AppendDeps<'_>) {
    let (Some(vta_did), Some(live)) = (deps.config.vta_did.as_deref(), deps.own_keys) else {
        return;
    };
    // Read and set under the lock a switch stores the ids under, so neither
    // overtakes the other between the read and the write.
    let _serialised = crate::operations::own_identity::OWN_SECRETS_LOCK
        .lock()
        .await;
    live.set_reply_pq(crate::self_keys::reply_pq_key(vta_did, Some(deps.webvh_ks), None).await);
}

#[cfg(test)]
thread_local! {
    /// The live own ids as `install_own_posture_keys` began: what a test reads
    /// to pin that replies' post-quantum key was set before the keys loaded.
    pub(crate) static AT_INSTALL: std::cell::RefCell<
        Option<std::sync::Arc<crate::operations::own_identity::OwnKeyIds>>,
    > = const { std::cell::RefCell::new(None) };
}

/// Whether `plan` is a `vta/dids/posture/set` plan (any version served).
pub(super) fn is_posture_plan(plan: &vta_key_roles::plan::Plan) -> bool {
    #[allow(deprecated)] // 1.0: superseded by 1.1, still served
    let uris = [
        vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0,
        vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1,
    ];
    let uri = plan.type_uri.split('#').next().unwrap_or_default();
    uris.contains(&uri)
}

/// What the running VTA does once a change to its own identity's document is
/// committed, by the apply or by the reconciler completing it
/// (`key_role_reconcile::complete`): set what replies' post-quantum proof is
/// read from, then hold the post-quantum keys the document lists. In that
/// order, so no success is signed classical-only in between
/// (2.0 Conformance item 10).
pub(super) async fn after_own_document_change(deps: &AppendDeps<'_>) {
    set_own_reply_pq(deps).await;
    install_own_posture_keys(deps).await;
}

/// Whether the change's plan is held for a bound step-up: as any of the
/// roles it changes would be (CONVENTIONS §6.5).
fn step_up(change: &RoleKeyChange) -> bool {
    change
        .roles
        .iter()
        .filter(|r| !r.mint.is_empty() || !r.retire.is_empty())
        .any(|r| {
            requires_bound_step_up(
                KeyChange::AddRotateRetire(r.role),
                KeyAssuranceLevel::RoleSeparated,
            )
        })
        || !change.accept.is_empty()
            && requires_bound_step_up(
                KeyChange::AddRotateRetire(IdentityKeyRole::Messaging),
                KeyAssuranceLevel::RoleSeparated,
            )
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRolePostureError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

/// The warnings of the preview (conformance items 4, 5, 7).
fn warnings(
    request: &Request<'_>,
    change: &RoleKeyChange,
    head: &IdentityHead,
) -> Vec<&'static str> {
    let mut out = vec!["noWitnesses", "roleKeysInBackups"];
    if head.record.server_id == "serverless" {
        out.push("selfPublish");
    }
    if change
        .mints()
        .any(|(_, k)| matches!(k.key_type, KeyType::Mldsa65 | KeyType::Mldsa87))
    {
        out.push("draftSuite");
    }
    if change.retirements().next().is_some() {
        out.push("keysRetiredForGood");
    }
    if request.posture == CryptoPosture::Pq && change.from != CryptoPosture::Pq {
        out.push("classicalPeersCutOff");
    }
    if change.mints().next().is_some()
        || change.retirements().next().is_some()
        || !change.accept.is_empty()
    {
        out.push("cachedDocumentsSendClassical");
    }
    out
}

/// The change ops of the preview (`IdentityChange`).
fn changes(
    did: &str,
    change: &RoleKeyChange,
    minted: &[PendingKey],
    committed: Option<&str>,
    commitment: Option<&str>,
) -> Result<Vec<Value>, KeyRolePostureError> {
    let mut out = Vec::new();
    for (role, k) in change.retirements() {
        out.push(json!({
            "op": "retireKey",
            "role": role,
            "keyType": k.key_type,
            "verificationMethod": k.verification_method,
            "publicKeyMultibase": k.public_key_multibase,
        }));
    }
    for k in minted.iter().filter(|k| k.slot != KeySlot::Successor) {
        let relationship = registry::registration_by_name(&k.role)
            .and_then(|r| r.relationship_name())
            .ok_or_else(|| AppError::Internal(format!("role `{}` has no relationship", k.role)))?;
        out.push(json!({
            "op": "addKey",
            "role": k.role,
            "keyType": k.key_type,
            "publicKeyMultibase": k.public_key_multibase,
            "verificationMethod": format!("{did}#{}", k.fragment()?),
            "relationships": [relationship],
        }));
    }
    for a in &change.accept {
        out.push(json!({
            "op": "setServiceAccept",
            "role": IdentityKeyRole::Messaging,
            "service": a.service,
            "accept": a.accept,
        }));
    }
    if let (Some(committed), Some(commitment)) = (committed, commitment) {
        out.push(json!({
            "op": "rotateUpdateKey",
            "role": IdentityKeyRole::Update,
            "keyType": "ed25519",
            "publicKeyMultibase": committed,
        }));
        out.push(json!({
            "op": "commitUpdateKey",
            "role": IdentityKeyRole::Update,
            "keyType": "ed25519",
            "commitment": commitment,
        }));
    }
    if change.declaration != change.declared_before {
        let mut op = json!({ "op": "declareCryptoPosture", "role": IdentityKeyRole::Update });
        if let Some(p) = change.declaration {
            op["cryptoPosture"] = json!(p.as_str());
        }
        out.push(op);
    }
    Ok(out)
}

/// The posture the identity declares after `change`, as the response's
/// `posture` states it.
fn declared_after(change: &RoleKeyChange) -> &'static str {
    change
        .declaration
        .unwrap_or(CryptoPosture::Classical)
        .as_str()
}

async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    context_id: &str,
    method: &str,
    change: &RoleKeyChange,
) -> Result<Value, KeyRolePostureError> {
    let did = &head.record.did;
    let level = KeyAssuranceLevel::RoleSeparated;
    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    // Conformance item 8: a posture already held previews no change, and
    // nothing is minted or stored for it.
    if change.is_empty() {
        return Ok(json!({
            "did": request.did,
            "posture": declared_after(change),
            "outcome": "preview",
            "preview": {
                "previewId": preview_id,
                "method": method,
                "expiresAt": rfc3339(expires_at),
                "baseVersionId": head.version_id,
                "assuranceLevel": level.number(),
                "changes": [],
                "document": head.document,
                "updateKeyRotates": false,
                "warnings": [],
            },
            "keys": [],
        }));
    }
    let plans = PlanStore::new(deps.plans_ks);
    refuse_in_flight(&plans, did, &auth.did, None)
        .await
        .map_err(in_progress)?;
    let committed = committed_update_key(deps.keys_ks, head).await?;
    let mut requests: Vec<RoleKeyRequest> = change
        .mints()
        .map(|(role, k)| RoleKeyRequest {
            role,
            key_type: k.key_type,
            slot: KeySlot::Current,
        })
        .collect();
    requests.push(RoleKeyRequest {
        role: IdentityKeyRole::Update,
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
        &requests,
    )
    .await?;
    for k in minted.iter_mut().filter(|k| k.slot != KeySlot::Successor) {
        k.label = request.label.clone();
    }
    let successor = minted
        .iter()
        .find(|k| k.slot == KeySlot::Successor)
        .cloned()
        .ok_or_else(|| AppError::Internal("no successor was minted".into()))?;
    let mut role_keys = Vec::new();
    for k in minted.iter().filter(|k| k.slot != KeySlot::Successor) {
        let role = registry::registration_by_name(&k.role)
            .map(|r| r.role())
            .ok_or_else(|| AppError::Internal(format!("unregistered role `{}`", k.role)))?;
        role_keys.push(RoleKey {
            role,
            key_type: k.key_type,
            public_key: k.raw_public_key()?,
        });
    }
    let document = vta_key_roles::posture::render_change(&head.document, change, &role_keys)?;
    let commitment = commitment_of(&successor.public_key_multibase)?;
    let protection = derived_protection(deps.config);

    let mut keys = Vec::new();
    for k in &minted {
        keys.push(role_key_view(
            did,
            k,
            level,
            false,
            &commitment,
            protection,
        )?);
    }
    let response = json!({
        "did": request.did,
        "posture": declared_after(change),
        "outcome": "preview",
        "preview": {
            "previewId": preview_id,
            "method": method,
            "expiresAt": rfc3339(expires_at),
            "baseVersionId": head.version_id,
            "assuranceLevel": level.number(),
            "changes": changes(did, change, &minted, Some(&committed.public_key), Some(&commitment))?,
            "document": document,
            "updateKeyRotates": true,
            "warnings": warnings(request, change, head),
        },
        "keys": keys,
    });

    let mut identity_keys: Vec<String> = bindings_for(deps.keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(_, r)| r.map(|r| r.public_key))
        .collect();
    identity_keys.extend(minted.iter().map(|k| k.public_key_multibase.clone()));
    let mut roles: Vec<IdentityKeyRole> = change
        .roles
        .iter()
        .filter(|r| !r.mint.is_empty() || !r.retire.is_empty())
        .map(|r| r.role)
        .collect();
    if !change.accept.is_empty() && !roles.contains(&IdentityKeyRole::Messaging) {
        roles.push(IdentityKeyRole::Messaging);
    }
    roles.push(IdentityKeyRole::Update);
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
                "a revocation for compromise of a key of this identity awaits its step-up; \
                 approve it, or let it lapse, then preview this change again"
                    .into(),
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
            "task={} previewId={preview_id} baseVersionId={} posture={} mints={} retires={} \
             reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            request.posture,
            change.mints().count(),
            change.retirements().count(),
            committed.public_key
        )),
    )
    .await;
    Ok(response)
}

#[allow(clippy::too_many_arguments)]
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    change: &RoleKeyChange,
    own: bool,
    holder_break: Option<&AcknowledgedBreak>,
) -> Result<KeyRolePosture, KeyRolePostureError> {
    // Conformance item 8: nothing to do publishes nothing.
    if change.is_empty() {
        return Ok(KeyRolePosture::Applied(json!({
            "did": request.did,
            "posture": declared_after(change),
            "outcome": "applied",
            "newVersionId": head.version_id,
            "keys": [],
        })));
    }
    let level = KeyAssuranceLevel::RoleSeparated;
    let digest = digest(request)?;
    // Again at apply, before anything is signed: a record of the material
    // the plan retires that the identity does not hold refuses the change.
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
        step_up: step_up(change),
        authority: key_role_append::EntryAuthority::RoleKey,
        holder_break: holder_break,
    };
    let entry = |plan: &Plan| match plan.preview.get("document") {
        Some(doc) if doc.is_object() => Ok(EntryChange {
            document: Some(doc.clone()),
        }),
        _ => Err(AppError::Internal(
            "the plan holds no document to publish".into(),
        )),
    };
    let (plan, appended) =
        match key_role_append::claim_and_append(deps, auth, args, entry, CHANNEL).await {
            Ok(ApplyOutcome::AwaitingStepUp(plan)) => {
                return Ok(KeyRolePosture::AwaitingStepUp(plan));
            }
            Ok(ApplyOutcome::Applied { plan, appended }) => (plan, appended),
            Err(e) => return Err(apply_error(e, request.did)),
        };
    if own {
        // What replies' post-quantum proof is read from, set as soon as the
        // document listing it is published and before its key is loaded: no
        // success is ever signed classical-only by a DID whose clients now
        // require the ML-DSA proof (2.0 Conformance item 10). Until the key
        // is held, `own_reply_keys` finds it not resident and withholds
        // successes; once `install_own_posture_keys` holds it, replies carry
        // both proofs.
        after_own_document_change(deps).await;
    }
    let did = &appended.entry.did;
    let protection = derived_protection(deps.config);
    let commitment = appended.entry.successor_commitment.clone();
    let mut keys = plan
        .pending_keys
        .iter()
        .filter(|k| k.slot != KeySlot::Successor)
        .map(|k| role_key_view(did, k, level, true, &commitment, protection))
        .collect::<Result<Vec<_>, _>>()?;
    for key in &mut keys {
        key["publishedInVersionId"] = json!(appended.entry.version_id);
    }
    let posture = plan
        .preview
        .get("document")
        .and_then(vta_key_roles::posture::declared_posture)
        .unwrap_or(CryptoPosture::Classical);
    tracing::info!(
        did = %request.did,
        version = %appended.entry.version_id,
        posture = %request.posture,
        "an identity's cryptographic posture changed"
    );
    Ok(KeyRolePosture::Applied(json!({
        "did": request.did,
        "posture": posture.as_str(),
        "outcome": "applied",
        "newVersionId": appended.entry.version_id,
        "publication": key_role_append::publication(&appended),
        "keys": keys,
    })))
}

fn apply_error(e: ApplyError, did: &str) -> KeyRolePostureError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        ApplyError::Declined => {
            KeyRolePostureError::Denied("the step-up bound to this preview was declined".into())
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
        ApplyError::PreviewMismatch(why) => refused(PREVIEW_STALE, why),
        ApplyError::App(e) => e.into(),
    }
}
