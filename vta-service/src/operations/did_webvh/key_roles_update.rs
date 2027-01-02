//! `vta/dids/update/1.1` and `1.2` under the did:webvh profile (key-roles plan,
//! step 8b; `vta/dids/update/1.2`, *Conformance*; CONVENTIONS §6, §7, §12).
//!
//! A key-role identity's non-key members change — services, `alsoKnownAs`,
//! did:webvh `watchers` and `ttl` — by one log entry, appended through
//! [`super::key_role_append`], which also moves the update authority to its
//! committed successor and commits a fresh one (`updateKeyRotates: true`).
//! Like a creation, it is two requests bound by a preview plan:
//!
//! 1. **The preview** (no `previewId`, or `dryRun`): the identity is found and
//!    checked — reachable (`vta/dids:notFound` alike for one this VTA does not
//!    hold), the caller a context `admin` or `super-admin` (CONVENTIONS §7),
//!    an eligible method, a key-role identity (`vta/dids:notKeyRoleIdentity`),
//!    at `expectedVersionId` (`vta/dids:versionConflict`) — and so is the
//!    change: `methodParameters` against the profile's `UpdateParameters`
//!    (`vta/dids:methodParameterUnsupported`), the document's key members
//!    unchanged (`vta/dids/update:keyMembersManaged`), and something besides
//!    the update authority changing (`malformedRequest`: rotating it alone is
//!    `keys/rotate`). The successor update key is minted pending in the plan.
//!    Nothing is signed.
//! 2. **The apply** (the same request with the `previewId`), held for the
//!    plan-bound step-up (§6.2; this VTA takes §6.5's SHOULD for an update,
//!    and VTI-KEY-180 asks it of every movement of the update key): the plan
//!    is claimed and [`key_role_append::apply`] signs, publishes, commits and
//!    spends it (R2.1).
//!
//! `witnesses` is refused `vta/dids:methodParameterUnsupported`: this VTA does
//! not yet collect witness proofs for a key-role entry, and an update that
//! dropped the member would publish an identity other than the one approved.
//! The level never changes here — `keyAssurance` is a key member — so
//! `vta/dids:assuranceLevelMismatch` and `vta/dids:witnessRequired` (level 3
//! only) are not reached, and `vta/dids/update:documentNotWritable` is not
//! either: a did:webvh document is the controller's to write.
//!
//! Every outcome is audited `did.update` — applied, held, previewed, or
//! refused with its code (CONVENTIONS §12) — and a stored preview
//! `did.keys.preview`.

use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, KeyChange, Plan, PlanDraft, PlanSubject, new_preview_id, request_digest,
    requires_bound_step_up,
};
use vta_key_roles::update::check_non_key_change;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
use vti_common::terminal::shown;

use super::holder_guard::{self, AcknowledgedBreak, Break, Family};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, mint_successor, read_head, refuse_in_flight,
};
use super::key_roles::APPLY_LEASE_SECS;
use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::{PlanStore, PreviewError};
use crate::operations::dids::role_keys::MintError;
use crate::operations::dids::{self, DidStores};
use crate::operations::key_authority;
use crate::webvh_store;

/// The audit action of an update (CONVENTIONS §12).
pub const DID_UPDATE_ACTION: &str = "did.update";

/// The audit action of a stored preview (CONVENTIONS §12).
pub const DID_KEYS_PREVIEW_ACTION: &str = "did.keys.preview";

const CHANNEL: &str = "trust-task";

/// The offline command's channel, as its other changes are audited.
const OFFLINE_CHANNEL: &str = "vta-cli-offline";

const NOT_FOUND: &str = "vta/dids:notFound";
const VERSION_CONFLICT: &str = "vta/dids:versionConflict";
const PREVIEW_STALE: &str = "vta/dids:previewStale";
const ASSURANCE_LEVEL_MISMATCH: &str = "vta/dids:assuranceLevelMismatch";

/// What an update request came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleUpdate {
    /// A preview, `outcome: "preview"`; `held` when the request asked to apply
    /// and the plan needs its bound step-up first (*A step-up hold is a next
    /// step*, item 2).
    Previewed { response: Value, held: bool },
    /// The plan named by `previewId` waits for its bound step-up (item 1).
    AwaitingStepUp(Box<Plan>),
    /// Applied, `outcome: "applied"`.
    Applied(Value),
}

/// What an update request was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeyRoleUpdateError {
    /// A code `vta/dids/update` declares.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the caller reaches the context but not the cell, or
    /// the plan's step-up was declined.
    Denied(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl std::fmt::Display for KeyRoleUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused { code, message, .. } => write!(f, "{code}: {message}"),
            Self::Denied(why) => f.write_str(why),
            Self::App(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KeyRoleUpdateError {}

impl From<AppError> for KeyRoleUpdateError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeyRoleUpdateError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

/// A held-key refusal as the request's version takes it (`holder_guard`): the
/// conflict, while no version of this task declares the codes.
impl From<holder_guard::CheckError> for KeyRoleUpdateError {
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

impl From<MintError> for KeyRoleUpdateError {
    fn from(e: MintError) -> Self {
        match e {
            MintError::Refused(r) => refused(r.code(), r.to_string()),
            MintError::Store(e) => Self::App(e),
        }
    }
}

fn refused(code: &'static str, message: impl Into<String>) -> KeyRoleUpdateError {
    KeyRoleUpdateError::Refused {
        code,
        message: message.into(),
        details: None,
    }
}

fn not_found(did: &str) -> KeyRoleUpdateError {
    refused(
        NOT_FOUND,
        format!("no identity {did} is held here that you may change"),
    )
}

/// `vta/dids/update/1.1` or `1.2` for `auth`. `raw` has already been read
/// against the task's schema.
pub async fn update_key_role_identity(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
) -> Result<KeyRoleUpdate, KeyRoleUpdateError> {
    update_from(deps, stores, auth, type_uri, raw, CHANNEL).await
}

/// [`update_key_role_identity`] for a request that came over `channel`.
async fn update_from(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    raw: &Value,
    channel: &'static str,
) -> Result<KeyRoleUpdate, KeyRoleUpdateError> {
    let did = raw.get("did").and_then(Value::as_str).unwrap_or_default();
    let outcome = update(deps, stores, auth, type_uri, did, raw, channel).await;
    let named = named_preview(raw);
    let (result, detail) = match &outcome {
        Ok(KeyRoleUpdate::Applied(r)) => (
            "success",
            format!(
                "previewId={} newVersionId={}",
                raw.get("previewId").and_then(Value::as_str).unwrap_or(""),
                r["newVersionId"].as_str().unwrap_or("")
            ),
        ),
        Ok(KeyRoleUpdate::Previewed { held: true, .. } | KeyRoleUpdate::AwaitingStepUp(_)) => {
            ("pending", "held for the plan-bound step-up".to_string())
        }
        // A dry run changes nothing; its plan is audited `did.keys.preview`.
        Ok(_) => return outcome,
        Err(KeyRoleUpdateError::Refused { code, .. }) => ("denied", format!("{named}code={code}")),
        Err(KeyRoleUpdateError::Denied(_)) => ("denied", format!("{named}code=permissionDenied")),
        Err(KeyRoleUpdateError::App(e)) => ("failure", format!("{named}error={e}")),
    };
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        DID_UPDATE_ACTION,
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

/// The preview a request that was not applied names, for its audit row. The id
/// is the caller's word: one that could pass for more of the row is left out.
fn named_preview(raw: &Value) -> String {
    let plain = |id: &&str| {
        (1..=128).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.:".contains(&b))
    };
    raw.get("previewId")
        .and_then(Value::as_str)
        .filter(plain)
        .map_or_else(String::new, |id| format!("previewId={id} "))
}

/// The request, read.
struct Request<'a> {
    /// [`CHANNEL`], or [`OFFLINE_CHANNEL`]: the operator on the VTA's own host
    /// ([`OfflineProfile`]), whom neither the held-key guard nor a step-up can
    /// ask, the VTA being stopped.
    channel: &'static str,
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    dry_run: bool,
    preview_id: Option<&'a str>,
    expected_version_id: Option<&'a str>,
    change: EntryChange,
}

async fn update(
    deps: &AppendDeps<'_>,
    stores: DidStores<'_>,
    auth: &AuthClaims,
    type_uri: &str,
    did: &str,
    raw: &Value,
    channel: &'static str,
) -> Result<KeyRoleUpdate, KeyRoleUpdateError> {
    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    // §7: `update` is a context `admin`'s or a super-admin's, read through the
    // act scope (`has_context_access`), never the context list.
    if !(auth.role == Role::Admin && auth.has_context_access(&context_id)) {
        return Err(KeyRoleUpdateError::Denied(format!(
            "updating {did} needs the admin role in context `{context_id}`"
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
        return Err(KeyRoleUpdateError::Denied(why));
    }
    // CONVENTIONS §3.2: no profile, or an ineligible one, carries no key
    // roles to change.
    let profile = vta_key_roles::require_eligible(summary.method)?;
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
    holder_guard::check_owner(deps.webvh_ks, &log_did, type_uri)
        .await
        .map_err(AppError::from)?;
    // CONVENTIONS §3.1: never guessed, never repaired.
    let identity =
        vta_key_roles::check_key_role_identity(&head.document).map_err(KeyRoleRefusal::from)?;
    let level = identity.declared_level();
    if level != KeyAssuranceLevel::RoleSeparated {
        // A level-3 identity is not one this VTA can hold yet (its keys are
        // generated under a KEK it does not have, and its entries need the
        // recovery commitment carried and a witness), so this VTA updates
        // level 2 only: the change needs a level other than the identity's
        // (CONVENTIONS §17, `assuranceLevelMismatch`).
        return Err(refused(
            ASSURANCE_LEVEL_MISMATCH,
            format!(
                "{did} declares key assurance level {}; this VTA updates only level-2 \
                 identities",
                level.number()
            ),
        ));
    }

    let request = read_request(raw, type_uri, did, profile, channel)?;
    let applying = request.preview_id.filter(|_| !request.dry_run);
    let holder_break = match request.offline() {
        true => None,
        false => refuse_profile_of_held(deps, auth, &request, &log_did, &head.document).await?,
    };
    if let Some(preview_id) = applying {
        // The checks below were made against the base version when the plan
        // was previewed, and the plan binds this request to that version
        // (§6.1 item 2): an apply is the plan's to judge. Judged again here,
        // they would refuse the resume of an apply that already wrote its
        // entry locally — its own change would read as no change.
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
    if let Some(doc) = &request.change.document {
        check_document(doc, &head)?;
    }
    // The VTA's own identity advertises the hybrid post-quantum DIDComm
    // profile exactly while it holds every ML-KEM key it lists (`pq_accept`):
    // an update is how an identity already carrying one gains it, so the
    // current document sent back is a change when the profile moves.
    let mut document = request.change.resulting_document(&head);
    super::pq_accept::manage_own(deps, did, &log_did, &mut document, None).await?;
    if document == head.document {
        return Err(AppError::Validation(format!(
            "the request changes nothing of {did} but its update key; rotating the update key \
             is vta/dids/keys/rotate"
        ))
        .into());
    }

    let response = preview(
        deps,
        auth,
        &request,
        &head,
        document,
        &context_id,
        summary.method,
        level,
    )
    .await?;
    Ok(KeyRoleUpdate::Previewed {
        held: !request.dry_run && requires_bound_step_up(KeyChange::Update, level),
        response,
    })
}

/// Refuse a document that newly advertises the hybrid post-quantum DIDComm
/// profile for an identity whose keys a holder outside this VTA has: senders
/// use its ML-KEM-1024 key from then on, which that holder may not have
/// (VTI-KEY-228). The acknowledgement overrides it, except on this VTA's own
/// mediator. At the preview and again at the apply, but not for one resuming
/// its own signed entry; never for the VTA's own identity.
async fn refuse_profile_of_held(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    log_did: &str,
    current: &Value,
) -> Result<Option<AcknowledgedBreak>, KeyRoleUpdateError> {
    let Some(next) = &request.change.document else {
        return Ok(None);
    };
    if !holder_guard::advertises_pq_hybrid(next)
        || holder_guard::advertises_pq_hybrid(current)
        || super::key_roles_rotate::is_own_identity(deps, request.did, log_did).await?
    {
        return Ok(None);
    }
    if let Some(preview_id) = request.preview_id.filter(|_| !request.dry_run)
        && PlanStore::new(deps.plans_ks)
            .holds_signed_entry_of(preview_id, request.type_uri, &auth.did, &digest(request)?)
            .await?
    {
        return Ok(None);
    }
    let what = "the update advertises the hybrid post-quantum DIDComm profile, from which on \
                senders use its ML-KEM-1024 key"
        .into();
    Ok(holder_guard::check(
        deps.guard_stores(),
        Family::Dids,
        &auth.did,
        request.did,
        log_did,
        request.type_uri,
        request.raw,
        Break::Planned {
            what,
            safe: holder_guard::advertise_when_held(),
        },
    )
    .await?)
}

impl Request<'_> {
    fn offline(&self) -> bool {
        self.channel == OFFLINE_CHANNEL
    }
}

/// A change of a key-role identity's hybrid post-quantum DIDComm profile, made
/// offline (`vta did-mgmt dids edit`) and previewed: the one way to advertise it
/// on the mediator this VTA connects through ([`refuse_profile_of_held`]).
///
/// It is the online update with two checks left to the operator, who can open
/// the stopped VTA's store and is shown the preview: that the holder has the
/// key, and the step-up (VTI-KEY-180). Nothing but the profile changes.
#[derive(Debug)]
pub struct OfflineProfile {
    raw: Value,
    advertise: bool,
    receivers: String,
    /// `IdentityChangePreview`, for the operator.
    pub preview: Value,
}

const OFFLINE_TYPE_URI: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_UPDATE_1_2;

impl OfflineProfile {
    /// Preview having `did` advertise the profile, or cease to.
    pub async fn preview(
        deps: &AppendDeps<'_>,
        stores: DidStores<'_>,
        auth: &AuthClaims,
        did: &str,
        advertise: bool,
        expected_version_id: Option<&str>,
    ) -> Result<Self, KeyRoleUpdateError> {
        if !auth.is_local_cli_principal() {
            return Err(KeyRoleUpdateError::Denied(
                "only the offline command changes a DID this way".into(),
            ));
        }
        let Some(head) = read_head(deps.webvh_ks, did).await? else {
            return Err(not_found(did));
        };
        if super::key_roles_rotate::is_own_identity(deps, did, did).await? {
            return Err(AppError::Validation(format!(
                "{did} is this VTA's own DID; it advertises the hybrid profile by itself, while \
                 `[crypto] pq_hybrid_didcomm` is on and it holds the key"
            ))
            .into());
        }
        let mut receivers = String::new();
        if advertise {
            use vta_sdk::keys::{KeyStatus, KeyType};
            let held: Vec<String> = dids::role_keys::bindings_for(deps.keys_ks, did)
                .await?
                .into_iter()
                .filter_map(|(_, record)| record)
                .filter(|r| r.key_type == KeyType::MlKem1024 && r.status == KeyStatus::Active)
                .map(|r| r.public_key)
                .collect();
            receivers = super::hybrid_receivers(&head.document, did, &held)
                .map_err(|e| AppError::Validation(e.to_string()))?;
        }
        let mut document = head.document.clone();
        if !vta_sdk::did_templates::set_pq_hybrid_accept(&mut document, advertise) {
            return Err(AppError::Validation(format!(
                "{did} {} the hybrid profile already",
                if advertise {
                    "advertises"
                } else {
                    "does not advertise"
                }
            ))
            .into());
        }
        let mut raw = json!({
            "did": did,
            "document": document,
            "expectedVersionId": expected_version_id.unwrap_or(&head.version_id),
        });
        let asked =
            update_from(deps, stores, auth, OFFLINE_TYPE_URI, &raw, OFFLINE_CHANNEL).await?;
        let KeyRoleUpdate::Previewed { mut response, .. } = asked else {
            return Err(AppError::Internal("a preview was applied".into()).into());
        };
        let preview = response["preview"].take();
        raw["previewId"] = preview["previewId"].clone();
        Ok(Self {
            raw,
            advertise,
            receivers,
            preview,
        })
    }

    /// What the change has senders do, and what breaks if the operator is wrong
    /// about the receivers: shown before the confirmation.
    pub fn consequence(&self) -> String {
        let did = shown(self.raw["did"].as_str().unwrap_or_default());
        if !self.advertise {
            return format!(
                "Senders stop sealing DIDComm messages to {did} to its ML-KEM-1024 key and pack \
                 them classically again, each once it has read the new document."
            );
        }
        format!(
            "Once a sender has read the new document, it seals its DIDComm messages to {did} to \
             the ML-KEM-1024 key in it. They arrive at: {}. If what runs there has not loaded that \
             key, or is a version that cannot open the hybrid envelope, it can open none of these \
             messages. On the mediator this VTA connects through that means: nothing sent through \
             it over DIDComm arrives, neither for this VTA nor for anyone else who uses it, until \
             the profile is taken back in this same way (`pqHybridDidcomm: false`) and the senders \
             have read that. TSP and REST are not affected. This VTA has seen no proof that the \
             mediator has the key.",
            shown(&self.receivers)
        )
    }

    /// Apply it; the applied response. Advertising is not done without its
    /// audit row.
    pub async fn apply(
        &self,
        deps: &AppendDeps<'_>,
        stores: DidStores<'_>,
        auth: &AuthClaims,
    ) -> Result<Value, KeyRoleUpdateError> {
        if self.advertise {
            vta_audit::record_with_detail_or_withhold(
                deps.audit,
                "did.webvh.pq_hybrid_vouched",
                &auth.did,
                self.raw["did"].as_str(),
                "pending",
                Some(OFFLINE_CHANNEL),
                None,
                Some(&format!(
                    "previewId={}: the operator vouched that the receivers of this DID's DIDComm \
                     hold its ML-KEM-1024 key and accept the hybrid envelope; service endpoints: \
                     [{}]; the outcome is the did.update row of this preview",
                    self.preview_id(),
                    self.receivers
                )),
            )
            .await?;
        }
        let raw = &self.raw;
        match update_from(deps, stores, auth, OFFLINE_TYPE_URI, raw, OFFLINE_CHANNEL).await? {
            KeyRoleUpdate::Applied(response) => Ok(response),
            other => Err(AppError::Internal(format!("not applied: {other:?}")).into()),
        }
    }

    /// Whether its entry is signed and waits for the DID's host: the running
    /// VTA publishes it by itself (`key_role_reconcile`).
    pub async fn waits(&self, deps: &AppendDeps<'_>, auth: &AuthClaims) -> Result<bool, AppError> {
        let digest = request_digest(OFFLINE_TYPE_URI, &self.raw)
            .map_err(|e| AppError::Internal(format!("request digest: {e}")))?;
        PlanStore::new(deps.plans_ks)
            .holds_signed_entry_of(self.preview_id(), OFFLINE_TYPE_URI, &auth.did, &digest)
            .await
    }

    fn preview_id(&self) -> &str {
        self.raw["previewId"].as_str().unwrap_or_default()
    }
}

/// Read the payload's members, and the change they ask for.
fn read_request<'a>(
    raw: &'a Value,
    type_uri: &'a str,
    did: &'a str,
    profile: &vta_key_roles::MethodProfile,
    channel: &'static str,
) -> Result<Request<'a>, KeyRoleUpdateError> {
    let s = |k: &str| raw.get(k).and_then(Value::as_str);
    let params = raw.get("methodParameters");
    profile.validate_update_parameters(params)?;
    // Every member of the webvh `UpdateParameters` is refused for now, each
    // for its own reason. `witnesses`: this VTA does not yet collect witness
    // proofs for a key-role identity's entries. `watchers` and `ttlSeconds`:
    // the preview a step-up approves must show every change the entry makes
    // (VTI-KEY-180), and `IdentityChangePreview` (vta/dids/_shared/0.3) has no
    // member for a method-parameter change, so an approver would approve one
    // it cannot see — disarming the watchers, say. Refused until the preview
    // can carry them (design note, step 8b: the specification gap). A
    // `ttlSeconds` beyond any `u32` is refused with them, never saturated.
    if let Some(Value::Object(members)) = params
        && let Some((name, _)) = members.iter().find(|(_, v)| !v.is_null())
    {
        let reason = match name.as_str() {
            "witnesses" => "`witnesses`: this VTA does not yet collect witness proofs for a \
                                key-role identity's log entries, so it cannot publish a \
                                witnessed entry"
                .to_string(),
            "watchers" | "ttlSeconds" => format!(
                "`{name}`: the preview a step-up approves cannot yet show a change of method \
                     parameters (vta/dids/_shared/0.3 IdentityChangePreview has no member for \
                     one), and this VTA applies no change the approver cannot see (VTI-KEY-180)"
            ),
            other => format!("`{other}`: not a parameter this VTA changes on update"),
        };
        return Err(KeyRoleRefusal::MethodParameterUnsupported { reason }.into());
    }
    let change = EntryChange {
        document: raw.get("document").cloned(),
    };
    Ok(Request {
        channel,
        raw,
        type_uri,
        did,
        dry_run: raw.get("dryRun").and_then(Value::as_bool).unwrap_or(false),
        preview_id: s("previewId"),
        expected_version_id: s("expectedVersionId"),
        change,
    })
}

/// The proposed document: this identity's, and changing no key member
/// (`vta/dids/update/1.2` item 2).
fn check_document(doc: &Value, head: &IdentityHead) -> Result<(), KeyRoleUpdateError> {
    let did = &head.record.did;
    let obj = doc
        .as_object()
        .ok_or_else(|| AppError::Validation("document must be a JSON object".into()))?;
    if obj.get("id").and_then(Value::as_str) != Some(did.as_str()) {
        return Err(AppError::Validation(format!("document.id must be {did}")).into());
    }
    if obj.get("@context").is_none() {
        return Err(AppError::Validation("document has no `@context`".into()).into());
    }
    check_non_key_change(&head.document, doc).map_err(|e| KeyRoleUpdateError::Refused {
        code: e.code(),
        message: e.to_string(),
        details: Some(json!({ "members": e.changed })),
    })
}

fn rfc3339(secs: i64) -> String {
    crate::clock::unix_rfc3339_secs(secs)
}

fn digest(request: &Request<'_>) -> Result<String, KeyRoleUpdateError> {
    request_digest(request.type_uri, request.raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")).into())
}

/// Mint the successor, compute the preview and hold the plan.
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    document: Value,
    context_id: &str,
    method: &str,
    level: KeyAssuranceLevel,
) -> Result<Value, KeyRoleUpdateError> {
    let did = &head.record.did;
    let plans = PlanStore::new(deps.plans_ks);
    // A claimed, unfinished change may already have revealed the key this one
    // would reveal (see `key_role_append`).
    refuse_in_flight(&plans, did, &auth.did, None)
        .await
        .map_err(AppError::Conflict)?;
    // The key this entry reveals, found before anything is minted.
    let committed = committed_update_key(deps.keys_ks, head).await?;
    let successor = mint_successor(deps, auth, context_id, level).await?;
    let commitment = commitment_of(&successor.public_key_multibase)?;

    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let expires_at = now.saturating_add(DEFAULT_PLAN_TTL_SECS);
    let mut warnings = vec!["noWitnesses", "roleKeysInBackups"];
    if head.record.server_id == "serverless" {
        warnings.push("selfPublish");
    }
    let preview = json!({
        "previewId": preview_id,
        "method": method,
        "expiresAt": rfc3339(expires_at),
        "baseVersionId": head.version_id,
        "assuranceLevel": level.number(),
        "changes": [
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
        // Every did:webvh entry under pre-rotation moves the update key.
        "updateKeyRotates": true,
        "warnings": warnings,
    });
    let response = json!({
        "did": request.did,
        "outcome": "preview",
        "preview": preview,
    });

    let mut identity_keys: Vec<String> =
        crate::operations::dids::role_keys::bindings_for(deps.keys_ks, did)
            .await?
            .into_iter()
            .filter_map(|(_, r)| r.map(|r| r.public_key))
            .collect();
    identity_keys.push(successor.public_key_multibase.clone());
    let draft = PlanDraft {
        type_uri: request.type_uri.to_string(),
        subject: PlanSubject::Identity { did: did.clone() },
        caller: auth.did.clone(),
        // The update authority moves: the plan holds the `update` role.
        roles: vec![IdentityKeyRole::Update],
        assurance_level: level,
        request_digest: digest(request)?,
        base_version_id: Some(head.version_id.clone()),
        identity_keys,
        preview: response["preview"].clone(),
        pending_keys: vec![successor],
    };
    match plans
        .preview_with_id(draft, preview_id.clone(), None, now, DEFAULT_PLAN_TTL_SECS)
        .await
    {
        Ok(_) => {}
        Err(PreviewError::RotationInProgress) => {
            return Err(AppError::Conflict(format!(
                "an earlier change of yours to {did} is being applied; wait for it to finish"
            ))
            .into());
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
        DID_KEYS_PREVIEW_ACTION,
        &auth.did,
        Some(did),
        "success",
        Some(request.channel),
        Some(context_id),
        Some(&format!(
            "task={} previewId={preview_id} baseVersionId={} reveals={} commits={commitment}",
            vta_key_roles::plan::bare(request.type_uri),
            head.version_id,
            committed.public_key
        )),
    )
    .await;
    Ok(response)
}

/// Apply the plan `preview_id` (CONVENTIONS §6.1 items 1 – 3), through the
/// shared claim and append ([`key_role_append::claim_and_append`]).
async fn apply(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    request: &Request<'_>,
    head: &IdentityHead,
    preview_id: &str,
    level: KeyAssuranceLevel,
    holder_break: Option<&AcknowledgedBreak>,
) -> Result<KeyRoleUpdate, KeyRoleUpdateError> {
    let digest = digest(request)?;
    let args = ApplyArgs {
        type_uri: request.type_uri,
        did: request.did,
        preview_id,
        request_digest: &digest,
        head_version_id: &head.version_id,
        step_up: !request.offline() && requires_bound_step_up(KeyChange::Update, level),
        authority: key_role_append::EntryAuthority::RoleKey,
        holder_break,
    };
    // The entry publishes the plan's own document, the one the approver was
    // shown (CONVENTIONS §6.1 item 1): the request's, with the VTA's own
    // identity's post-quantum profile settled at preview (`pq_accept`).
    let change = |plan: &vta_key_roles::plan::Plan| match plan.preview.get("document") {
        Some(doc) if doc.is_object() => Ok(EntryChange {
            document: Some(doc.clone()),
        }),
        _ => Err(AppError::Internal(
            "the plan holds no document to publish".into(),
        )),
    };
    let outcome =
        key_role_append::claim_and_append(deps, auth, args, change, request.channel).await;
    let appended = match outcome {
        Ok(ApplyOutcome::AwaitingStepUp(plan)) => return Ok(KeyRoleUpdate::AwaitingStepUp(plan)),
        Ok(ApplyOutcome::Applied { appended, .. }) => appended,
        Err(e) => return Err(apply_error(e, request.did)),
    };

    tracing::info!(
        did = %request.did,
        version = %appended.entry.version_id,
        "key-role did:webvh updated"
    );
    Ok(KeyRoleUpdate::Applied(json!({
        "did": request.did,
        "outcome": "applied",
        "newVersionId": appended.entry.version_id,
        "publication": key_role_append::publication(&appended),
    })))
}

/// An apply that applied nothing, as `vta/dids/update` answers it.
fn apply_error(e: ApplyError, did: &str) -> KeyRoleUpdateError {
    match e {
        ApplyError::Stale(reason) => refused(PREVIEW_STALE, reason.message()),
        // *A step-up hold is a next step*, item 3: a declined step-up ends the
        // hold.
        ApplyError::Declined => {
            KeyRoleUpdateError::Denied("the step-up bound to this preview was declined".into())
        }
        ApplyError::BeingApplied => AppError::Conflict(format!(
            "this change to {did} is being applied; if that was interrupted, send this same \
             request again after {APPLY_LEASE_SECS} seconds"
        ))
        .into(),
        ApplyError::InFlight(why) => AppError::Conflict(why).into(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_plain_preview_id_goes_into_a_refusals_audit_row() {
        let named = |id: &str| named_preview(&json!({ "previewId": id }));
        assert_eq!(named("urn:uuid:0-a"), "previewId=urn:uuid:0-a ");
        for id in ["", "a code=ok", "a\nb", &"a".repeat(129)] {
            assert_eq!(named(id), "", "{id:?}");
        }
        assert_eq!(named_preview(&json!({})), "");
    }

    /// The operator decides on this text, so a service address in it can
    /// neither begin a line of its own nor drive the terminal.
    #[test]
    fn a_service_address_in_the_consequence_is_plain() {
        let change = OfflineProfile {
            raw: json!({ "did": "did:webvh:QmVtc:dids.example:mediator" }),
            advertise: true,
            receivers: "https://a.example\n\u{1b}[2JNothing changes".into(),
            preview: Value::Null,
        };
        let said = change.consequence();
        assert!(!said.contains(['\n', '\u{1b}']), "{said:?}");
        assert!(said.contains("https://a.example\\n"), "{said:?}");
    }
}
