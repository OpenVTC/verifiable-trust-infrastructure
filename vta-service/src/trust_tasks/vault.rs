// Each handler's `Result<…, Response>` Err variant is the boxed-axum
// `Response` (~128 bytes). Boxing the entire Result would buy nothing —
// the Response is owned-and-emitted on the same stack frame — so allow
// the lint at the slice level rather than per-fn.
#![allow(clippy::result_large_err)]

//! Vault slice trust-task handlers — M1 + M2A + M2B surface.
//!
//! Handles `spec/vault/{list,get,upsert,delete,release,proxy-login}/0.1`
//! per the canonical
//! [trust-tasks-tf](https://github.com/trustoverip/dtgwg-trust-tasks-tf) specs.
//! `proxy-login`'s DID-self-issued (SIOP) driver lands in M2B.2b; the
//! Password POST driver follows in M2B.5.
//!
//! Auth: gated on derived capabilities for the caller's role —
//! [`vti_common::acl::derived_capabilities_for_role`]. List/get require
//! `VaultRead`; upsert/delete require `VaultWrite`; release requires
//! `FillRelease`; proxy-login requires `ProxyLogin`. Admin/Initiator
//! carry the write capabilities; Application/Reader carry read-only;
//! Monitor carries none.

use super::helpers::TrustTaskOutcome;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vti_common::acl::Capability;
use vti_common::vault::{
    LifecycleError, SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultListFilter,
    VaultSecret, VaultStatus, delete_vault_entry, get_stored_vault_entry, get_vault_entry,
    list_vault_entries_page as list_entries_page, put_stored_vault_entry,
};

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::server::AppState;

use super::helpers::{
    app_error_to_reject, parse_payload, reject_declared, reject_with, reject_with_code,
    success_response,
};
use super::room_group::declared;
use affinidi_tdk::messaging::ATM;
use trust_tasks_rs::RejectReason;
use vti_specs::vault::proxy_login::v0_2::error_codes as proxy_login_codes;
use vti_specs::vault::release::v0_2::error_codes as release_codes;

/// Archival-lifecycle view selector on `vault/list`. Omitted → `Active`
/// (archived and soft-deleted entries are hidden from the normal listing).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum VaultListStatusFilter {
    Active,
    Archived,
    Deleted,
    All,
}

/// Request body for `vault/list/0.4`. Mirrors the canonical
/// `payload.schema.json` of the spec (enum values arrive kebab-cased by the
/// `wire_v0_2` edge transform); field names are camelCase to match the wire.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultListBody {
    context_id: Option<String>,
    target_origin_prefix: Option<String>,
    target_did: Option<String>,
    target_ios_bundle_id: Option<String>,
    target_android_package: Option<String>,
    secret_kind: Option<SecretKind>,
    tag: Option<String>,
    used_since: Option<String>,
    never_used: Option<bool>,
    expires_before: Option<String>,
    breached: Option<bool>,
    /// Lifecycle view: `active` (default), `archived`, `deleted`, or `all`.
    #[serde(default)]
    status: Option<VaultListStatusFilter>,
    /// At most this many entries per page (1–1000; the schema bounds it).
    limit: Option<u32>,
    /// The previous page's `nextCursor`.
    #[serde(default)]
    cursor: Option<String>,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
}

/// Response body for `vault/list/0.4`. Wraps the entries the
/// canonical schema declares under `$defs.Response`; `nextCursor` is present
/// exactly when more matching entries remain.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultListResponseBody {
    entries: Vec<VaultEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_cursor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted_fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultGetBody {
    id: String,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultGetResponseBody {
    entry: VaultEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    redacted_fields: Option<Vec<String>>,
}

/// Request body for `vault/upsert/0.1`. Mirrors the canonical
/// `payload.schema.json`; field names are camelCase per the wire spec.
///
/// Notes on semantics:
/// - `id` omitted → create with a maintainer-assigned ULID. Provided →
///   update (`expectedVersion` MUST match) or upsert-with-id when the row
///   doesn't yet exist (recommended for client-generated ids).
/// - `sealedSecret` REQUIRED on create except for the two reference kinds
///   (`did-self-issued`, `didcomm-peer`) — those carry only references to
///   maintainer-internal keys and have no extra secret bytes. On update,
///   omit to keep the existing secret; populate to rotate.
/// - `clearFields` distinguishes "don't touch" (field omitted from payload)
///   from "clear" (field listed here). Only safe-to-clear fields are
///   listable; `contextId`, `targets`, `label`, `secretKind` are not.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultUpsertBody {
    id: Option<String>,
    expected_version: Option<u32>,
    context_id: String,
    targets: Vec<SiteTarget>,
    label: String,
    secret_kind: SecretKind,
    #[serde(default)]
    tags: Vec<String>,
    notes: Option<String>,
    favicon: Option<String>,
    #[serde(default)]
    selectors: Vec<String>,
    #[serde(default)]
    custom_field_names: Vec<String>,
    expires_at: Option<String>,
    sealed_secret: Option<SealedEnvelope>,
    #[serde(default)]
    clear_fields: Vec<ClearableField>,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultUpsertResponseBody {
    entry: VaultEntry,
    was_created: bool,
}

/// Wire form of `vault/_shared/0.2/sealed-envelope#/$defs/SealedEnvelope`
/// — the pluggable cipher envelope. M2A implements only the
/// `didcomm-authcrypt` variant; `hpke-armored` and `tsp-message` are
/// recognised on the wire (so the consumer gets a clean
/// `envelope_unsupported` reject) but not unsealable here yet.
///
/// The `sealedSecret` / `sealedSessionBlob` envelope tag is deliberately
/// excluded from the `vault/*/0.2` edge transform (it sits next to the
/// opaque JWE), so this type parses the tag verbatim. The 0.2 spec renamed
/// the tag values to lowerCamelCase (`didcommAuthcrypt` / `hpkeArmored` /
/// `tspMessage`); to accept a spec-0.2 producer without a breaking change
/// we keep emitting kebab (see [`SealedEnvelopeWire`]) but dual-accept both
/// casings here via `alias` (Postel's law, issue #517).
#[derive(Debug, Deserialize)]
#[serde(tag = "envelope", rename_all = "kebab-case")]
enum SealedEnvelope {
    #[serde(alias = "didcommAuthcrypt")]
    DidcommAuthcrypt { jwe: String },
    #[serde(alias = "hpkeArmored")]
    HpkeArmored {
        #[serde(default)]
        #[allow(dead_code)]
        armored: String,
        #[serde(default)]
        #[allow(dead_code)]
        recipient_key_id: String,
    },
    #[serde(alias = "tspMessage")]
    TspMessage {
        #[serde(default)]
        #[allow(dead_code)]
        message: String,
    },
}

/// Envelope variants this VTA can unseal now, as `vault/upsert:envelopeUnsupported`
/// tells the caller. DIDComm needs the unpacker `init_auth` builds, which a VTA
/// that is not set up lacks; TSP needs a live mediator session.
fn supported_envelopes(state: &AppState) -> Vec<&'static str> {
    let mut supported = Vec::new();
    if state.atm.is_some() {
        supported.push("didcomm-authcrypt");
    }
    #[cfg(feature = "tsp")]
    if state.tsp_transport().is_some() {
        supported.push("tsp-message");
    }
    supported
}

/// Refuse a sealed secret in an envelope this VTA does not unseal.
fn envelope_unsupported(
    state: &AppState,
    doc: &TrustTask<Value>,
    received: &SealedEnvelope,
) -> TrustTaskOutcome {
    let supported = supported_envelopes(state);
    let received = received.kind_name();
    let accepts = if supported.is_empty() {
        "no sealed envelope: its messaging is not set up".to_string()
    } else {
        supported.join(", ")
    };
    reject_with_code(
        doc,
        declared(vti_specs::vault::upsert::v0_4::error_codes::ENVELOPE_UNSUPPORTED),
        format!("received {received}; this VTA accepts {accepts}"),
        Some(serde_json::json!({
            "receivedEnvelope": received,
            "supportedEnvelopes": supported,
        })),
    )
}

/// What seals a released secret or a session to the caller: the packer
/// `init_auth` builds and this VTA's own DID. A VTA whose messaging is not set
/// up has neither, so it can emit no envelope, and is refused as that with
/// `code`, the task's `envelopeUnsupported`.
async fn secret_sealer<'a>(
    state: &'a AppState,
    doc: &TrustTask<Value>,
    code: trust_tasks_rs::DeclaredErrorCode,
) -> Result<(&'a ATM, String), TrustTaskOutcome> {
    let vta_did = state.config.read().await.vta_did.clone();
    match (state.atm.as_ref(), vta_did) {
        (Some(atm), Some(vta_did)) => Ok((atm, vta_did)),
        _ => Err(reject_with_code(
            doc,
            declared(code),
            "this VTA cannot seal a secret to you: its messaging is not set up",
            Some(serde_json::json!({ "supportedEnvelopes": [] })),
        )),
    }
}

impl SealedEnvelope {
    fn kind_name(&self) -> &'static str {
        match self {
            SealedEnvelope::DidcommAuthcrypt { .. } => "didcomm-authcrypt",
            SealedEnvelope::HpkeArmored { .. } => "hpke-armored",
            SealedEnvelope::TspMessage { .. } => "tsp-message",
        }
    }
}

/// Subset of metadata fields the upsert spec lets the consumer null out
/// explicitly. `contextId` / `targets` / `label` / `secretKind` are
/// excluded — they're either immutable or always required.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
enum ClearableField {
    Notes,
    Favicon,
    ExpiresAt,
    Tags,
    Selectors,
    CustomFieldNames,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultDeleteBody {
    id: String,
    expected_version: Option<u32>,
    /// Human-readable rationale persisted to the audit trail (the dispatch
    /// spine lifts `reason` into the audit row's `detail`). Optional.
    #[serde(default)]
    #[allow(dead_code)] // read generically by the spine, not by this handler
    reason: Option<String>,
    /// When `true`, skip the grace window and **hard-delete** immediately —
    /// the secret bytes are zeroised and the entry is unrecoverable
    /// (equivalent to `vault/purge`). When `false` (default), perform a
    /// recoverable soft delete: the entry becomes a `Deleted` tombstone,
    /// restorable via `vault/restore` until the sweeper purges it at
    /// `graceUntil`.
    #[serde(default)]
    force: bool,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultDeleteResponseBody {
    id: String,
    deleted_at: String,
    /// Deadline after which the sweeper hard-purges the soft-deleted entry —
    /// the entry is recoverable via `vault/restore` until then. For a forced
    /// hard delete (`force: true`) there is no recovery, so `graceUntil ==
    /// deletedAt` signals "no grace window".
    grace_until: String,
}

/// Shared request body for the archival lifecycle verbs `vault/archive`,
/// `vault/unarchive`, `vault/restore`, and `vault/purge`. Each targets a
/// single entry by id, honours optimistic concurrency, and carries an
/// optional `reason` the dispatch spine lifts into the audit row's `detail`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultLifecycleBody {
    id: String,
    #[serde(default)]
    expected_version: Option<u32>,
    #[serde(default)]
    #[allow(dead_code)] // read generically by the spine for the audit `detail`
    reason: Option<String>,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
}

/// Response for `vault/archive`, `vault/unarchive`, and `vault/restore` — the
/// post-transition lifecycle view. `graceUntil` is present only while the
/// entry is a `Deleted` tombstone.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultLifecycleResponseBody {
    id: String,
    status: VaultStatus,
    version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    grace_until: Option<String>,
}

/// Response for `vault/purge` — the entry is gone for good.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultPurgeResponseBody {
    id: String,
    purged: bool,
}

/// Request body for `vault/release/0.1`. Mirrors the canonical schema.
/// `target` / `consumerContext` / `stepUpProof` are accepted but only
/// consulted by the policy engine in M3; M2A.3's policy is "allow if
/// FillRelease capability".
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultReleaseBody {
    entry_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    target: Option<SiteTarget>,
    #[serde(default)]
    #[allow(dead_code)]
    consumer_context: Option<Value>,
    // (`step_up_proof` removed in P0.13: step-up is enforced by the
    // pre-dispatch policy gate reading the session's ACR, not by a dormant body
    // field. An incoming `stepUpProof` is harmlessly ignored — these bodies
    // don't `deny_unknown_fields`.)
    #[serde(default)]
    ttl_seconds_hint: Option<u32>,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
    /// Declared by the schema; step-up is decided by the pre-dispatch policy
    /// gate from the session's ACR (P0.13), so it is accepted and not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    step_up_proof: Option<Value>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultReleaseResponseBody {
    /// Pluggable cipher envelope — M2A.3 emits only the `didcomm-authcrypt`
    /// variant. The cleartext inside the JWE is the VaultSecret JSON
    /// (see `vault/_shared/0.1/vault-secret`).
    sealed_secret: SealedEnvelopeWire,
    secret_kind: SecretKind,
    ttl_seconds: u32,
}

/// Wire form of `SealedEnvelope` we EMIT (subset of variants we currently
/// know how to produce). M2A.3 emits the `didcomm-authcrypt` variant only;
/// other variants land if/when those envelope kinds are needed for vault
/// release (e.g. an HPKE-armored airgap export).
#[derive(Debug, Serialize)]
#[serde(tag = "envelope", rename_all = "kebab-case")]
enum SealedEnvelopeWire {
    DidcommAuthcrypt { jwe: String },
}

/// Request body for `vault/proxy-login/0.1`. Mirrors the canonical schema.
/// `consumerContext` / `stepUpProof` are accepted but not yet consumed
/// (M3 policy engine will read consumerContext; step-up gating across
/// the proxy-login flow lands as a follow-up to step-up's release-flow
/// integration). `ttlSecondsHint` is accepted but capped by the
/// maintainer. `nonce` (M2B.4) is embedded verbatim in the SIOP
/// id_token's `nonce` claim — the canonical use is the wallet
/// threading the RP's `/auth/challenge` value through so the resulting
/// id_token passes the RP's nonce check.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultProxyLoginBody {
    entry_id: String,
    /// Optional target the wallet is asking the VTA to log in *against*.
    /// When omitted the maintainer picks the entry's first DID-shaped or
    /// web-origin target (in that order). For SIOP entries the audience
    /// is the relying party's DID; for Password POST (M2B.5) it's the
    /// site origin.
    #[serde(default)]
    target: Option<SiteTarget>,
    /// Free-form `consumer-context` per the shared schema — origin /
    /// page hints the wallet ships so the policy engine can decide
    /// whether to proceed. Accepted, ignored by M2B.2b (default-allow).
    #[serde(default)]
    #[allow(dead_code)]
    consumer_context: Option<Value>,
    // (`step_up_proof` removed in P0.13: step-up is decided by the
    // pre-dispatch policy gate, which an operator opts into with a rule naming
    // `vault/proxy-login/0.1` — replacing the dormant "forward-compatibility"
    // body field this comment described.)
    /// Caller-supplied nonce — embedded verbatim as the SIOP id_token's
    /// `nonce` claim for the `did-self-issued` driver. Drivers without
    /// a nonce concept (Password POST, OAuth refresh — M2B.5+) ignore.
    /// Capped to the canonical schema's 512-char ceiling at the parse
    /// boundary; a longer string would fail JSON-Schema validation
    /// upstream but we double-check below to keep the SIOP token shape
    /// sane.
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    ttl_seconds_hint: Option<u32>,
    /// The framework's extension point (every payload schema declares it):
    /// accepted, not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    ext: Option<Value>,
    /// Declared by the schema; step-up is decided by the pre-dispatch policy
    /// gate from the session's ACR (P0.13), so it is accepted and not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    step_up_proof: Option<Value>,
}

/// Schema-level ceiling for `nonce` per `vault/proxy-login/0.1`. The
/// canonical payload schema enforces this; we re-check here so a
/// malformed-but-parseable request still gets a clean reject rather
/// than a multi-KB JWT.
const NONCE_MAX_LEN: usize = 512;

/// Response body for `vault/proxy-login/0.1`. The `sealedSessionBlob`
/// is the same pluggable cipher envelope shape used by `vault/release` —
/// M2B.2b emits only the `didcomm-authcrypt` variant.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultProxyLoginResponseBody {
    sealed_session_blob: SealedEnvelopeWire,
    /// The cleartext session hints, under the framework's vendor-namespaced
    /// `ext` — the canonical response object is closed
    /// (`additionalProperties: false`), so these ride in the extension
    /// point rather than at the root (#857).
    ext: VaultProxyLoginExt,
}

/// `ext` wrapper for [`VaultProxyLoginResponseBody`] — one reverse-DNS
/// namespace per SPEC §4.5.1, following the `org.openvtc.*` convention the
/// step-up slice already uses.
#[derive(Debug, Serialize)]
struct VaultProxyLoginExt {
    #[serde(rename = "org.openvtc.vault-session")]
    session: VaultSessionExt,
}

/// Cleartext session hints the wallet can log / display without unsealing.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultSessionExt {
    /// Maintainer-assigned session id — opaque to the wallet, used by
    /// future `vault/session/{revoke, refresh}/0.1` calls. Same value as
    /// the `sessionId` inside the cleartext SessionBlob; exposed here so
    /// the wallet can index it without unsealing first (audit trail
    /// before decryption).
    session_id: String,
    /// Mirrors the cleartext SessionBlob's `expiresAt`, so the wallet's
    /// UI can show "session expires in N minutes" without unsealing.
    expires_at: String,
}

/// Reject the request unless the caller holds `cap` — by role, and by whatever
/// their ACL entry narrowed that to. `action` names the operation for the
/// rejection message (`"read"`, `"write"`, `"release"`, `"proxy-login"`,
/// `"sign-trust-task"`).
///
/// Capability semantics: `VaultRead` (list/get), `VaultWrite` (upsert/delete —
/// Admin + Initiator), `FillRelease` (release — + Application), `ProxyLogin`
/// (the VTA performs the login; same roles as FillRelease but the consumer
/// never sees the long-term secret), `SignTrustTask` (per-envelope signing on
/// the entry's principal DID — split from ProxyLogin so operators can limit
/// blast radius on Service consumers).
async fn require_capability(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    cap: Capability,
    action: &str,
) -> Result<(), TrustTaskOutcome> {
    super::helpers::require_capability(state, auth, doc, cap, &format!("vault {action}")).await
}

/// Whether the caller still stands as this dispatch found it and still carries
/// `cap`, asked after the wait on its DID document and before a secret sealed to
/// it leaves.
async fn still_allowed(
    state: &AppState,
    auth: &AuthClaims,
    cap: Capability,
) -> Result<(), AppError> {
    crate::auth::standing::recheck(auth).await?;
    if crate::operations::acl::caller_has_capability(&state.acl_ks, auth, cap).await {
        return Ok(());
    }
    Err(AppError::Forbidden(format!(
        "{} no longer carries the {cap:?} capability",
        auth.did
    )))
}

/// Reject if the caller may not act in `context_id` (when one is supplied).
///
/// Delegates to [`AuthClaims::has_context_access`] — the predicate the REST
/// routes already gate on — rather than testing `allowed_contexts` directly.
/// It previously did the latter, treating *any* empty `allowed_contexts` as
/// super-admin scope, which was wrong twice over:
///
/// - an empty list only means unrestricted for [`Role::Admin`]
///   (`AuthClaims::is_super_admin` requires the role *and* the empty list); for
///   every other role it means the entry is authorized **nowhere**. A
///   least-privilege approver (`role: reader`, no contexts, authority only to
///   *confer* via `approve_scope`) carries `VaultRead` by role derivation, so
///   the old check handed it vault access in every context — the exact opposite
///   of its intent;
/// - it compared contexts with `==`, so a context admin was denied its own
///   subtree, which `has_context_access`'s segment-aware ancestry allows.
fn enforce_context_scope(
    auth: &AuthClaims,
    context_id: Option<&str>,
    doc: &TrustTask<Value>,
) -> Result<(), TrustTaskOutcome> {
    let Some(ctx) = context_id else {
        return Ok(()); // No context filter — caller's full visibility applies.
    };
    if auth.has_context_access(ctx) {
        return Ok(());
    }
    Err(reject_with(
        doc,
        RejectReason::PermissionDenied {
            reason: format!("vault scope denied: caller is not authorised for context {ctx}"),
        },
    ))
}

/// `not_found` rejection used by the operator-facing lifecycle verbs
/// (delete / archive / unarchive / restore / purge) for a missing id. These
/// are `VaultWrite`-gated, so surfacing a distinct `not_found` (rather than
/// conflating it like the consumer-facing release/proxy/sign paths) isn't an
/// enumeration vector.
fn vault_not_found(doc: &TrustTask<Value>, verb: &str, id: &str) -> TrustTaskOutcome {
    reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!("vault/{verb}:notFound — no entry at id {id}"),
            details: None,
        },
    )
}

/// Optimistic-concurrency gate shared by the lifecycle verbs. Returns
/// `Some(reject)` on a version mismatch, `None` when the write may proceed.
fn check_expected_version(
    doc: &TrustTask<Value>,
    verb: &str,
    current: u32,
    expected: Option<u32>,
) -> Option<TrustTaskOutcome> {
    match expected {
        Some(v) if v != current => Some(reject_with(
            doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/{verb}:versionConflict — expectedVersion {v} != current version {current}"
                ),
                details: Some(serde_json::json!({ "currentVersion": current })),
            },
        )),
        _ => None,
    }
}

/// Map a [`LifecycleError`] from an illegal archival transition to a
/// Trust-Task rejection carrying an operator hint and the stable error code.
fn lifecycle_reject(
    doc: &TrustTask<Value>,
    verb: &str,
    id: &str,
    err: LifecycleError,
) -> TrustTaskOutcome {
    let hint = match err {
        LifecycleError::NotActive => "entry is not active (already archived or deleted)",
        LifecycleError::NotArchived => "entry is not archived",
        LifecycleError::AlreadyDeleted => {
            "entry is already in the trash — restore it (vault/restore) or purge it (vault/purge)"
        }
        LifecycleError::NotDeleted => "entry is not in the trash",
        LifecycleError::GraceExpired => {
            "the grace window has elapsed — the entry has been (or is about to be) purged"
        }
        // `LifecycleError` is `#[non_exhaustive]`.
        _ => "the entry's lifecycle state does not allow this",
    };
    reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!("vault/{verb}:{} — {hint} (id {id})", err.code()),
            details: None,
        },
    )
}

/// Post-transition lifecycle view returned by archive / unarchive / restore.
fn lifecycle_response(entry: &VaultEntry) -> VaultLifecycleResponseBody {
    VaultLifecycleResponseBody {
        id: entry.id.clone(),
        status: entry.status,
        version: entry.version,
        grace_until: entry.grace_until.clone(),
    }
}

/// The consumer-facing use paths (release / proxy-login / sign-trust-task)
/// refuse an archived or soft-deleted entry. Returns `Some(reject)` shaped as
/// the **same `not_found`** a missing entry yields — a consumer must not be
/// able to tell "archived/deleted" from "absent" (enumeration resistance,
/// matching the existing missing-entry conflation on these paths). The real
/// lifecycle state is logged for operators (the persisted audit row, emitted
/// by the spine, records the op + `not_found` outcome).
fn refuse_if_not_active(
    doc: &TrustTask<Value>,
    op: &str,
    entry: &VaultEntry,
) -> Option<TrustTaskOutcome> {
    if entry.status.is_active() {
        return None;
    }
    tracing::info!(
        entry_id = %entry.id,
        status = ?entry.status,
        op = %op,
        "vault: refusing a non-active entry on a use path (reported to caller as notFound)"
    );
    Some(reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!("vault/{op}:notFound — no entry at id {}", entry.id),
            details: None,
        },
    ))
}

/// Handler for `spec/vault/list/0.4`.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultRead, "read").await {
        return r;
    }

    let req: VaultListBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // Reject mutually-exclusive filter combinations the spec calls out.
    if req.used_since.is_some() && req.never_used == Some(true) {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "vault/list: usedSince and neverUsed are mutually exclusive".into(),
            },
        );
    }

    if let Err(r) = enforce_context_scope(auth, req.context_id.as_deref(), &doc) {
        return r;
    }

    // Translate the wire lifecycle selector to the store filter. Omitted →
    // Active-only (archived/deleted hidden); `all` returns every state.
    let (status, any_status) = match req.status.unwrap_or(VaultListStatusFilter::Active) {
        VaultListStatusFilter::Active => (Some(VaultStatus::Active), false),
        VaultListStatusFilter::Archived => (Some(VaultStatus::Archived), false),
        VaultListStatusFilter::Deleted => (Some(VaultStatus::Deleted), false),
        VaultListStatusFilter::All => (None, true),
    };

    let filter = VaultListFilter {
        context_id: req.context_id.as_deref(),
        target_origin_prefix: req.target_origin_prefix.as_deref(),
        target_did: req.target_did.as_deref(),
        target_ios_bundle_id: req.target_ios_bundle_id.as_deref(),
        target_android_package: req.target_android_package.as_deref(),
        secret_kind: req.secret_kind,
        tag: req.tag.as_deref(),
        used_since: req.used_since.as_deref(),
        never_used: req.never_used,
        expires_before: req.expires_before.as_deref(),
        breached: req.breached,
        status,
        any_status,
    };

    // Keyset pagination (`vault/list/0.4`): entries in `id` order, a page
    // resuming strictly after the last id the previous one returned, under the
    // filters its cursor was minted for. A maintainer with more matching
    // entries MUST return a `nextCursor`.
    let filters = list_cursor_filters(&req);
    let after = match req.cursor.as_deref() {
        Some(cursor) => match open_list_cursor(cursor, &filters) {
            Some(after) => Some(after),
            None => {
                return reject_declared(
                    &doc,
                    vti_specs::vault::list::v0_4::error_codes::CURSOR_INVALID,
                    "vault/list: the cursor was not issued by this VTA for these filters; list \
                     again from the first page",
                );
            }
        },
        None => None,
    };
    let limit = req.limit.map(|n| n as usize).unwrap_or(DEFAULT_LIST_LIMIT);

    // If the caller is not a super-admin and queried without a `contextId`
    // filter, narrow the result set to visible contexts only. This is
    // defence-in-depth in addition to `enforce_context_scope` — that path
    // covers the explicit-filter case; this one covers the
    // implicit-all-contexts case.
    //
    // Gated on `is_super_admin` rather than on `allowed_contexts` being
    // non-empty: an authorized-nowhere caller has an empty list too, and the
    // old test skipped the narrowing for it entirely — returning every entry
    // in every context to a caller entitled to none. Same defect as the
    // explicit-filter path above.
    let narrow = !auth.is_super_admin() && req.context_id.is_none();
    let visible =
        |e: &vti_common::vault::VaultEntry| !narrow || auth.has_context_access(&e.context_id);

    // One page read from the store, from the cursor (#2627), never every
    // entry and its secret decoded per page.
    let (entries, more) =
        match list_entries_page(&state.vault_ks, &filter, visible, after.as_deref(), limit).await {
            Ok(v) => v,
            Err(e) => return app_error_to_reject(&doc, e),
        };
    let next_cursor = more
        .then(|| entries.last().map(|e| list_cursor(&filters, &e.id)))
        .flatten();

    success_response(
        &doc,
        VaultListResponseBody {
            entries,
            next_cursor,
            redacted_fields: None,
        },
    )
}

/// The page size `vault/list` uses when the request names none.
const DEFAULT_LIST_LIMIT: usize = 100;

/// The filters of a `vault/list` request, as its cursor binds them.
fn list_cursor_filters(req: &VaultListBody) -> Value {
    let mut v = serde_json::to_value(req).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        o.remove("cursor");
        o.remove("limit");
    }
    v
}

fn list_filter_digest(filters: &Value) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json_canonicalizer::to_vec(filters).unwrap_or_default();
    hex::encode(&Sha256::digest(bytes)[..8])
}

/// `v1.<filter digest>.<base64url of the last entry id returned>`. Encodes no
/// secret state, so a cursor replayed weeks later is harmless.
fn list_cursor(filters: &Value, last_id: &str) -> String {
    use base64::Engine as _;
    format!(
        "v1.{}.{}",
        list_filter_digest(filters),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(last_id)
    )
}

/// The entry id a cursor resumes after, or `None` for one these filters were
/// not given.
fn open_list_cursor(cursor: &str, filters: &Value) -> Option<String> {
    use base64::Engine as _;
    let rest = cursor.strip_prefix("v1.")?;
    let (digest, id) = rest.split_once('.')?;
    if digest != list_filter_digest(filters) {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id)
        .ok()?;
    String::from_utf8(bytes).ok()
}

/// Handler for `spec/vault/get/0.3`.
pub(super) async fn handle_get(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultRead, "read").await {
        return r;
    }
    let req: VaultGetBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let entry = match get_vault_entry(&state.vault_ks, &req.id).await {
        Ok(Some(e)) => e,
        // Conflate not-found with permission-denied to deny enumeration.
        Ok(None) => {
            return app_error_to_reject(
                &doc,
                AppError::NotFound(format!("vault entry {} not found", req.id)),
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if let Err(r) = enforce_context_scope(auth, Some(&entry.context_id), &doc) {
        return r;
    }

    success_response(
        &doc,
        VaultGetResponseBody {
            entry,
            redacted_fields: None,
        },
    )
}

/// Handler for `spec/vault/upsert/0.4`. Create or update a vault entry;
/// secret material rides inside the pluggable `sealedSecret` envelope and
/// is unsealed server-side via [`unseal_secret`]. See the spec for the
/// full payload shape; this implementation honours every required field
/// and the spec's full error-code surface
/// (`context_not_found` is currently NOT enforced — the maintainer accepts
/// any contextId the consumer supplies; cross-checking against the
/// contexts keyspace lands in a follow-up).
pub(super) async fn handle_upsert(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultWrite, "write").await {
        return r;
    }

    let req: VaultUpsertBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    if let Err(r) = enforce_context_scope(auth, Some(&req.context_id), &doc) {
        return r;
    }

    // Load existing (if `id` supplied). Optimistic-concurrency check
    // happens after; we need the row for context-change-forbidden and
    // for the create-vs-update decision anyway.
    let existing: Option<StoredVaultEntry> = if let Some(id) = req.id.as_deref() {
        match get_stored_vault_entry(&state.vault_ks, id).await {
            Ok(e) => e,
            Err(e) => return app_error_to_reject(&doc, e),
        }
    } else {
        None
    };

    // An `expectedVersion` was supplied but there's no row at this id —
    // the client thinks it's updating something that doesn't exist.
    if existing.is_none() && req.expected_version.is_some() && req.id.is_some() {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/upsert:notFound — no entry at id {}",
                    req.id.as_deref().unwrap_or("(none)")
                ),
                details: None,
            },
        );
    }

    // Upsert refuses to silently resurrect an archived / soft-deleted entry —
    // overwriting it would wipe its lifecycle state (`status`, `deletedAt`,
    // `graceUntil`). The operator must explicitly `unarchive` / `restore`
    // (or `purge` then recreate) first. Active rows fall through unchanged.
    if let Some(e) = existing.as_ref()
        && e.entry.status != VaultStatus::Active
    {
        let (state_word, hint) = match e.entry.status {
            VaultStatus::Archived => (
                "archived",
                "unarchive it first (vault/unarchive) before editing",
            ),
            VaultStatus::Deleted => (
                "deleted",
                "restore it first (vault/restore), or vault/purge and recreate",
            ),
            VaultStatus::Active => unreachable!("guarded by the != Active check above"),
            // `VaultStatus` is `#[non_exhaustive]`: refused like any non-Active state.
            _ => ("inactive", "it is not active and cannot be edited"),
        };
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/upsert:entry_{state_word} — entry {} is {state_word}; {hint}",
                    e.entry.id
                ),
                details: Some(serde_json::json!({ "status": e.entry.status })),
            },
        );
    }

    // Forbid changing the contextId of an existing entry.
    if let Some(e) = existing.as_ref()
        && e.entry.context_id != req.context_id
    {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/upsert:contextChangeForbidden — entry {} is in context {}; cannot move to {}. Delete and recreate instead.",
                    e.entry.id, e.entry.context_id, req.context_id
                ),
                details: Some(serde_json::json!({
                    "currentContext": e.entry.context_id,
                    "requestedContext": req.context_id,
                })),
            },
        );
    }

    // Optimistic concurrency for updates.
    if let (Some(e), Some(v)) = (existing.as_ref(), req.expected_version)
        && e.entry.version != v
    {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/upsert:versionConflict — expectedVersion {v} != current version {}",
                    e.entry.version
                ),
                details: Some(serde_json::json!({ "currentVersion": e.entry.version })),
            },
        );
    }

    // Resolve the secret. Three cases:
    //   - sealed_secret supplied → unseal it.
    //   - no sealed_secret, existing entry → reuse existing secret.
    //   - no sealed_secret, create → secret_required.
    let mut secret: VaultSecret = match (&req.sealed_secret, existing.as_ref()) {
        // The `'unseal` label is only `break`-targeted by the cfg-gated TSP arm
        // below; with the `tsp` feature off it is unused (the didcomm path falls
        // through to the block's tail value), so silence the lint there.
        #[cfg_attr(not(feature = "tsp"), allow(unused_labels))]
        (Some(env), _) => 'unseal: {
            // Envelope-variant check stays here (the route owns the
            // `SealedEnvelope` wire shape); the unpack + sender cross-check +
            // cleartext deserialise are the operations-layer crypto (P2.4).
            // TSP arm: when the `tsp` feature is on, a `tsp-message` envelope is
            // unsealed via TSP (mirrors the didcomm-authcrypt path below). On
            // success it `break`s the resolved secret out of the `'unseal`
            // block; on failure it `return`s a reject. With the feature off,
            // `TspMessage` falls through to `other =>` and is rejected as
            // `envelopeUnsupported`.
            #[cfg(feature = "tsp")]
            if let SealedEnvelope::TspMessage { message } = env {
                // Unsealing looks like it should need no route — the
                // decryption key comes from the ATM's secrets resolver — but
                // `TspOps::unpack_bytes` reads the envelope's intended receiver
                // off `ATMProfile::dids()`, which has no answer without a
                // mediator. So a profile built to unseal and nothing else
                // cannot unseal either. See `TspTransport`.
                let transport = match state.tsp_transport() {
                    Some(t) => t,
                    // With a mediator configured the session is down for now;
                    // without one this VTA takes no TSP.
                    None if state.config.read().await.messaging.is_some() => {
                        return reject_with(&doc, RejectReason::Unavailable { retry_after: None });
                    }
                    None => return envelope_unsupported(state, &doc, env),
                };
                use crate::operations::vault::upsert::UnsealError;
                match crate::operations::vault::upsert::unseal_tsp_secret(
                    &transport, &auth.did, message,
                )
                .await
                {
                    Ok(s) => break 'unseal s,
                    Err(UnsealError::SenderMismatch { sender, caller }) => {
                        return reject_with(
                            &doc,
                            RejectReason::PermissionDenied {
                                reason: format!(
                                    "vault/upsert:sealedSecretInvalid — TSP sender {sender} does not match authenticated caller {caller}"
                                ),
                            },
                        );
                    }
                    Err(UnsealError::UnpackFailed(e)) => {
                        return reject_with(
                            &doc,
                            RejectReason::TaskFailed {
                                reason: format!(
                                    "vault/upsert:sealedSecretInvalid — TSP unpack: {e}"
                                ),
                                details: Some(serde_json::json!({ "reason": "unpack_failed" })),
                            },
                        );
                    }
                    Err(UnsealError::MissingSender) => {
                        return reject_with(
                            &doc,
                            RejectReason::TaskFailed {
                                reason:
                                    "vault/upsert:sealedSecretInvalid — TSP message has no sender"
                                        .into(),
                                details: Some(serde_json::json!({ "reason": "missing_sender" })),
                            },
                        );
                    }
                    Err(UnsealError::CleartextInvalid(e)) => {
                        return reject_with(
                            &doc,
                            RejectReason::TaskFailed {
                                reason: format!(
                                    "vault/upsert:sealedSecretInvalid — cleartext not a VaultSecret: {e}"
                                ),
                                details: Some(
                                    serde_json::json!({ "reason": "cleartext_schema_invalid" }),
                                ),
                            },
                        );
                    }
                }
            }
            let jwe = match env {
                SealedEnvelope::DidcommAuthcrypt { jwe } => jwe,
                other => return envelope_unsupported(state, &doc, other),
            };
            let atm = match state.atm.as_ref() {
                Some(atm) => atm,
                None => return envelope_unsupported(state, &doc, env),
            };
            use crate::operations::vault::upsert::UnsealError;
            match crate::operations::vault::upsert::unseal_secret(atm, &auth.did, jwe).await {
                Ok(s) => s,
                Err(UnsealError::SenderMismatch { sender, caller }) => {
                    return reject_with(
                        &doc,
                        RejectReason::PermissionDenied {
                            reason: format!(
                                "vault/upsert:sealedSecretInvalid — JWE sender {sender} does not match authenticated caller {caller}"
                            ),
                        },
                    );
                }
                Err(UnsealError::UnpackFailed(e)) => {
                    return reject_with(
                        &doc,
                        RejectReason::TaskFailed {
                            reason: format!(
                                "vault/upsert:sealedSecretInvalid — DIDComm unpack: {e}"
                            ),
                            details: Some(serde_json::json!({ "reason": "unpack_failed" })),
                        },
                    );
                }
                Err(UnsealError::MissingSender) => {
                    return reject_with(
                        &doc,
                        RejectReason::TaskFailed {
                            reason: "vault/upsert:sealedSecretInvalid — JWE has no sender (from)"
                                .into(),
                            details: Some(serde_json::json!({ "reason": "missing_sender" })),
                        },
                    );
                }
                Err(UnsealError::CleartextInvalid(e)) => {
                    return reject_with(
                        &doc,
                        RejectReason::TaskFailed {
                            reason: format!(
                                "vault/upsert:sealedSecretInvalid — cleartext not a VaultSecret: {e}"
                            ),
                            details: Some(
                                serde_json::json!({ "reason": "cleartext_schema_invalid" }),
                            ),
                        },
                    );
                }
            }
        }
        (None, Some(e)) => e.secret.clone(),
        (None, None) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/upsert:secretRequired — secretKind {:?} needs `sealedSecret` on create",
                        req.secret_kind
                    ),
                    details: None,
                },
            );
        }
    };

    // A free-standing `signingKeyId` names a key in the writer's own namespace
    // (`keys/_shared/0.2` CONVENTIONS §6.3, VTI-B084). The entry is signed
    // later with no caller to resolve it for, so it keeps the key as stored.
    if let VaultSecret::DidSelfIssued { signing_key_id, .. }
    | VaultSecret::DidcommPeer { signing_key_id, .. } = &mut secret
        && !vta_keys::owner::is_did_url(signing_key_id)
    {
        let vta_did = super::key_names::vta_did(state).await;
        let resolved = async {
            let handle =
                vta_keys::owner::handle_of(&state.keys_ks, &auth.did, vta_did.as_deref()).await?;
            vta_keys::owner::resolve(&state.keys_ks, handle.as_deref(), signing_key_id).await
        }
        .await;
        match resolved {
            Ok(storage) => {
                if state
                    .keys_ks
                    .get_raw(crate::keys::store_key(&storage))
                    .await
                    .is_ok_and(|r| r.is_some())
                {
                    *signing_key_id = storage;
                }
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }

    // Key custody rule 7, at write time: a DID-anchored entry's `signingKeyId`
    // must be a key in this entry's context subtree. The signing path checks it
    // again at use (which also covers entries written before this check); this
    // refuses the entry up front, with a reason the writer can act on, rather
    // than storing one that can never sign.
    if let VaultSecret::DidSelfIssued { signing_key_id, .. }
    | VaultSecret::DidcommPeer { signing_key_id, .. } = &secret
        && let Err(e) = crate::operations::key_custody::require_referenced_key_in_scope(
            &state.keys_ks,
            signing_key_id,
            &req.context_id,
            &state.audit_sink,
            &auth.did,
            super::helpers::TRANSPORT_TRUST_TASK,
        )
        .await
    {
        return app_error_to_reject(&doc, e);
    }

    // And a key of the entry's own DID: signing with it names that key's
    // method, which is whose signature it is.
    if let VaultSecret::DidSelfIssued {
        did,
        signing_key_id,
        ..
    }
    | VaultSecret::DidcommPeer {
        peer_did: did,
        signing_key_id,
        ..
    } = &secret
    {
        use crate::operations::persona::{PersonaStores, Relationship};
        let mut judged = Ok(());
        // Its key for either purpose: the DID may list it for one alone.
        for relationship in [Relationship::Authentication, Relationship::AssertionMethod] {
            judged = crate::operations::vault::entry_signing_key(
                PersonaStores::from_state(state),
                did,
                signing_key_id,
                relationship,
            )
            .await
            .map(|_| ());
            if judged.is_ok() {
                break;
            }
        }
        if let Err(e) = judged {
            return app_error_to_reject(&doc, e);
        }
    }

    if !secret.matches_kind(req.secret_kind) {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/upsert:sealedSecretInvalid — declared secretKind {:?} does not match secret variant {:?}",
                    req.secret_kind,
                    secret.kind()
                ),
                details: Some(serde_json::json!({
                    "declaredKind": serde_json::to_value(req.secret_kind).ok(),
                    "secretVariant": serde_json::to_value(secret.kind()).ok(),
                })),
            },
        );
    }

    // A password entry's login URL is where `vault/proxy-login` will later
    // POST the password. Refuse one the driver would refuse, now, so a writer
    // learns at write time rather than at first use. Only a newly sealed
    // secret is checked: a metadata-only update keeps the stored secret, and
    // the driver checks it again at use.
    #[cfg(feature = "webvh")]
    if req.sealed_secret.is_some()
        && let VaultSecret::Password {
            login_config: Some(login_config),
            ..
        } = &secret
        && let Err(e) =
            crate::operations::vault::password_post::validate_login_url(&login_config.login_url)
    {
        return reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!("vault/upsert:sealedSecretInvalid — loginConfig.loginUrl: {e}"),
                details: Some(serde_json::json!({ "reason": "login_url_invalid" })),
            },
        );
    }

    // Build the resulting VaultEntry. Some fields come from `existing`
    // (immutable / sticky), some from the request, some are computed.
    let now = vta_sdk::tt_time::now_rfc3339_offset();
    let is_create = existing.is_none();
    let secret_rotated_password =
        req.sealed_secret.is_some() && matches!(req.secret_kind, SecretKind::Password);

    let entry = VaultEntry {
        id: existing
            .as_ref()
            .map(|e| e.entry.id.clone())
            .or(req.id.clone())
            .unwrap_or_else(|| format!("vault_{}", Uuid::new_v4().simple())),
        context_id: req.context_id,
        targets: req.targets,
        label: req.label,
        secret_kind: req.secret_kind,
        tags: if req.clear_fields.contains(&ClearableField::Tags) {
            Vec::new()
        } else {
            req.tags
        },
        notes: if req.clear_fields.contains(&ClearableField::Notes) {
            None
        } else {
            req.notes
        },
        favicon: if req.clear_fields.contains(&ClearableField::Favicon) {
            None
        } else {
            req.favicon
        },
        selectors: if req.clear_fields.contains(&ClearableField::Selectors) {
            Vec::new()
        } else {
            req.selectors
        },
        custom_field_names: if req.clear_fields.contains(&ClearableField::CustomFieldNames) {
            Vec::new()
        } else {
            req.custom_field_names
        },
        // Attachments are not exposed on upsert — they round-trip from
        // existing rows untouched. Future task vault/attachments/*
        // manages them.
        attachments: existing
            .as_ref()
            .map(|e| e.entry.attachments.clone())
            .unwrap_or_default(),
        expires_at: if req.clear_fields.contains(&ClearableField::ExpiresAt) {
            None
        } else {
            req.expires_at
        },
        // Sticky from existing — maintainer-set fields.
        breached_at: existing.as_ref().and_then(|e| e.entry.breached_at.clone()),
        password_changed_at: if (is_create && matches!(req.secret_kind, SecretKind::Password))
            || secret_rotated_password
        {
            Some(now.clone())
        } else {
            existing
                .as_ref()
                .and_then(|e| e.entry.password_changed_at.clone())
        },
        created_at: existing
            .as_ref()
            .map(|e| e.entry.created_at.clone())
            .unwrap_or_else(|| now.clone()),
        created_by: existing
            .as_ref()
            .and_then(|e| e.entry.created_by.clone())
            .or_else(|| Some(auth.did.clone())),
        updated_at: now,
        updated_by: Some(auth.did.clone()),
        last_used_at: existing.as_ref().and_then(|e| e.entry.last_used_at.clone()),
        version: existing.as_ref().map(|e| e.entry.version + 1).unwrap_or(1),
        // Maintainer-derived from the canonical secret. Producer-supplied
        // values on the wire are intentionally ignored — the canonical
        // schema declares this field read-only and we recompute every
        // upsert + rotation. Stays in sync with the actual signing key
        // for did-self-issued / didcomm-peer entries.
        principal_did: VaultEntry::principal_did_from_secret(&secret),
        // Upsert only ever writes Active rows: a create is Active, and an
        // update is guarded above to reject non-Active existing entries, so we
        // never clobber a tombstone here.
        status: VaultStatus::Active,
        archived_at: None,
        deleted_at: None,
        grace_until: None,
    };

    let record = StoredVaultEntry {
        entry: entry.clone(),
        secret,
    };
    if let Err(e) = put_stored_vault_entry(&state.vault_ks, &record).await {
        return app_error_to_reject(&doc, e);
    }

    success_response(
        &doc,
        VaultUpsertResponseBody {
            entry,
            was_created: is_create,
        },
    )
}

/// Handler for `spec/vault/delete/0.1`.
///
/// Default (soft) delete moves the entry to a **recoverable** `Deleted`
/// tombstone: the row and its secret are retained but blocked from use
/// (release / proxy-login / sign-trust-task all refuse it), and it is
/// restorable via `vault/restore` until the vault sweeper hard-purges it at
/// `graceUntil` (= now + `vault.grace_days`, default 30). `force: true`
/// bypasses the window and **hard-deletes immediately** — the secret bytes
/// are zeroised by the keyspace `remove` and there is no recovery
/// (equivalent to `vault/purge`).
///
/// Enumeration-resistance: a missing entry returns `not_found` regardless of
/// whether the caller would have had read access to it.
///
/// The audit row (action `vault.delete`, plus the `reason` as `detail`) is
/// emitted by the dispatch spine, covering success and denied paths alike.
pub(super) async fn handle_delete(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultWrite, "write").await {
        return r;
    }

    let req: VaultDeleteBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let mut existing = match get_stored_vault_entry(&state.vault_ks, &req.id).await {
        Ok(Some(e)) => e,
        Ok(None) => return vault_not_found(&doc, "delete", &req.id),
        Err(e) => return app_error_to_reject(&doc, e),
    };

    // Defence-in-depth: even with VaultWrite, narrow callers must be in
    // the entry's context. Same shape as the read path.
    if let Err(r) = enforce_context_scope(auth, Some(&existing.entry.context_id), &doc) {
        return r;
    }
    if let Some(r) =
        check_expected_version(&doc, "delete", existing.entry.version, req.expected_version)
    {
        return r;
    }

    let now = crate::clock::now();
    let now_str = crate::clock::rfc3339_offset(now);

    // Forced hard delete (== purge): irreversible, zeroises the secret.
    if req.force {
        if let Err(e) = removal_on_record(
            state,
            auth,
            &doc,
            "vault.delete",
            &req.id,
            Some(&existing.entry.context_id),
        )
        .await
        {
            return app_error_to_reject(&doc, e);
        }
        if let Err(e) = delete_vault_entry(&state.vault_ks, &req.id).await {
            return app_error_to_reject(&doc, e);
        }
        return success_response(
            &doc,
            VaultDeleteResponseBody {
                id: req.id,
                deleted_at: now_str.clone(),
                grace_until: now_str, // == deletedAt → no grace window
            },
        );
    }

    // Recoverable soft delete (tombstone with a real grace window).
    let grace_days = state.config.read().await.vault.grace_days;
    let grace_until = crate::clock::rfc3339_offset(crate::clock::add(
        now,
        crate::clock::days(grace_days.into()),
    ));
    if let Err(e) = existing
        .entry
        .soft_delete(&now_str, &grace_until, Some(&auth.did))
    {
        return lifecycle_reject(&doc, "delete", &req.id, e);
    }
    if let Err(e) = put_stored_vault_entry(&state.vault_ks, &existing).await {
        return app_error_to_reject(&doc, e);
    }
    success_response(
        &doc,
        VaultDeleteResponseBody {
            id: req.id,
            deleted_at: now_str,
            grace_until,
        },
    )
}

/// Handler for `spec/vault/archive/0.1` — soft-disable an `Active` entry so
/// it drops out of the default `vault/list` and is refused for use, while
/// staying restorable via `vault/unarchive`. Auth: VaultWrite.
pub(super) async fn handle_archive(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_lifecycle_transition(state, auth, doc, "archive", |entry, now, actor| {
        entry.archive(now, actor)
    })
    .await
}

/// Handler for `spec/vault/unarchive/0.1` — return an `Archived` entry to
/// `Active`. Auth: VaultWrite.
pub(super) async fn handle_unarchive(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_lifecycle_transition(state, auth, doc, "unarchive", |entry, now, actor| {
        entry.unarchive(now, actor)
    })
    .await
}

/// Handler for `spec/vault/restore/0.1` — undelete a soft-deleted entry back
/// to `Active`, allowed only while still inside the grace window. A
/// `grace_expired` rejection means the sweeper has (or is about to) purge it.
/// Auth: VaultWrite.
pub(super) async fn handle_restore(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    handle_lifecycle_transition(state, auth, doc, "restore", |entry, now, actor| {
        entry.restore(now, actor)
    })
    .await
}

/// Shared body for `archive` / `unarchive` / `restore`: load → context-scope
/// → optimistic-concurrency → apply the in-place [`VaultEntry`] transition →
/// persist → return the post-transition lifecycle view. The transition
/// closure is the only per-verb difference.
async fn handle_lifecycle_transition(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    verb: &str,
    transition: impl Fn(&mut VaultEntry, &str, Option<&str>) -> Result<(), LifecycleError>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultWrite, verb).await {
        return r;
    }
    let req: VaultLifecycleBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let mut existing = match get_stored_vault_entry(&state.vault_ks, &req.id).await {
        Ok(Some(e)) => e,
        Ok(None) => return vault_not_found(&doc, verb, &req.id),
        Err(e) => return app_error_to_reject(&doc, e),
    };
    if let Err(r) = enforce_context_scope(auth, Some(&existing.entry.context_id), &doc) {
        return r;
    }
    if let Some(r) =
        check_expected_version(&doc, verb, existing.entry.version, req.expected_version)
    {
        return r;
    }
    let now = vta_sdk::tt_time::now_rfc3339_offset();
    if let Err(e) = transition(&mut existing.entry, &now, Some(&auth.did)) {
        return lifecycle_reject(&doc, verb, &req.id, e);
    }
    if let Err(e) = put_stored_vault_entry(&state.vault_ks, &existing).await {
        return app_error_to_reject(&doc, e);
    }
    success_response(&doc, lifecycle_response(&existing.entry))
}

/// Put a removal from the vault for good on record before it: the secret is not
/// there to be asked about afterwards. How it ended is the row the dispatch spine
/// writes (`DispatchAudit`).
pub(super) async fn removal_on_record(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    action: &str,
    id: &str,
    context_id: Option<&str>,
) -> Result<(), AppError> {
    crate::audit::Removal {
        sink: &state.audit_sink,
        action,
        actor: &auth.did,
        resource: id,
        channel: super::helpers::TRANSPORT_TRUST_TASK,
        context_id,
        detail: doc.payload.get("reason").and_then(Value::as_str),
    }
    .requested()
    .await
}

/// Handler for `spec/vault/purge/0.1` — irreversibly hard-delete an entry
/// (typically an already-`Deleted` tombstone, but valid on any entry),
/// skipping the grace window. The secret bytes are zeroised on removal.
/// Auth: VaultWrite.
pub(super) async fn handle_purge(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::VaultWrite, "purge").await {
        return r;
    }
    let req: VaultLifecycleBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let existing = match get_stored_vault_entry(&state.vault_ks, &req.id).await {
        Ok(Some(e)) => e,
        Ok(None) => return vault_not_found(&doc, "purge", &req.id),
        Err(e) => return app_error_to_reject(&doc, e),
    };
    if let Err(r) = enforce_context_scope(auth, Some(&existing.entry.context_id), &doc) {
        return r;
    }
    if let Some(r) =
        check_expected_version(&doc, "purge", existing.entry.version, req.expected_version)
    {
        return r;
    }
    if let Err(e) = removal_on_record(
        state,
        auth,
        &doc,
        "vault.purge",
        &req.id,
        Some(&existing.entry.context_id),
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }
    if let Err(e) = delete_vault_entry(&state.vault_ks, &req.id).await {
        return app_error_to_reject(&doc, e);
    }
    success_response(
        &doc,
        VaultPurgeResponseBody {
            id: req.id,
            purged: true,
        },
    )
}

/// Handler for `spec/vault/release/0.2`. Releases the cleartext secret
/// material of an entry to the requesting consumer, wrapped in a
/// DIDComm-authcrypt envelope sealed to the caller's keyAgreement key.
///
/// M2A.3 flow:
/// 1. `require_fill_release` — Admin / Initiator / Application pass.
/// 2. Parse body, load entry by id (`not_found` if absent, conflated
///    with absence-of-read-access for enumeration resistance).
/// 3. `enforce_context_scope` against the entry's context.
/// 4. Default policy: allow (M3 swaps in `regorus`). Step-up demand
///    is not exercised in M2A.3 — the spec's `step_up_required`
///    error code lands when policy-driven decisions arrive.
/// 5. Cap TTL at 60 s (the maintainer-policy ceiling; client
///    `ttlSecondsHint` is honoured up to that cap).
/// 6. Build a DIDComm `Message` carrying the `VaultSecret` JSON as
///    body. Authcrypt it from the VTA to `auth.did`
///    (`vti_common::didcomm_pack::pack_authcrypt`, never signed first) —
///    ATM resolves the consumer's X25519 keyAgreement from their DID
///    document (cached on `state.did_resolver`).
/// 7. Update the stored entry's `last_used_at` (NOT a version bump
///    — that's reserved for user-visible mutations; `last_used_at`
///    is server-managed metadata).
/// 8. Return the JWE inside a `SealedEnvelope { envelope:
///    "didcomm-authcrypt", jwe }` per the canonical schema.
///
/// Audit-log wiring for vault events lands when the audit module
/// gains a `vault.*` event variant — same hold as in M2A.2.
pub(super) async fn handle_release(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(state, auth, &doc, Capability::FillRelease, "release").await
    {
        return r;
    }

    let req: VaultReleaseBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let stored = match get_stored_vault_entry(&state.vault_ks, &req.entry_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!("vault/release:notFound — no entry at id {}", req.entry_id),
                    details: None,
                },
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if let Err(r) = enforce_context_scope(auth, Some(&stored.entry.context_id), &doc) {
        return r;
    }

    // Before the daily quota below, so a release this VTA cannot answer does not
    // use one up.
    let (atm, vta_did) = match secret_sealer(state, &doc, release_codes::ENVELOPE_UNSUPPORTED).await
    {
        Ok(sealer) => sealer,
        Err(r) => return r,
    };

    // Context policy is a resource-bound guardrail: release (secret export) is
    // gated by the entry's context regardless of the actor — even the
    // super-admin — so a fleet/owner-set policy binds every release. Resolved
    // across the whole ancestor chain so a child context can only tighten, never
    // re-enable.
    match crate::contexts::effective_context_policy(&state.contexts_ks, &stored.entry.context_id)
        .await
    {
        Ok(policy) => {
            if !policy.allows_export() {
                return app_error_to_reject(
                    &doc,
                    AppError::Forbidden(format!(
                        "vault release is disabled by the policy of context {}",
                        stored.entry.context_id
                    )),
                );
            }
            if let Some(limit) = policy.quota_for("vault/release")
                && let Err(e) = crate::contexts::enforce_daily_quota(
                    &state.contexts_ks,
                    &stored.entry.context_id,
                    "vault/release",
                    limit,
                )
                .await
            {
                return app_error_to_reject(&doc, e);
            }
        }
        Err(e) => return app_error_to_reject(&doc, e),
    }

    // Archived / soft-deleted entries are not releasable — refuse as
    // not_found (a consumer can't distinguish lifecycle state from absence).
    if let Some(reject) = refuse_if_not_active(&doc, "release", &stored.entry) {
        return reject;
    }

    // Step-up gate (P0.13): honour an operator-configured `vault/release`
    // Step-up (vault/release floor) is enforced centrally by the PDP gate.

    // Seal the secret to the holder (operations layer; P2.4). The seal step
    // camelCases the `VaultSecret.kind` sealed inside the JWE — the edge
    // transform can't reach ciphertext.
    match crate::operations::vault::release::release_secret(
        atm,
        &state.vault_ks,
        &state.audit_sink,
        &vta_did,
        &auth.did,
        stored,
        req.ttl_seconds_hint,
        super::transport::audit_channel(),
        still_allowed(state, auth, Capability::FillRelease),
    )
    .await
    {
        Ok(out) => success_response(
            &doc,
            VaultReleaseResponseBody {
                sealed_secret: SealedEnvelopeWire::DidcommAuthcrypt { jwe: out.jwe },
                secret_kind: out.secret_kind,
                ttl_seconds: out.ttl_seconds,
            },
        ),
        Err(e) => app_error_to_reject(&doc, e),
    }
}

/// Handler for `spec/vault/proxy-login/0.2`. Two drivers wired today:
///
/// - **`did-self-issued`** (M2B.2b): VTA mints a SIOPv2 id_token on
///   the entry's behalf, wraps it in a [`SessionBlob`] with a single
///   `Authorization: Bearer …` header. Long-term signing key never
///   leaves the VTA.
/// - **`password`** with a `loginConfig` (M2B.5): VTA performs an
///   HTTP POST against the configured login URL with the entry's
///   credentials, captures the resulting Set-Cookie headers, and
///   returns them in a [`SessionBlob`] for the consumer to inject
///   into its browser. Long-term password leaves the VTA only as
///   the body of one outbound HTTPS request.
///
/// `password` without a `loginConfig` rejects with `not_proxyable`
/// (consumer falls back to `vault/release` for browser-fill). Other
/// secret kinds (`passkey`, `oauth-tokens`, `didcomm-peer`,
/// `bearer-token`, `ssh-key`, `custom`) reject with
/// `not_implemented` — future drivers will light them up.
pub(super) async fn handle_proxy_login(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(r) =
        require_capability(state, auth, &doc, Capability::ProxyLogin, "proxy-login").await
    {
        return r;
    }

    let req: VaultProxyLoginBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // Defense-in-depth nonce bounds check. The canonical schema
    // enforces `minLength: 1, maxLength: 512`; this guard handles
    // requests that bypassed schema validation (e.g. dispatcher
    // changes that disable schema-first parsing).
    if let Some(n) = req.nonce.as_deref()
        && (n.is_empty() || n.len() > NONCE_MAX_LEN)
    {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: format!(
                    "vault/proxy-login: nonce length {} outside [1, {NONCE_MAX_LEN}]",
                    n.len()
                ),
            },
        );
    }

    // Load entry — conflate not-found with permission-denied to deny
    // enumeration (matches handle_release).
    let stored = match get_stored_vault_entry(&state.vault_ks, &req.entry_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/proxy-login:notFound — no entry at id {}",
                        req.entry_id
                    ),
                    details: None,
                },
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if let Err(r) = enforce_context_scope(auth, Some(&stored.entry.context_id), &doc) {
        return r;
    }

    // Archived / soft-deleted entries can't be proxy-logged-in — refuse as
    // not_found (enumeration resistance).
    if let Some(reject) = refuse_if_not_active(&doc, "proxy-login", &stored.entry) {
        return reject;
    }

    // Step-up (vault/proxy-login floor) is enforced centrally by the PDP gate.

    let (atm, vta_did) =
        match secret_sealer(state, &doc, proxy_login_codes::ENVELOPE_UNSUPPORTED).await {
            Ok(sealer) => sealer,
            Err(r) => return r,
        };

    // Driver dispatch + session-blob sealing (operations layer; P2.4). The
    // typed `ProxyLoginError` maps back to the canonical spec reject codes.
    use crate::operations::vault::proxy_login::ProxyLoginError;
    match crate::operations::vault::proxy_login::proxy_login(
        atm,
        &state.vault_ks,
        crate::operations::persona::PersonaStores::from_state(state),
        &state.imported_ks,
        &state.contexts_ks,
        &state.audit_sink,
        &state.key_engine,
        &vta_did,
        &auth.did,
        stored,
        req.target,
        req.nonce,
        req.ttl_seconds_hint,
        still_allowed(state, auth, Capability::ProxyLogin),
    )
    .await
    {
        Ok(out) => success_response(
            &doc,
            VaultProxyLoginResponseBody {
                sealed_session_blob: SealedEnvelopeWire::DidcommAuthcrypt { jwe: out.jwe },
                ext: VaultProxyLoginExt {
                    session: VaultSessionExt {
                        session_id: out.session_id,
                        expires_at: out.expires_at,
                    },
                },
            },
        ),
        Err(ProxyLoginError::NoAudience { entry_targets }) => reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason:
                    "vault/proxy-login:no_audience — entry has no DID or web-origin target to use as SIOP audience"
                        .into(),
                details: Some(serde_json::json!({ "entryTargets": entry_targets })),
            },
        ),
        Err(ProxyLoginError::NotProxyable) => reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason:
                    "vault/proxy-login:notProxyable — password entry has no loginConfig; use vault/release for browser-fill"
                        .into(),
                details: Some(serde_json::json!({
                    "secretKind": "password",
                    "remediation": "fall back to vault/release/0.1",
                })),
            },
        ),
        Err(ProxyLoginError::NotImplemented { kind }) => reject_with(
            &doc,
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/proxy-login:not_implemented — entry secretKind {kind} has no proxy-login driver yet"
                ),
                details: Some(serde_json::json!({
                    "secretKind": kind,
                    "supportedKinds": ["did-self-issued", "password"],
                })),
            },
        ),
        #[cfg(feature = "webvh")]
        Err(ProxyLoginError::PasswordPost(e)) => {
            reject_with(&doc, password_post_error_to_reject(&e, &req.entry_id))
        }
        Err(ProxyLoginError::App(e)) => app_error_to_reject(&doc, e),
    }
}

// ─── vault/sign-trust-task/0.1 ─────────────────────────────────────

/// Request body for `vault/sign-trust-task/0.1`. Mirrors the canonical
/// schema. `consumerContext` / `stepUpProof` are accepted but not yet
/// consumed (M3 policy engine will read consumerContext; step-up gating
/// across sign-trust-task lands as a follow-up to the proxy-login wiring).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VaultSignTrustTaskBody {
    entry_id: String,
    unsigned_envelope: Value,
    #[serde(default)]
    #[allow(dead_code)]
    consumer_context: Option<Value>,
    // (`step_up_proof` removed in P0.13: enforced by the pre-dispatch policy
    // gate, which reads the session's ACR.)
    /// Namespaced extensions. Carries `org.openvtc.uv-consent` — the device's
    /// UV approval — with an `auth/oob/grant` envelope.
    #[serde(default)]
    ext: Option<Value>,
    /// Declared by the schema; step-up is decided by the pre-dispatch policy
    /// gate from the session's ACR (P0.13), so it is accepted and not read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[allow(dead_code)]
    step_up_proof: Option<Value>,
}

/// Response body for `vault/sign-trust-task/0.1`. Same `unsigned_envelope`
/// the consumer submitted with a `proof` field attached.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct VaultSignTrustTaskResponseBody {
    signed_envelope: Value,
}

/// The service's side of a wallet sign-in approved on the member's phone
/// (`oob_sign_in::RemoteApproval`): who may approve (the operator's
/// designation, `operations::device::uv_approver_eligible`), and the signed
/// `task-consent/request` pushed to them — the same document, and the same push
/// path, as a consent the PDP raises, so the phone app answers it with the
/// `task-consent/decision/0.2` it already sends.
/// The sentence the phone shows: where, from which browser, until when. At
/// most 500 characters, the schema's bound on an effect's `summary`.
fn sign_in_summary(ask: &crate::operations::vault::oob_sign_in::RemoteAsk, until: &str) -> String {
    let text = match &ask.authorized_did {
        Some(key) => format!(
            "Let the key ending {} sign as you at {}, asked for from \"{}\". It can then act \
             as you there until {until}.",
            key_fingerprint(key),
            ask.origin,
            ask.device_name
        ),
        None => format!(
            "Sign in to {} from your browser \"{}\". That browser can then act as you on {} \
             until {until}.",
            ask.origin, ask.device_name, ask.origin
        ),
    };
    text.chars().take(500).collect()
}

/// The last eight characters of a `did:key`'s multibase, in two groups of
/// four: the form wallets show a key in.
fn key_fingerprint(did_key: &str) -> String {
    let tail: Vec<char> = did_key.chars().rev().take(8).collect::<Vec<_>>();
    let tail: String = tail.into_iter().rev().collect();
    let (a, b) = tail.split_at(tail.len().min(4));
    format!("{a} {b}")
}

struct StateRemoteApproval<'a> {
    state: &'a AppState,
}

#[async_trait::async_trait]
impl crate::operations::vault::oob_sign_in::RemoteApproval for StateRemoteApproval<'_> {
    async fn approver_permitted(
        &self,
        device_did: &str,
        approver: &str,
    ) -> Result<bool, crate::error::AppError> {
        let named = super::policy_gate::all_named_approvers(self.state).await?;
        let now = crate::clock::now_secs_u64();
        crate::operations::device::uv_approver_permitted(
            &self.state.acl_ks,
            device_did,
            approver,
            &named,
            now,
        )
        .await
    }

    async fn ask(
        &self,
        pending: &crate::policy::consent::PendingTaskConsent,
        ask: &crate::operations::vault::oob_sign_in::RemoteAsk,
    ) -> Result<(), crate::error::AppError> {
        use crate::policy::types::{Discloses, SideEffectLevel, TaskClass};
        let Some(approver) = pending.bound_approver.clone() else {
            return Err(crate::error::AppError::Internal(
                "a remote approval request names no approver".into(),
            ));
        };
        let until = i64::try_from(ask.not_after)
            .ok()
            .and_then(crate::clock::from_unix_secs)
            // `%Y-%m-%d %H:%M UTC`
            .map(|t| {
                format!(
                    "{} UTC",
                    crate::clock::rfc3339_secs(t)[..16].replacen('T', " ", 1)
                )
            })
            .unwrap_or_else(|| "the grant expires".into());
        let mut detail = serde_json::Map::new();
        detail.insert("origin".into(), serde_json::json!(ask.origin));
        detail.insert("device".into(), serde_json::json!(ask.device_name));
        detail.insert("notAfter".into(), serde_json::json!(ask.not_after));
        let kind = match &ask.authorized_did {
            Some(key) => {
                detail.insert("signingKeyDid".into(), serde_json::json!(key));
                "authorizeSigningKey"
            }
            None => "signIn",
        };
        let effects = vec![
            crate::policy::effects::Effect::new(kind, sign_in_summary(ask, &until)).detail(detail),
        ];
        let requests = super::consent_request::mint_signed_requests(
            self.state,
            pending,
            &[approver],
            TaskClass::new(SideEffectLevel::Mutating, Discloses::None, true),
            &effects,
            Some(&ask.persona),
            Some(&ask.origin),
            None,
            None,
        )
        .await?;
        super::consent_request::push_signed_requests(self.state, &requests).await;
        Ok(())
    }
}

/// The refusal to sign as an entry's principal whose document is `pq`: every
/// recipient refuses the one classical proof this task attaches from such a
/// signer. `None` for any other principal, and for an entry with none, which
/// the signer refuses. `policyDeny`, which every served version declares.
async fn refuse_pq_principal(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    entry_id: &str,
    stored: &StoredVaultEntry,
) -> Option<TrustTaskOutcome> {
    let principal = VaultEntry::principal_did_from_secret(&stored.secret)?;
    let persona = crate::operations::persona::PersonaStores::from_state(state);
    match crate::operations::vault::pq_principal::declares_pq(persona, &principal).await {
        Ok(false) => return None,
        Ok(true) => {}
        Err(e) => return Some(app_error_to_reject(doc, e)),
    }
    crate::audit::record_with_detail_best_effort(
        &state.audit_sink,
        "vault.sign-trust-task.refused",
        &auth.did,
        Some(entry_id),
        "denied",
        Some(super::helpers::TRANSPORT_TRUST_TASK),
        Some(&stored.entry.context_id),
        Some("policyDeny pq-principal"),
    )
    .await;
    Some(reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!(
                "vault/sign-trust-task:policyDeny — {principal} is a `pq` identity: every \
                 recipient requires an ML-DSA proof from it, and the vault signs with one \
                 classical proof. Set the identity to `hybrid`, or sign with a client that holds \
                 its keys"
            ),
            details: Some(serde_json::json!({ "principalDid": principal })),
        },
    ))
}

/// The audit action of a `vault/sign-trust-task` signature: what the dispatch
/// spine's generic vault row names it, so the trail reads as it did when the
/// spine wrote it.
pub(super) const SIGN_TRUST_TASK_ACTION: &str = "vault.sign-trust-task";

/// Handler for `spec/vault/sign-trust-task/0.2`. Attaches an
/// `eddsa-jcs-2022` Data Integrity proof to a Trust Task envelope,
/// signing as the principal DID of a `did-self-issued` or
/// `didcomm-peer` vault entry.
///
/// The long-term signing key never leaves the maintainer. This is the
/// per-envelope-signing complement to `vault/proxy-login/0.1`: proxy-
/// login mints a session credential at session-start; sign-trust-task
/// signs individual follow-up tasks during that session so the proof
/// VM matches the authenticated session DID at the relying party.
///
/// Conformance check order matches the spec's error precedence:
/// `not_found` → `permission_denied` (cap) → context scope →
/// `not_signable` (entry kind) → `envelope_invalid` (structure, including a
/// `type` that is not a Type URI) → `envelope_already_proofed` →
/// `envelope_issuer_mismatch` → `envelope_expired` → sign.
///
/// The proof is made for `authentication` unless the envelope's `type` is one
/// of the approver/attestation types the registry signs for `assertionMethod`
/// (`vta_sdk::trust_task_proof::purpose_for_document_type`).
pub(super) async fn handle_sign_trust_task(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    sign_trust_task(state, auth, doc, false).await
}

#[cfg(test)]
tokio::task_local! {
    /// Set by a test to have a concurrent request spend this request's
    /// user verification between its verification and its own spend.
    pub(crate) static LOSE_UV_SPEND_RACE: bool;
}

/// Handler for `spec/vault/sign-trust-task/0.4`: 0.2's, with item 7a.
///
/// An approval signed for `authentication` (`auth/oob/grant/0.5`,
/// `auth/step-up/approve-response/0.8`, `task-consent/decision/0.3`) that
/// does not decline is signed — with the principal's `operational` key where it
/// separates its keys by role — only on the principal's user verification for
/// exactly that envelope, carried in `userVerification` and verified by
/// [`crate::operations::vault::user_verification::verify`] (VTI-KEY-089). The
/// decision it rests on is spent once, when the signature is made, and only
/// then. A version item 9 signs for `assertionMethod`, as a principal whose
/// keys are separated by role, is `notSignable` (`assertionMethodVersion`).
/// Every other envelope is signed exactly as on 0.2.
pub(super) async fn handle_sign_trust_task_v0_4(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    sign_trust_task(state, auth, doc, true).await
}

/// What a `vault/sign-trust-task` request asks, read from its version's
/// payload: the entry, the namespaced `ext`, and on 0.4 `userVerification` as
/// received.
struct SignTrustTaskRequest {
    entry_id: String,
    unsigned_envelope: Value,
    ext: Option<Value>,
    user_verification: Option<Value>,
}

/// Read a `vault/sign-trust-task/0.4` payload through its generated type.
///
/// The generated `userVerification` cannot hold a decision: the schema's form 1
/// is an open object, but the generated variant denies every member but `type`
/// and `proof`. The dispatch spine has already validated the payload against
/// the schema, so the member is taken out, kept exactly as received (its proof
/// covers it), and the rest parsed as the generated payload.
fn read_sign_trust_task_v0_4(
    doc: &TrustTask<Value>,
) -> Result<SignTrustTaskRequest, TrustTaskOutcome> {
    use vti_specs::vault::sign_trust_task::v0_4 as spec;
    let mut payload = doc.payload.clone();
    let user_verification = payload
        .as_object_mut()
        .and_then(|o| o.remove("userVerification"));
    let unsigned_envelope = payload
        .get("unsignedEnvelope")
        .cloned()
        .unwrap_or(Value::Null);
    let parsed: spec::Payload = serde_json::from_value(payload).map_err(|e| {
        reject_with(
            doc,
            RejectReason::MalformedRequest {
                reason: format!("payload parse: {e}"),
            },
        )
    })?;
    Ok(SignTrustTaskRequest {
        entry_id: parsed.entry_id.to_string(),
        unsigned_envelope,
        ext: parsed
            .ext
            .map(|e| serde_json::to_value(e).unwrap_or(Value::Null)),
        user_verification,
    })
}

/// `vault/sign-trust-task:notSignable` with a 0.4 `details.reason`.
fn not_signable_v0_4(doc: &TrustTask<Value>, message: &str, details: Value) -> TrustTaskOutcome {
    reject_with(
        doc,
        RejectReason::TaskFailed {
            reason: format!("vault/sign-trust-task:notSignable — {message}"),
            details: Some(details),
        },
    )
}

async fn sign_trust_task(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
    v0_4: bool,
) -> TrustTaskOutcome {
    if let Err(r) = require_capability(
        state,
        auth,
        &doc,
        Capability::SignTrustTask,
        "sign-trust-task",
    )
    .await
    {
        return r;
    }
    let req = if v0_4 {
        match read_sign_trust_task_v0_4(&doc) {
            Ok(r) => r,
            Err(r) => return r,
        }
    } else {
        match parse_payload::<VaultSignTrustTaskBody>(&doc) {
            Ok(v) => SignTrustTaskRequest {
                entry_id: v.entry_id,
                unsigned_envelope: v.unsigned_envelope,
                ext: v.ext,
                user_verification: None,
            },
            Err(r) => return r,
        }
    };
    let unsigned_envelope = req.unsigned_envelope.clone();

    // Load entry — conflate not-found with permission-denied to deny
    // enumeration (matches handle_release / handle_proxy_login).
    let stored = match get_stored_vault_entry(&state.vault_ks, &req.entry_id).await {
        Ok(Some(e)) => e,
        Ok(None) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/sign-trust-task:notFound — no entry at id {}",
                        req.entry_id
                    ),
                    details: None,
                },
            );
        }
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if let Err(r) = enforce_context_scope(auth, Some(&stored.entry.context_id), &doc) {
        return r;
    }

    // Archived / soft-deleted entries can't sign — refuse as not_found
    // (enumeration resistance).
    if let Some(reject) = refuse_if_not_active(&doc, "sign-trust-task", &stored.entry) {
        return reject;
    }

    if let Err(e) = crate::operations::room_act::refuse_cleartext_for_sealed_room(
        state,
        &req.unsigned_envelope,
        None,
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }

    // A step-up applies here only where the operator's policy rules ask for
    // one (the PDP gate, before dispatch); no floor applies by default.

    // Documents that carry the member's authority (`auth/oob/identify`,
    // `auth/oob/grant`, `auth/signing-key/authorize`) carry the default policy
    // of the key-grant sign-in design: an exact schema, an enrolled device,
    // the entry's own principal and target, and for a grant or a key
    // authorization the device's UV approval and a never-reused id. Every
    // other envelope passes through unchanged (`Ok(None)`).
    use crate::operations::vault::oob_sign_in;
    use crate::operations::vault::user_verification as uv7a;
    let vta_did = state.config.read().await.vta_did.clone();
    let uv_deps = uv7a::UvDeps::new(
        &state.acl_ks,
        &state.task_consent_ks,
        vta_did.as_deref(),
        &state.audit_sink,
    );

    // 0.4 item 7a, before anything else is spent: an approval signed for
    // `authentication` that does not decline is signed only on the principal's
    // user verification for exactly this envelope (VTI-KEY-089). Of the
    // versions item 9 signs for `assertionMethod`, an approval
    // (approve-response 0.7, decision 0.2) is held to the same rule — the
    // maintainer's policy, read from `signing_classification` — and a sign-in
    // grant keeps the sign-in gate (below); both are refused as a key-role
    // principal's.
    let mut verified_uv: Option<uv7a::VerifiedUserVerification> = None;
    if v0_4 {
        // Item 2 first: an entry with no signing identity is refused as such,
        // before any user verification is looked at.
        if !matches!(
            stored.secret,
            VaultSecret::DidSelfIssued { .. } | VaultSecret::DidcommPeer { .. }
        ) {
            let kind = crate::operations::vault::secret_kind_label(stored.secret.kind());
            return not_signable_v0_4(
                &doc,
                &format!("entry kind '{kind}' has no DID-based signing identity"),
                serde_json::json!({ "reason": "secretKind" }),
            );
        }
        let envelope_type = unsigned_envelope
            .get("type")
            .and_then(Value::as_str)
            .and_then(|t| t.parse::<trust_tasks_rs::TypeUri>().ok());
        let signed_for_authentication = envelope_type
            .as_ref()
            .and_then(|t| vti_common::auth::required_proof_purpose(t).ok())
            .is_some_and(|p| p == vti_common::auth::ProofPurpose::Authentication);
        // An approval the registry classifies `UserVerified` needs item 7a in
        // every version, its `assertionMethod` ones (approve-response 0.7,
        // decision 0.2) included; a sign-in grant signed for `assertionMethod`
        // keeps the sign-in gate's own UV decision (item 9).
        let user_verified = envelope_type.as_ref().is_some_and(|t| {
            matches!(
                crate::operations::signing_classification::vault_gate(t),
                crate::operations::signing_classification::VaultGate::UserVerified { .. }
            )
        });
        if (signed_for_authentication || user_verified)
            && uv7a::requirement(&unsigned_envelope) == uv7a::Requirement::Needed
        {
            match uv7a::verify(
                &uv_deps,
                &auth.did,
                req.user_verification.as_ref(),
                &unsigned_envelope,
                crate::clock::now(),
            )
            .await
            {
                Ok(v) => verified_uv = Some(v),
                Err(uv7a::UvRefusal::App(e)) => return app_error_to_reject(&doc, e),
                Err(refusal) => {
                    return refuse_user_verification(
                        state,
                        auth,
                        &doc,
                        &req.entry_id,
                        &stored.entry.context_id,
                        &unsigned_envelope,
                        &refusal,
                    )
                    .await;
                }
            }
        }
    }

    let oob = {
        let remote = StateRemoteApproval { state };
        let deps = oob_sign_in::OobDeps {
            acl_ks: &state.acl_ks,
            task_consent_ks: &state.task_consent_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &state.webvh_ks,
            vta_did: vta_did.clone(),
            audit: &state.audit_sink,
            remote: Some(&remote),
        };
        // The key a grant would be signed with, chosen as the signing path
        // chooses it: it follows the persona's rotations, and at level 2 it
        // is an `attestation` key the gate refuses before any UV decision is
        // spent (VTI-VTA-009, VTI-KEY-081).
        let grant_key = match &stored.secret {
            VaultSecret::DidSelfIssued {
                did,
                signing_key_id,
                ..
            }
            | VaultSecret::DidcommPeer {
                peer_did: did,
                signing_key_id,
                ..
            } => {
                let chosen = match crate::operations::vault::entry_signing_key(
                    crate::operations::persona::PersonaStores::from_state(state),
                    did,
                    signing_key_id,
                    crate::operations::persona::Relationship::AssertionMethod,
                )
                .await
                {
                    Ok(c) => c,
                    Err(e) => return app_error_to_reject(&doc, e),
                };
                let attestation_role = match crate::operations::dids::role_keys::binding(
                    &state.keys_ks,
                    &chosen.key_id,
                )
                .await
                {
                    Ok(b) => b.is_some_and(|b| b.role == "attestation"),
                    Err(e) => return app_error_to_reject(&doc, e),
                };
                Some(oob_sign_in::GrantKey::new(
                    chosen.verification_method,
                    attestation_role,
                ))
            }
            _ => None,
        };
        let gated = if v0_4 {
            oob_sign_in::authorize_v0_4(
                &deps,
                grant_key.as_ref(),
                &auth.did,
                &stored.entry,
                &stored.secret,
                &unsigned_envelope,
                req.ext.as_ref(),
                verified_uv.as_ref(),
                crate::clock::now(),
            )
            .await
        } else {
            oob_sign_in::authorize_with_key(
                &deps,
                grant_key.as_ref(),
                &auth.did,
                &stored.entry,
                &stored.secret,
                &unsigned_envelope,
                req.ext.as_ref(),
                crate::clock::now(),
            )
            .await
        };
        match gated {
            Ok(o) => o,
            Err(oob_sign_in::OobError::App(e)) => return app_error_to_reject(&doc, e),
            // 0.4 answers a listed grant version as a key-role principal's
            // with `notSignable` (item 9); 0.1 / 0.2 with `policyDeny`.
            Err(oob_sign_in::OobError::AssertionMethodNeedsAttestationKey) if v0_4 => {
                return refuse_assertion_method_version(
                    state,
                    auth,
                    &doc,
                    &req.entry_id,
                    &stored.entry.context_id,
                    &unsigned_envelope,
                )
                .await;
            }
            Err(e) => {
                let (code, message) = e.code_and_message();
                tracing::warn!(
                    actor = %auth.did,
                    entry_id = %req.entry_id,
                    code,
                    "vault/sign-trust-task: sign-in document refused"
                );
                crate::audit::record_with_detail_best_effort(
                    &state.audit_sink,
                    "vault.sign-trust-task.oob-refused",
                    &auth.did,
                    Some(&req.entry_id),
                    "denied",
                    Some(super::helpers::TRANSPORT_TRUST_TASK),
                    Some(&stored.entry.context_id),
                    Some(code),
                )
                .await;
                return reject_with(
                    &doc,
                    RejectReason::TaskFailed {
                        reason: format!("vault/sign-trust-task:{code} — {message}"),
                        details: Some(e.details()),
                    },
                );
            }
        }
    };

    if let Some(refusal) = refuse_pq_principal(state, auth, &doc, &req.entry_id, &stored).await {
        return refusal;
    }

    // Validate the envelope against the entry's principal identity and sign
    // (operations layer; P2.4). The typed `SignTrustTaskError` maps back to the
    // canonical spec reject codes.
    use crate::operations::vault::sign_trust_task::ApprovalUserVerification;
    use crate::operations::vault::sign_trust_task::SignTrustTaskError;
    let approval_uv = if v0_4 {
        ApprovalUserVerification::ItemSevenA(verified_uv.as_ref())
    } else {
        ApprovalUserVerification::NotTaken
    };
    let signed = match crate::operations::vault::sign_trust_task::sign_envelope_with_uv(
        &state.keys_ks,
        &state.imported_ks,
        &state.contexts_ks,
        &state.audit_sink,
        &state.key_engine,
        crate::operations::persona::PersonaStores::from_state(state),
        &stored.entry.context_id,
        auth,
        &crate::operations::standing_documents::StandingGate::from_state(state).await,
        &stored.secret,
        &unsigned_envelope,
        approval_uv,
    )
    .await
    {
        Ok(s) => s,
        Err(SignTrustTaskError::NotSignable { kind }) if v0_4 => {
            return not_signable_v0_4(
                &doc,
                &format!("entry kind '{kind}' has no DID-based signing identity"),
                serde_json::json!({ "reason": "secretKind" }),
            );
        }
        Err(SignTrustTaskError::AssertionMethodNeedsAttestationKey { .. }) if v0_4 => {
            return refuse_assertion_method_version(
                state,
                auth,
                &doc,
                &req.entry_id,
                &stored.entry.context_id,
                &unsigned_envelope,
            )
            .await;
        }
        Err(SignTrustTaskError::UserVerificationRequired { .. }) => {
            return refuse_user_verification(
                state,
                auth,
                &doc,
                &req.entry_id,
                &stored.entry.context_id,
                &unsigned_envelope,
                &uv7a::UvRefusal::Required,
            )
            .await;
        }
        Err(SignTrustTaskError::NotSignable { kind }) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/sign-trust-task:notSignable — entry kind '{kind}' has no DID-based signing identity"
                    ),
                    details: Some(serde_json::json!({ "secretKind": kind })),
                },
            );
        }
        Err(SignTrustTaskError::EnvelopeNotObject) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: "vault/sign-trust-task:envelopeInvalid — unsignedEnvelope must be a JSON object".into(),
                    details: None,
                },
            );
        }
        Err(SignTrustTaskError::EnvelopeMissingField { field }) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/sign-trust-task:envelopeInvalid — missing required field '{field}'"
                    ),
                    details: Some(serde_json::json!({ "missing": field })),
                },
            );
        }
        Err(SignTrustTaskError::IssuerNotString) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: "vault/sign-trust-task:envelopeInvalid — issuer must be a string"
                        .into(),
                    details: None,
                },
            );
        }
        Err(SignTrustTaskError::TypeNotTypeUri) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason:
                        "vault/sign-trust-task:envelopeInvalid — type must be a Trust Task Type URI"
                            .into(),
                    details: None,
                },
            );
        }
        Err(SignTrustTaskError::AlreadyProofed) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: "vault/sign-trust-task:envelopeAlreadyProofed — strip the existing proof and resubmit".into(),
                    details: None,
                },
            );
        }
        Err(SignTrustTaskError::IssuerMismatch {
            envelope_issuer,
            expected,
        }) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: "vault/sign-trust-task:envelopeIssuerMismatch — envelope.issuer must equal the entry's principalDid".into(),
                    details: Some(serde_json::json!({
                        "envelopeIssuer": envelope_issuer,
                        "expectedIssuer": expected,
                    })),
                },
            );
        }
        Err(SignTrustTaskError::ExpiresAtNotRfc3339 { value }) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: "vault/sign-trust-task:envelopeInvalid — expiresAt must be an RFC 3339 timestamp".into(),
                    details: Some(serde_json::json!({ "expiresAt": value })),
                },
            );
        }
        Err(SignTrustTaskError::Expired { value }) => {
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason:
                        "vault/sign-trust-task:envelopeExpired — envelope.expiresAt is in the past"
                            .into(),
                    details: Some(serde_json::json!({ "expiresAt": value })),
                },
            );
        }
        Err(SignTrustTaskError::AssertionMethodNeedsAttestationKey {
            envelope_type,
            principal_did,
        }) => {
            tracing::warn!(
                actor = %auth.did,
                entry_id = %req.entry_id,
                envelope_type = %envelope_type,
                "vault/sign-trust-task: an assertionMethod document as a key-role identity refused"
            );
            crate::audit::record_with_detail_best_effort(
                &state.audit_sink,
                "vault.sign-trust-task.refused",
                &auth.did,
                Some(&req.entry_id),
                "denied",
                Some(super::helpers::TRANSPORT_TRUST_TASK),
                Some(&stored.entry.context_id),
                Some(&format!("policyDeny attestation-key type={envelope_type}")),
            )
            .await;
            return reject_with(
                &doc,
                RejectReason::TaskFailed {
                    reason: format!(
                        "vault/sign-trust-task:policyDeny — {principal_did} is a key-role identity \
                         (key assurance level 2 or higher): a `{envelope_type}` document is signed \
                         for assertionMethod, which lists only its attestation keys, and a vault \
                         entry never signs with an attestation key (VTI-VTA-009, VTI-KEY-081). \
                         Approve with an identity at level 1, or with a client that holds its own key"
                    ),
                    details: Some(serde_json::json!({
                        "envelopeType": envelope_type,
                        "principalDid": principal_did,
                        "proofPurpose": "assertionMethod",
                    })),
                },
            );
        }
        Err(SignTrustTaskError::App(e)) => return app_error_to_reject(&doc, e),
    };

    // Item 7a, single use: the decision is spent now that the signature is
    // made, and only now — every refusal above left it usable. A spend that
    // loses a race (the same decision on a concurrent request) withholds this
    // signature (R2.1).
    if let Some(uv) = verified_uv {
        let (kind, signer, decision_id, digest) = (
            uv.kind(),
            uv.signer().to_string(),
            uv.decision_id().to_string(),
            uv.digest_multibase(),
        );
        let envelope_id = unsigned_envelope
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        #[cfg(test)]
        if LOSE_UV_SPEND_RACE.try_with(|lose| *lose).unwrap_or(false) {
            uv7a::spend_ahead(&state.task_consent_ks, &decision_id).await;
        }
        match uv7a::spend(&uv_deps, uv, &envelope_id, crate::clock::now()).await {
            Ok(()) => {}
            Err(uv7a::UvRefusal::App(e)) => return app_error_to_reject(&doc, e),
            Err(refusal) => {
                return refuse_user_verification(
                    state,
                    auth,
                    &doc,
                    &req.entry_id,
                    &stored.entry.context_id,
                    &unsigned_envelope,
                    &refusal,
                )
                .await;
            }
        }
        // The approval the signature rests on, before it is released: which
        // factor, by whom, over which digest — never the proof (a PIN proof
        // is dropped once checked, decision/0.3 consumer item 7).
        if let Err(e) = crate::audit::record_with_detail(
            &state.audit_sink,
            "vault.sign-trust-task.user-verification",
            &auth.did,
            Some(&req.entry_id),
            "success",
            Some(super::helpers::TRANSPORT_TRUST_TASK),
            Some(&stored.entry.context_id),
            Some(
                &serde_json::json!({
                    "envelopeId": envelope_id,
                    "kind": kind,
                    "signer": signer,
                    "decisionId": decision_id,
                    "digest": digest,
                })
                .to_string(),
            ),
        )
        .await
        {
            tracing::error!(error = %e, "vault/sign-trust-task: user-verification audit write failed; signature withheld");
            return app_error_to_reject(&doc, e);
        }
    }

    // A sign-in signature that the audit trail cannot show is not released
    // (base design §11 item 7).
    if let Some(oob) = &oob
        && let Err(e) = oob_sign_in::record_signature(
            &state.audit_sink,
            &req.entry_id,
            &stored.entry.context_id,
            super::helpers::TRANSPORT_TRUST_TASK,
            oob,
        )
        .await
    {
        tracing::error!(error = %e, "vault/sign-trust-task: sign-in audit write failed; signature withheld");
        return app_error_to_reject(&doc, e);
    }

    if let Err(e) = crate::operations::accepted_credentials::follow_signed(
        &state.vault_ks,
        &signed.signed,
        Some(&stored.entry.context_id),
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }

    // Audit log — `{who, when, entryId, envelope: {id, type, recipient}}`.
    // Per the spec, payload is OMITTED (it may carry sensitive RP-side content).
    let str_field = |k: &str| {
        signed
            .signed
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    tracing::info!(
        actor = %auth.did,
        entry_id = %req.entry_id,
        envelope_id = %str_field("id"),
        envelope_type = %str_field("type"),
        envelope_recipient = %str_field("recipient"),
        principal_did = %signed.principal_did,
        proof_purpose = %signed.proof_purpose,
        "vault/sign-trust-task: signed"
    );

    // The method the proof names, beside the key the entry names: they differ
    // where the identity signs with another key now
    // (`operations::vault::entry_signing_key`, which also writes a
    // `vault.entry_key_followed` row then).
    let signing_method = signed.signed["proof"]["verificationMethod"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let entry_key = match &stored.secret {
        VaultSecret::DidSelfIssued { signing_key_id, .. }
        | VaultSecret::DidcommPeer { signing_key_id, .. } => Some(signing_key_id.as_str()),
        _ => None,
    };
    // The record behind the method, read the way the signer chose it; named
    // only where it is still the method the proof carries.
    let signing_record = match entry_key {
        Some(entry_key) => {
            let relationship = match signed.proof_purpose {
                vti_common::auth::ProofPurpose::AssertionMethod => {
                    crate::operations::persona::Relationship::AssertionMethod
                }
                _ => crate::operations::persona::Relationship::Authentication,
            };
            crate::operations::vault::entry_signing_key(
                crate::operations::persona::PersonaStores::from_state(state),
                &signed.principal_did,
                entry_key,
                relationship,
            )
            .await
            .ok()
            .filter(|c| c.verification_method == signing_method)
            .map(|c| c.key_id)
        }
        None => None,
    };
    // The durable row, before the signature leaves (VTI-VTA-006: what was
    // signed, for which caller, under which authority). The dispatch spine
    // writes every other vault row after the handler returns, best effort; by
    // then this response is already in the duplicate-execution record and a
    // resend would replay it, so the spine cannot withhold it. Written here,
    // and the spine skips its success row for this task (`DispatchAudit`).
    // The payload is omitted, as above.
    if let Err(e) = crate::audit::record_with_detail_or_withhold(
        &state.audit_sink,
        SIGN_TRUST_TASK_ACTION,
        &auth.did,
        Some(&req.entry_id),
        "success",
        Some(super::helpers::TRANSPORT_TRUST_TASK),
        Some(&stored.entry.context_id),
        Some(&format!(
            "envelope id={} type={} recipient={} principal={} purpose={} method={} key={} \
             entry_key={}",
            str_field("id"),
            str_field("type"),
            str_field("recipient"),
            signed.principal_did,
            signed.proof_purpose.as_str(),
            signing_method,
            signing_record.as_deref().unwrap_or("unknown"),
            entry_key.unwrap_or_default(),
        )),
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }

    success_response(
        &doc,
        VaultSignTrustTaskResponseBody {
            signed_envelope: signed.signed,
        },
    )
}

/// Refuse an envelope under item 7a: `notSignable` with its `details.reason`,
/// audited, and logged as a security alert where a presented user
/// verification failed or was replayed. Counts and reasons only — never the
/// decision, its proof or the envelope's payload.
async fn refuse_user_verification(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    entry_id: &str,
    context_id: &str,
    envelope: &Value,
    refusal: &crate::operations::vault::user_verification::UvRefusal,
) -> TrustTaskOutcome {
    let envelope_type = envelope
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let reason = refusal.reason();
    if refusal.security_alert() {
        tracing::warn!(
            security_alert = true,
            actor = %auth.did,
            entry_id = %entry_id,
            envelope_type = %envelope_type,
            reason,
            "vault/sign-trust-task: approval refused under item 7a"
        );
    } else {
        tracing::info!(
            actor = %auth.did,
            entry_id = %entry_id,
            envelope_type = %envelope_type,
            reason,
            "vault/sign-trust-task: approval refused under item 7a"
        );
    }
    crate::audit::record_with_detail_best_effort(
        &state.audit_sink,
        "vault.sign-trust-task.uv-refused",
        &auth.did,
        Some(entry_id),
        "denied",
        Some(super::helpers::TRANSPORT_TRUST_TASK),
        Some(context_id),
        Some(&format!("notSignable reason={reason} type={envelope_type}")),
    )
    .await;
    not_signable_v0_4(doc, &refusal.message(), refusal.details())
}

/// Refuse, on 0.4, a version item 9 signs for `assertionMethod` as a principal
/// whose keys are separated by role: its `assertionMethod` lists only
/// `attestation` keys, which never sign a Trust Task document (VTI-KEY-081,
/// VTI-VTA-009). `notSignable`, `assertionMethodVersion`; the producer uses
/// the later version. Refused before any user verification is spent.
async fn refuse_assertion_method_version(
    state: &AppState,
    auth: &AuthClaims,
    doc: &TrustTask<Value>,
    entry_id: &str,
    context_id: &str,
    envelope: &Value,
) -> TrustTaskOutcome {
    let envelope_type = envelope
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    tracing::warn!(
        actor = %auth.did,
        entry_id = %entry_id,
        envelope_type = %envelope_type,
        "vault/sign-trust-task: an assertionMethod version as a key-role identity refused"
    );
    crate::audit::record_with_detail_best_effort(
        &state.audit_sink,
        "vault.sign-trust-task.refused",
        auth.did.as_str(),
        Some(entry_id),
        "denied",
        Some(super::helpers::TRANSPORT_TRUST_TASK),
        Some(context_id),
        Some(&format!(
            "notSignable reason=assertionMethodVersion type={envelope_type}"
        )),
    )
    .await;
    not_signable_v0_4(
        doc,
        &format!(
            "`{envelope_type}` is signed for assertionMethod, which a key-role identity (key \
             assurance level 2 or higher) lists only its attestation keys under, and a vault \
             entry never signs with an attestation key (VTI-KEY-081, VTI-VTA-009); use the \
             later version of the task, signed for authentication"
        ),
        serde_json::json!({ "reason": "assertionMethodVersion" }),
    )
}

/// Translate a [`crate::operations::vault::password_post::PasswordPostError`]
/// into the canonical `vault/proxy-login/0.1` reject reason. Per the
/// spec: 4xx HTTP → `credential_rejected` (not retryable); 5xx HTTP +
/// transport failures → `target_unreachable` (retryable); bad config
/// → `malformed_request`; TOTP-not-supported → `not_implemented`.
#[cfg(feature = "webvh")]
fn password_post_error_to_reject(
    err: &crate::operations::vault::password_post::PasswordPostError,
    entry_id: &str,
) -> RejectReason {
    use crate::operations::vault::password_post::PasswordPostError;
    match err {
        PasswordPostError::NonSuccessStatus { status } if (400..500).contains(status) => {
            RejectReason::TaskFailed {
                reason: format!(
                    "vault/proxy-login:credentialRejected — third party returned HTTP {status} for entry {entry_id}"
                ),
                details: Some(serde_json::json!({
                    "status": status,
                    "remediation": "rotate the entry's password via vault/upsert/0.1",
                })),
            }
        }
        PasswordPostError::NonSuccessStatus { status } => RejectReason::TaskFailed {
            reason: format!(
                "vault/proxy-login:targetUnreachable — third party returned HTTP {status}"
            ),
            details: Some(serde_json::json!({ "status": status, "retryable": true })),
        },
        PasswordPostError::Transport { url, source } => RejectReason::TaskFailed {
            reason: format!("vault/proxy-login:targetUnreachable — {source} ({url})"),
            details: Some(serde_json::json!({ "url": url, "retryable": true })),
        },
        PasswordPostError::InvalidLoginUrl(msg) => RejectReason::MalformedRequest {
            reason: format!("vault/proxy-login:invalid_login_url — {msg}"),
        },
        PasswordPostError::TotpNotImplemented(msg) => RejectReason::TaskFailed {
            reason: format!("vault/proxy-login:not_implemented — {msg}"),
            details: None,
        },
        PasswordPostError::ResponseParse(msg) => RejectReason::InternalError {
            reason: format!("vault/proxy-login: response parse failure — {msg}"),
        },
    }
}

#[cfg(test)]
mod context_scope_tests {
    use super::enforce_context_scope;
    use crate::auth::AuthClaims;
    use serde_json::json;
    use trust_tasks_rs::{TrustTask, TypeUri};
    use vti_common::acl::Role;

    fn claims(role: Role, contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: "did:key:zTestSubject".into(),
            role,
            allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
            session_id: "test-session".into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: Vec::new(),
            acr: String::new(),
        }
    }

    fn doc() -> TrustTask<serde_json::Value> {
        let uri: TypeUri = vta_sdk::trust_tasks::TASK_VAULT_LIST_0_4
            .parse()
            .expect("list uri");
        TrustTask::new("urn:uuid:test", uri, json!({}))
    }

    /// The escalation this gate was fixed for. A least-privilege approver is
    /// `role: reader` with **no** contexts — it acts nowhere, and its authority
    /// is entirely `approve_scope`. `Role::Reader` derives
    /// `Capability::VaultRead`, so it reaches this gate; the previous
    /// implementation treated any empty `allowed_contexts` as super-admin scope
    /// and let it read the credential vault in every context.
    #[test]
    fn authorized_nowhere_caller_is_denied_every_context() {
        let auth = claims(Role::Reader, &[]);
        assert!(
            enforce_context_scope(&auth, Some("openvtc"), &doc()).is_err(),
            "a reader with no contexts must not pass the vault scope gate"
        );
        assert!(
            enforce_context_scope(&auth, Some("anything-else"), &doc()).is_err(),
            "…for any context, not just one"
        );
    }

    /// `Role::Initiator` carries `VaultWrite`, so the same shape reached the
    /// upsert path — a write, not just a read.
    #[test]
    fn authorized_nowhere_initiator_is_denied_too() {
        assert!(
            enforce_context_scope(&claims(Role::Initiator, &[]), Some("openvtc"), &doc()).is_err()
        );
    }

    /// The same empty list on an admin *is* how a super-admin is spelled, and
    /// must keep working — the fix must not tighten that path.
    #[test]
    fn super_admin_still_passes_every_context() {
        let auth = claims(Role::Admin, &[]);
        assert!(
            enforce_context_scope(&auth, Some("openvtc"), &doc()).is_ok(),
            "super admin must pass for any context"
        );
    }

    /// Second defect in the same gate: it compared with `==`, so a context
    /// admin was refused its own subtree even though `has_context_access`
    /// grants it.
    #[test]
    fn context_admin_covers_its_own_subtree() {
        let auth = claims(Role::Admin, &["parent"]);
        assert!(
            enforce_context_scope(&auth, Some("parent"), &doc()).is_ok(),
            "own context"
        );
        assert!(
            enforce_context_scope(&auth, Some("parent/child"), &doc()).is_ok(),
            "own subtree"
        );
        assert!(
            enforce_context_scope(&auth, Some("other"), &doc()).is_err(),
            "unrelated context still denied"
        );
        assert!(
            enforce_context_scope(&auth, Some("parentless"), &doc()).is_err(),
            "a string prefix is not an ancestor"
        );
    }

    /// No `contextId` filter supplied — the gate defers to the caller's full
    /// visibility, which the query handler then narrows.
    #[test]
    fn absent_context_filter_defers_to_caller_visibility() {
        assert!(
            enforce_context_scope(&claims(Role::Reader, &[]), None, &doc()).is_ok(),
            "no filter, no gate"
        );
    }
}

#[cfg(test)]
mod sealed_envelope_tests {
    use super::SealedEnvelope;

    /// The `sealedSecret.envelope` tag is excluded from the 0.2 edge
    /// transform, so this type must natively accept both the legacy kebab tag
    /// (0.1) and the spec-0.2 lowerCamelCase tag (issue #517). Backwards-compat
    /// dual-accept — emission stays kebab via `SealedEnvelopeWire`.
    #[test]
    fn sealed_envelope_accepts_both_tag_casings() {
        let kebab: SealedEnvelope =
            serde_json::from_str(r#"{"envelope":"didcomm-authcrypt","jwe":"x"}"#).unwrap();
        assert_eq!(kebab.kind_name(), "didcomm-authcrypt");
        let camel: SealedEnvelope =
            serde_json::from_str(r#"{"envelope":"didcommAuthcrypt","jwe":"x"}"#).unwrap();
        assert_eq!(camel.kind_name(), "didcomm-authcrypt");

        // The recognised-but-unsupported variants dual-accept too.
        assert!(serde_json::from_str::<SealedEnvelope>(r#"{"envelope":"hpkeArmored"}"#).is_ok());
        assert!(serde_json::from_str::<SealedEnvelope>(r#"{"envelope":"tspMessage"}"#).is_ok());
    }
}

/// Tests for the TSP `tsp-message` unseal arm. The live `atm.tsp().unpack`
/// success path can't be unit-tested without a real TSP message (which needs a
/// running mediator + a sender VID + a sealed payload), so these cover the
/// configuration-gate behaviour that IS testable without crypto. The
/// unpack-success path needs runtime verification against a real TSP message.
#[cfg(all(test, feature = "tsp"))]
mod tsp_unseal_tests {
    use super::handle_upsert;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use serde_json::json;
    use trust_tasks_rs::{TrustTask, TypeUri};
    use vta_sdk::trust_tasks::TASK_VAULT_UPSERT_0_4;

    /// A `vault/upsert` document carrying a `tspMessage` sealed secret.
    fn upsert_tsp_doc() -> TrustTask<serde_json::Value> {
        let uri: TypeUri = TASK_VAULT_UPSERT_0_4.parse().expect("upsert uri");
        let payload = json!({
            "contextId": "ctx-test",
            "targets": [{ "kind": "web-origin", "origin": "https://example.com" }],
            "label": "test entry",
            "secretKind": "password",
            "sealedSecret": { "envelope": "tspMessage", "message": "not-a-real-tsp-message" },
        });
        TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
    }

    async fn refusal(
        state: &crate::server::AppState,
        envelope: serde_json::Value,
    ) -> (String, serde_json::Value) {
        let mut doc = upsert_tsp_doc();
        doc.payload["sealedSecret"] = envelope;
        let out = handle_upsert(state, &super_admin_claims(), doc).await;
        let body: serde_json::Value = serde_json::from_slice(&out.body).unwrap();
        let code = body["payload"]["code"].as_str().unwrap().to_string();
        (code, body["payload"].clone())
    }

    /// A VTA with no messaging set up takes no sealed envelope, and says so:
    /// `envelopeUnsupported` with what it does accept, not an internal error.
    /// Nothing is stored.
    #[tokio::test]
    async fn a_sealed_secret_is_refused_where_no_messaging_is_set_up() {
        let (state, _dir) = build_signing_test_app_state().await;
        for envelope in [
            json!({ "envelope": "tspMessage", "message": "not-a-real-tsp-message" }),
            json!({ "envelope": "didcommAuthcrypt", "jwe": "eyJ0eXAiOiJKV0UifQ" }),
        ] {
            let (code, payload) = refusal(&state, envelope).await;
            assert_eq!(code, "vault/upsert:envelopeUnsupported", "{payload}");
            assert_eq!(payload["details"]["supportedEnvelopes"], json!([]));
        }
        assert!(state.vault_ks.prefix_keys("").await.unwrap().is_empty());
    }

    /// With a mediator configured but no session to it, TSP is only down for
    /// now, which the caller is told in a code it may retry on.
    #[tokio::test]
    async fn a_tsp_secret_is_unavailable_while_the_mediator_session_is_down() {
        let (state, _dir) = build_signing_test_app_state().await;
        state.config.write().await.messaging = Some(
            serde_json::from_value(json!({ "mediator_did": "did:web:mediator.example" })).unwrap(),
        );
        let envelope = json!({ "envelope": "tspMessage", "message": "not-a-real-tsp-message" });
        let (code, payload) = refusal(&state, envelope).await;
        assert_eq!(code, "unavailable", "{payload}");
    }
}

/// A VTA whose messaging is not set up cannot seal a secret or a session to the
/// caller. It says so in each task's `envelopeUnsupported`, and a refused
/// release does not use up the context's daily quota.
#[cfg(test)]
mod unsealable_answer_tests {
    use super::*;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use serde_json::json;
    use vta_sdk::context_policy::ContextPolicy;

    fn payload(out: TrustTaskOutcome) -> Value {
        let body: Value = serde_json::from_slice(&out.body).unwrap();
        body["payload"].clone()
    }

    fn doc(uri: &str) -> TrustTask<Value> {
        TrustTask::new(
            format!("urn:uuid:{}", Uuid::new_v4()),
            uri.parse().unwrap(),
            json!({ "entryId": "entry-1" }),
        )
    }

    #[tokio::test]
    async fn a_release_or_proxy_login_is_refused_where_no_messaging_is_set_up() {
        use vta_sdk::trust_tasks::{TASK_VAULT_PROXY_LOGIN_0_2, TASK_VAULT_RELEASE_0_2};
        let (state, _dir) = build_signing_test_app_state().await;
        let mut context = crate::contexts::create_context(&state.contexts_ks, "vaulted", "Vaulted")
            .await
            .unwrap();
        context.context_policy = Some(ContextPolicy {
            quotas: serde_json::from_value(json!({ "perDay": { "vault/release": 1 } })).unwrap(),
            ..ContextPolicy::unrestricted()
        });
        crate::contexts::store_context(&state.contexts_ks, &context)
            .await
            .unwrap();
        let entry: StoredVaultEntry = serde_json::from_value(json!({
            "entry": {
                "id": "entry-1",
                "contextId": "vaulted",
                "targets": [{ "kind": "web-origin", "origin": "https://example.com" }],
                "label": "test entry",
                "secretKind": "password",
                "createdAt": "2026-01-01T00:00:00Z",
                "updatedAt": "2026-01-01T00:00:00Z",
                "version": 1,
            },
            "secret": { "kind": "password", "password": "hunter2" },
        }))
        .unwrap();
        put_stored_vault_entry(&state.vault_ks, &entry)
            .await
            .unwrap();
        let auth = super_admin_claims();

        for _ in 0..2 {
            let out = handle_release(&state, &auth, doc(TASK_VAULT_RELEASE_0_2)).await;
            let p = payload(out);
            assert_eq!(p["code"], "vault/release:envelopeUnsupported", "{p}");
            assert_eq!(p["details"], json!({ "supportedEnvelopes": [] }));
        }
        let out = handle_proxy_login(&state, &auth, doc(TASK_VAULT_PROXY_LOGIN_0_2)).await;
        let p = payload(out);
        assert_eq!(p["code"], "vault/proxy-login:envelopeUnsupported", "{p}");
        assert_eq!(p["details"], json!({ "supportedEnvelopes": [] }));
    }
}

/// The request a phone receives for a browser's sign-in is the ordinary signed
/// `task-consent/request/0.1`, and it reads as one: it verifies under the VTA's
/// key, it is addressed to the phone, its match code is the one the browser is
/// told, and its effect says where, from which browser and until when.
#[cfg(all(test, feature = "didcomm", feature = "webvh"))]
mod remote_approval_tests {
    use super::*;
    use crate::messaging::registry::MediatorBinding;
    use crate::operations::vault::oob_sign_in::{REMOTE_APPROVER_SET, RemoteApproval, RemoteAsk};
    use crate::policy::consent::{self, PendingTaskConsent};

    const MEDIATOR: &str = "did:example:mediator";
    const PHONE: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const BROWSER: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

    #[tokio::test]
    async fn the_phone_gets_a_signed_request_it_can_verify_and_read() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        state
            .mediator_registry
            .record_activate(MediatorBinding {
                mediator_did: MEDIATOR.into(),
                endpoint: "https://mediator.test".into(),
            })
            .await;
        {
            let mut cfg = state.config.write().await;
            cfg.messaging = Some(vti_common::config::MessagingConfig {
                mediator_url: String::new(),
                mediator_did: MEDIATOR.into(),
                mediator_host: None,
                setup_acl: false,
                drain_inbox_on_start: false,
            });
        }
        let vta_did = state.config.read().await.vta_did.clone().expect("vta did");

        let task =
            serde_json::json!({ "grantDigest": "zQmX", "device": BROWSER, "approver": PHONE });
        let type_uri = "https://trusttasks.org/spec/auth/oob/grant/0.3";
        let challenge = "0123456789abcdef0123456789abcdef".to_string();
        let now = u64::try_from(crate::clock::now_secs()).unwrap();
        let pending = PendingTaskConsent {
            digest: consent::payload_digest(type_uri, &task).unwrap(),
            wire_digest: consent::wire_digest(type_uri, &task, &challenge).unwrap(),
            correlator: "urn:uuid:c".into(),
            type_uri: type_uri.into(),
            requester_did: BROWSER.into(),
            approver_set: REMOTE_APPROVER_SET.into(),
            min_approvals: 1,
            exclude_requester: true,
            challenge,
            approvals: vec![],
            state_pin: None,
            guards: Default::default(),
            subject_context: None,
            requester_authorized: true,
            bound_approver: Some(PHONE.into()),
            approval_reach: None,
            created_at: now,
            expires_at: now + 120,
        };
        let ask = RemoteAsk {
            origin: "https://portal.vtc.example".into(),
            device_name: "Chromium on Linux".into(),
            persona: "did:key:zPersona".into(),
            not_after: now + 3600,
            authorized_did: None,
        };
        StateRemoteApproval { state: &state }
            .ask(&pending, &ask)
            .await
            .expect("asked");

        let pushed = crate::messaging::push::take_pushes(&state);
        assert_eq!(pushed.len(), 1, "the phone is asked once");
        assert_eq!(pushed[0].recipient_did, PHONE);
        let verified = vta_sdk::task_consent::ConsentRequest::new(pushed[0].body.clone())
            .verify(
                &vta_did,
                PHONE,
                &state.trust_task_vm_resolver(),
                affinidi_time::now(),
            )
            .await
            .expect("the phone verifies the request");
        assert_eq!(
            verified.match_code(),
            vta_sdk::task_consent::match_code(&pending.wire_digest).unwrap(),
            "the phone shows the code the browser is told"
        );
        let payload = serde_json::to_value(verified.payload()).unwrap();
        assert_eq!(payload["taskType"], type_uri);
        assert_eq!(payload["requester"], BROWSER);
        assert_eq!(payload["origin"], "https://portal.vtc.example");
        let summary = payload["effects"][0]["summary"].as_str().unwrap();
        assert!(summary.contains("https://portal.vtc.example"), "{summary}");
        assert!(summary.contains("Chromium on Linux"), "{summary}");
        assert!(summary.starts_with("Sign in"), "{summary}");
    }

    /// A key authorization asks the phone about the key, not a sign-in: the
    /// key's fingerprint, the community, the device that asked, and the end.
    #[test]
    fn a_key_authorization_is_shown_as_the_key_it_enrols() {
        let ask = RemoteAsk {
            origin: "did:web:vtc.example".into(),
            device_name: "Chromium on Linux".into(),
            persona: "did:key:zPersona".into(),
            not_after: 0,
            authorized_did: Some("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into()),
        };
        let summary = super::sign_in_summary(&ask, "2026-12-17 00:00 UTC");
        assert!(
            summary.starts_with("Let the key ending EGta 2doK"),
            "{summary}"
        );
        assert!(summary.contains("did:web:vtc.example"), "{summary}");
        assert!(summary.contains("Chromium on Linux"), "{summary}");
        assert!(summary.contains("2026-12-17 00:00 UTC"), "{summary}");
    }
}

/// #2621: the hand-written bodies refuse what their schema does not define,
/// and read everything it does.
#[cfg(test)]
mod issue_2621_tests {
    use super::super::helpers::assert_reads_exactly_the_schema_members as check;
    use super::*;
    use vta_sdk::trust_tasks as t;

    #[test]
    fn vault_bodies_read_exactly_their_schema_members() {
        check::<VaultListBody>(t::TASK_VAULT_LIST_0_4);
        check::<VaultGetBody>(t::TASK_VAULT_GET_0_3);
        check::<VaultUpsertBody>(t::TASK_VAULT_UPSERT_0_4);
        check::<VaultDeleteBody>(t::TASK_VAULT_DELETE_0_1);
        check::<VaultReleaseBody>(t::TASK_VAULT_RELEASE_0_2);
        check::<VaultProxyLoginBody>(t::TASK_VAULT_PROXY_LOGIN_0_2);
        check::<VaultSignTrustTaskBody>(t::TASK_VAULT_SIGN_TRUST_TASK_0_2);
    }

    /// `vault/{archive,unarchive,restore,purge}/0.1` are not pinned, so no
    /// schema gate stands in front of them: the type's refusal is the only one.
    #[test]
    fn the_unpinned_lifecycle_body_refuses_a_mis_cased_member() {
        let ok = serde_json::json!({ "id": "e1", "expectedVersion": 2, "reason": "r" });
        assert!(serde_json::from_value::<VaultLifecycleBody>(ok).is_ok());
        let mis_cased = serde_json::json!({ "id": "e1", "expected_version": 2 });
        assert!(serde_json::from_value::<VaultLifecycleBody>(mis_cased).is_err());
    }
}
