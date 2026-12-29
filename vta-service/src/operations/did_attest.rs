//! Attestation artefacts: `vta/dids/attest/0.1` (VTI-VTA-009).
//!
//! The one door by which an `attestation` key signs. The VTA signs a verifiable
//! credential, or a status list credential, as a key-role identity it holds,
//! with **every** active `attestation` key of that identity, as one Data
//! Integrity proof set (VTI-KEY-103), and records what it signed before the
//! artefact leaves (VTI-VTA-006).
//!
//! Every attestation artefact the VTA issues goes through [`attest`], whatever
//! task leads to it: a `vta/dids/attest` request, a credential minted under
//! `vta/credentials/issue`, and the `VtaAuthorizationCredential` provisioning
//! issues once the VTA's own identity is at level 2 or 3. Each is parsed,
//! authorized from the originating task's caller, signed and recorded exactly
//! as a `vta/dids/attest` request for the same identity and document would be
//! (the specification's *The VTA's own identity*).
//!
//! In the specification's order (*Conformance*, consumer items 1 – 6):
//!
//! 1. **Resolve** `did` to an identity this VTA holds whose context the caller
//!    reaches (`vta/dids:notFound`), and that binds key roles
//!    (`vta/dids:notKeyRoleIdentity`): its own document, from this VTA's own
//!    store, never resolved.
//! 2. **Authorize** (Appendix C.2): `sign-attestation` by the `administrator`
//!    role within its act scope — for the VTA's own identity only by
//!    unrestricted act scope — or, for an `initiator` or `application` entry,
//!    by a grant qualified by `did` (VTI-ACL-111) whose writing entry, followed
//!    through its rotation, is live and still holds
//!    `sign-attestation` for `did` — for the VTA's own identity, with
//!    unrestricted act authority — checked here at every use, for every
//!    identity (VTI-ACL-112, `operations::attestation_grants`). Otherwise
//!    `permissionDenied`. Before the document is read.
//! 3. **Parse** the document ([`parse`]), repairing nothing.
//! 4. **Sign** with every active key ([`active_keys`]) through the oracle's
//!    attestation door (`operations::keys::sign_attestation_bytes`), all or
//!    nothing.
//! 5. **Record** ([`AttestationRecord`], `issued_credentials ▸ attest:`) before
//!    answering; the document itself is never kept.
//! 6. **Return** the document as sent, with `proof` added: one object for one
//!    key, an array in `keyRoles.attestation` order for more.
//!
//! Every request writes a `did.attest` audit row, refusals included, with the
//! refusal code in `detail`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use vta_sdk::protocols::key_management::sign::SignAlgorithm;
use vta_signing::di::{Cryptosuite, ProofSetMember};
use vti_specs::vta::dids::attest::v0_1::ArtefactKind;

use crate::acl::{Capability, Role, entry_has_capability, get_acl_entry};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::{KeyRecord, KeyStatus};
use crate::operations::attestation_grants;
use crate::operations::dids::DidStores;
use crate::self_keys::SelfKey;
use crate::store::KeyspaceHandle;

/// The audit action of every `vta/dids/attest` request, refusals included.
pub const AUDIT_ACTION: &str = "did.attest";

/// Storage-key prefix of attestation records in `issued_credentials`.
pub(crate) const RECORD_PREFIX: &str = "attest:";

/// VC Data Model 2.0's base context, the first `@context` entry of every
/// artefact this version signs.
const VC_V2_CONTEXT: &str = "https://www.w3.org/ns/credentials/v2";

/// What [`attest`] reads and writes.
pub struct AttestDeps<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub imported_ks: &'a KeyspaceHandle,
    pub internal_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    pub acl_ks: &'a KeyspaceHandle,
    /// The `did:webvh` (and `did:scid`) identities; a build without `webvh`
    /// holds none, and the door serves its `did:webs` identities alone.
    #[cfg(feature = "webvh")]
    pub webvh_ks: &'a KeyspaceHandle,
    pub webs_ks: &'a KeyspaceHandle,
    /// Where the attestation record is written.
    pub issued_credentials_ks: &'a KeyspaceHandle,
    pub engine: &'a crate::keys::engine::KeyEngine,
    pub audit: &'a vta_audit::SharedAuditSink,
    /// This VTA's own DIDs: the DID as configured and, for a `did:scid` VTA,
    /// the `did:webvh` its records are named for ([`own_dids`]).
    pub own_dids: Vec<String>,
}

impl<'a> AttestDeps<'a> {
    /// From the running service.
    pub async fn from_state(state: &'a crate::server::AppState) -> Self {
        let vta_did = state.config.read().await.vta_did.clone();
        Self {
            keys_ks: &state.keys_ks,
            imported_ks: &state.imported_ks,
            internal_ks: &state.internal_ks,
            contexts_ks: &state.contexts_ks,
            acl_ks: &state.acl_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &state.webvh_ks,
            webs_ks: &state.webs_ks,
            issued_credentials_ks: &state.issued_credentials_ks,
            engine: &state.key_engine,
            audit: &state.audit_sink,
            own_dids: own_dids(vta_did.as_deref(), state).await,
        }
    }

    /// The `did:webvh` records, where this build has them.
    fn webvh(&self) -> Option<&'a KeyspaceHandle> {
        #[cfg(feature = "webvh")]
        return Some(self.webvh_ks);
        #[cfg(not(feature = "webvh"))]
        None
    }

    fn stores(&self) -> DidStores<'a> {
        DidStores {
            keys_ks: self.keys_ks,
            contexts_ks: self.contexts_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: self.webvh_ks,
            webs_ks: self.webs_ks,
        }
    }

    fn is_own(&self, did: &str) -> bool {
        self.own_dids.iter().any(|o| o == did)
    }
}

/// This VTA's own DIDs: `vta_did` and, for a `did:scid` VTA, the `did:webvh`
/// log its records are named for (VTI-KEY-161).
pub async fn own_dids(vta_did: Option<&str>, state: &crate::server::AppState) -> Vec<String> {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = {
        let _ = state;
        None
    };
    own_dids_with(vta_did, webvh_ks).await
}

pub(crate) async fn own_dids_with(
    vta_did: Option<&str>,
    webvh_ks: Option<&KeyspaceHandle>,
) -> Vec<String> {
    let Some(vta_did) = vta_did else {
        return Vec::new();
    };
    let record_did = crate::self_keys::key_record_did_for(vta_did, webvh_ks).await;
    let mut out = vec![vta_did.to_string()];
    if record_did != vta_did {
        out.push(record_did);
    }
    out
}

/// The task an artefact is issued as the effect of: its Type URI and the
/// document's `id` (the specification's *Recording*).
#[derive(Debug, Clone, Copy)]
pub struct Originating<'a> {
    pub task: &'a str,
    pub id: Option<&'a str>,
}

/// Why `notAttestationArtefact`: the `reason` its details carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArtefactReason {
    NotCredential,
    KindMismatch,
    NotCanonicalizable,
}

impl ArtefactReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotCredential => "notCredential",
            Self::KindMismatch => "kindMismatch",
            Self::NotCanonicalizable => "notCanonicalizable",
        }
    }
}

/// A refusal, each with the code `vta/dids/attest/0.1` declares for it.
#[derive(Debug)]
#[non_exhaustive]
pub enum AttestRefusal {
    /// `vta/dids:notFound`: not held here, or the caller cannot reach it.
    NotFound,
    /// `vta/dids:notKeyRoleIdentity`: a level-1 identity.
    NotKeyRoleIdentity,
    /// `permissionDenied`.
    PermissionDenied(String),
    /// `permissionDenied`, by a gate of the key rather than of the capability:
    /// the caller's own key filter, or the key's context policy.
    KeyRefused(String),
    /// `vta/dids/attest:notAttestationArtefact`.
    NotAttestationArtefact(ArtefactReason),
    /// `vta/dids/attest:proofPresent`.
    ProofPresent,
    /// `vta/dids/attest:issuerMismatch`.
    IssuerMismatch,
    /// `vta/dids/attest:noAttestationKey`.
    NoAttestationKey,
    /// `vta/dids/attest:keyUnavailable`, naming the verification method.
    KeyUnavailable { verification_method: String },
    /// `taskFailed`: nothing was returned (the record could not be written,
    /// or a signature could not be made).
    TaskFailed(String),
}

impl AttestRefusal {
    /// The refusal's code, as the audit row's `detail` names it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "vta/dids:notFound",
            Self::NotKeyRoleIdentity => "vta/dids:notKeyRoleIdentity",
            Self::PermissionDenied(_) | Self::KeyRefused(_) => "permissionDenied",
            Self::NotAttestationArtefact(_) => "vta/dids/attest:notAttestationArtefact",
            Self::ProofPresent => "vta/dids/attest:proofPresent",
            Self::IssuerMismatch => "vta/dids/attest:issuerMismatch",
            Self::NoAttestationKey => "vta/dids/attest:noAttestationKey",
            Self::KeyUnavailable { .. } => "vta/dids/attest:keyUnavailable",
            Self::TaskFailed(_) => "taskFailed",
        }
    }

    /// A message for the caller.
    pub fn message(&self) -> String {
        match self {
            Self::NotFound => "no such identity is held by this VTA, or you cannot reach it".into(),
            Self::NotKeyRoleIdentity => "the identity is at key assurance level 1: it has no \
                                         `attestation` role, and this VTA does not sign \
                                         attestation artefacts as it"
                .into(),
            Self::PermissionDenied(m) | Self::KeyRefused(m) | Self::TaskFailed(m) => m.clone(),
            Self::NotAttestationArtefact(r) => format!(
                "the document does not parse as an attestation artefact of the stated kind ({})",
                r.as_str()
            ),
            Self::ProofPresent => "the document already carries a `proof`; this VTA makes an \
                                   artefact's whole proof set and adds to none"
                .into(),
            Self::IssuerMismatch => "the document's `issuer` is absent or names another DID; the \
                                     VTA signs an artefact only as the identity it names as its \
                                     issuer"
                .into(),
            Self::NoAttestationKey => {
                "the identity has no active `attestation` key, so it issues no attestation \
                 artefacts"
                    .into()
            }
            Self::KeyUnavailable {
                verification_method,
            } => format!(
                "the active attestation key {verification_method} cannot sign now; nothing was \
                 signed rather than return a proof set without it"
            ),
        }
    }

    /// For a caller that answers with an [`AppError`] (an artefact issued as
    /// the effect of another task): an authority refusal stays `Forbidden`,
    /// whatever the originating task answers otherwise.
    pub fn into_app_error(self) -> AppError {
        let message = format!("{}: {}", self.code(), self.message());
        match self {
            Self::NotFound | Self::PermissionDenied(_) | Self::KeyRefused(_) => {
                AppError::Forbidden(message)
            }
            Self::NotAttestationArtefact(_) | Self::ProofPresent | Self::IssuerMismatch => {
                AppError::Validation(message)
            }
            Self::NotKeyRoleIdentity | Self::NoAttestationKey | Self::KeyUnavailable { .. } => {
                AppError::Conflict(message)
            }
            Self::TaskFailed(_) => AppError::Internal(message),
        }
    }
}

/// How the caller held `sign-attestation` for the identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "camelCase")]
pub enum HeldBy {
    /// Implied by the `administrator` role within its act scope.
    Role,
    /// An explicit grant qualified by the identity's DID, and its writer.
    #[serde(rename_all = "camelCase")]
    Grant { granted_by: String },
}

/// One proof of an attested artefact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofEntry {
    pub verification_method: String,
    pub cryptosuite: String,
}

/// What the VTA keeps of one attestation (the specification's *Recording*):
/// never the document, a claim beyond these members, or key material. Kept
/// as long as the artefact can be in force — it is what a revocation of an
/// attestation key counts to report what to re-sign and re-issue
/// (VTI-KEY-133).
///
/// It records a signature made, not an artefact delivered: it is written
/// before the `did.attest` row, as the specification has it written before
/// the answer, and is removed if that row is withheld and nothing is
/// returned. One left behind by a removal that also failed over-counts what
/// a revocation reports, which is the safe direction; never read a record as
/// proof that the artefact reached anyone.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationRecord {
    pub record_id: String,
    /// The caller, which is also the subject of the ACL entry it acted under.
    pub caller: String,
    pub held_by: HeldBy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub originating_task: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub originating_id: Option<String>,
    pub did: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artefact_id: Option<String>,
    pub artefact_type: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until: Option<String>,
    /// `sha256:<hex>` of the RFC 8785 form of the document without `proof`.
    pub digest: String,
    pub created: String,
    pub proofs: Vec<ProofEntry>,
}

/// A signed artefact.
#[derive(Debug, Clone)]
pub struct Attested {
    /// The document as sent, with `proof` added.
    pub document: Value,
    pub proofs: Vec<ProofEntry>,
    pub created: SystemTime,
    pub record_id: String,
}

fn kind_name(kind: ArtefactKind) -> &'static str {
    match kind {
        ArtefactKind::Credential => "credential",
        ArtefactKind::StatusList => "statusList",
        _ => "unknown",
    }
}

/// Whether `did`, held by this VTA, separates its keys by role in its current
/// document (`vta_sdk::key_assurance::separates_keys_by_role`): where an
/// artefact issued as it goes through [`attest`], which refuses it as
/// `noAttestationKey` when it binds no `attestation` key — never a level-1
/// signer in its place. A document whose roles cannot be read answers `true`
/// too (fails closed into the door). A level-1 identity — the case this task
/// does not apply to (VTI-KEY-195) — answers `false`, and so does one whose
/// document this VTA does not hold.
pub async fn is_key_role_identity(deps: &AttestDeps<'_>, did: &str) -> bool {
    !matches!(attestation_keys(deps, did).await, Ok(None))
}

/// `did`'s `attestation` keys, from its own document in this VTA's store —
/// the one role attesting signs with, so an identity that lacks a role it
/// does not use (its `messaging` key, say) still attests. `None` for a
/// level-1 identity: one that does not separate its keys by role
/// (`vta_sdk::key_assurance::separates_keys_by_role`, VTI-KEY-101). A
/// document that declares level 2 or 3 without `keyRoles` is not read as
/// level 1. `Err` only for a `keyRoles` or `keyAssurance` that cannot be read.
async fn attestation_keys(
    deps: &AttestDeps<'_>,
    did: &str,
) -> Result<Option<Vec<SelfKey>>, vta_sdk::node_keys::NodeKeyError> {
    let record_did = crate::self_keys::key_record_did_for(did, deps.webvh()).await;
    let Some(document) =
        crate::self_keys::own_document(&record_did, deps.webvh(), Some(deps.webs_ks)).await
    else {
        return Ok(None);
    };
    let separates = vta_sdk::key_assurance::separates_keys_by_role(&document).map_err(|_| {
        vta_sdk::node_keys::NodeKeyError::Malformed(record_did.clone(), "keyRoles or keyAssurance")
    })?;
    if !separates {
        return Ok(None);
    }
    let ids = vta_sdk::node_keys::NodeKeyIds::attestation_from_document(&record_did, &document)?;
    Ok(Some(ids.iter().map(|id| SelfKey::named(did, id)).collect()))
}

/// Sign `document` as `did` (see the module documentation). `origin` names
/// the task an artefact is issued as the effect of; `None` for a
/// `vta/dids/attest` request.
#[allow(clippy::too_many_arguments)]
pub async fn attest(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    kind: ArtefactKind,
    document: Map<String, Value>,
    origin: Option<Originating<'_>>,
    channel: &str,
) -> Result<Attested, AttestRefusal> {
    let outcome = attest_inner(deps, auth, did, kind, document, origin, channel).await;
    let context = origin
        .map(|o| format!(" for {}", o.task))
        .unwrap_or_default();
    match &outcome {
        Ok(a) => {
            let detail = format!(
                "{} as {did}{context}: record {}, {} proof(s)",
                kind_name(kind),
                a.record_id,
                a.proofs.len()
            );
            // The record is written; the row is a precondition of the artefact
            // leaving, as every signing door's is (VTI-VTA-006).
            if let Err(e) = vta_audit::record_with_detail_or_withhold(
                deps.audit,
                AUDIT_ACTION,
                &auth.did,
                Some(did),
                "success",
                Some(channel),
                None,
                Some(&detail),
            )
            .await
            {
                // Nothing leaves, so the record of it goes too. Should that
                // removal fail as well, the record left behind is harmless: it
                // holds no document and records a signature made, never an
                // artefact delivered (see `AttestationRecord`).
                if let Err(removal) = deps
                    .issued_credentials_ks
                    .remove(format!("{RECORD_PREFIX}{}", a.record_id))
                    .await
                {
                    tracing::warn!(
                        record = %a.record_id,
                        error = %removal,
                        "an attestation that was not returned left its record behind"
                    );
                }
                return Err(AttestRefusal::TaskFailed(format!(
                    "the attestation could not be audited, so nothing is returned: {e}"
                )));
            }
        }
        Err(refusal) => {
            let detail = format!("{}{context}: {}", refusal.code(), refusal.message());
            vta_audit::record_with_detail_best_effort(
                deps.audit,
                AUDIT_ACTION,
                &auth.did,
                Some(did),
                "denied",
                Some(channel),
                None,
                Some(&detail),
            )
            .await;
        }
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
async fn attest_inner(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    kind: ArtefactKind,
    mut document: Map<String, Value>,
    origin: Option<Originating<'_>>,
    channel: &str,
) -> Result<Attested, AttestRefusal> {
    // 1 – 2. Resolve, then authorize, before the document is read.
    let (keys, held_by) = resolve_and_authorize(deps, auth, did).await?;

    // 3. Parse.
    let digest = parse(&document, did, kind)?;

    // 4. Sign with every active key.
    let members = active_keys(deps, auth, did, &keys, channel).await?;
    let created = vta_sdk::tt_time::truncate_to_seconds(crate::clock::now());
    let created_str = crate::clock::rfc3339_secs(created);
    let unsigned = Value::Object(document.clone());
    let set_members: Vec<ProofSetMember> = members
        .iter()
        .map(|m| ProofSetMember::new(m.suite, &m.key.vm_id))
        .collect();
    let input =
        vta_signing::di::prepare_proof_set(&unsigned, &set_members, &created_str).map_err(|e| {
            match e {
                vta_signing::FormatRefusal::ProofPresent => AttestRefusal::ProofPresent,
                vta_signing::FormatRefusal::DocumentInvalid("notCanonicalizable") => {
                    AttestRefusal::NotAttestationArtefact(ArtefactReason::NotCanonicalizable)
                }
                other => {
                    AttestRefusal::TaskFailed(format!("the proof set cannot be built: {other:?}"))
                }
            }
        })?;
    let mut signatures = Vec::with_capacity(members.len());
    for (member, signing_input) in members.iter().zip(input.members()) {
        let detail = format!(
            "{} as {did} by {} ({}), digest {digest}",
            kind_name(kind),
            member.key.vm_id,
            member.suite.name()
        );
        let signature = crate::operations::keys::sign_attestation_bytes(
            deps.keys_ks,
            deps.imported_ks,
            deps.internal_ks,
            deps.contexts_ks,
            deps.acl_ks,
            deps.engine,
            deps.audit,
            auth,
            &member.key.record_id,
            &member.identity,
            signing_input.bytes(),
            &member.algorithm,
            channel,
            &detail,
        )
        .await
        .map_err(|e| match e {
            // The oracle's own gates: the key's context policy, the caller's key
            // filter, an unscoped key held to super-admins.
            AppError::Forbidden(m) => AttestRefusal::KeyRefused(m),
            AppError::NotFound(_) => AttestRefusal::KeyUnavailable {
                verification_method: member.key.vm_id.clone(),
            },
            other => AttestRefusal::TaskFailed(format!(
                "the attestation key {} could not sign: {other}",
                member.key.vm_id
            )),
        })?;
        signatures.push(signature);
    }
    let secured = vta_signing::di::finish_proof_set(input, &signatures).map_err(|e| {
        AttestRefusal::TaskFailed(format!("the proof set cannot be finished: {e:?}"))
    })?;
    let proofs: Vec<ProofEntry> = members
        .iter()
        .map(|m| ProofEntry {
            verification_method: m.key.vm_id.clone(),
            cryptosuite: m.suite.name().to_string(),
        })
        .collect();

    // One active key: one proof object; more: the array, in role order.
    let proof = match secured.proofs.as_slice() {
        [one] => one.clone(),
        many => Value::Array(many.to_vec()),
    };
    document.insert("proof".to_string(), proof);

    // 5. Record, before answering.
    let record_id = uuid::Uuid::new_v4().to_string();
    let record = AttestationRecord {
        record_id: record_id.clone(),
        caller: auth.did.clone(),
        held_by,
        originating_task: origin.map(|o| o.task.to_string()),
        originating_id: origin.and_then(|o| o.id.map(str::to_string)),
        did: did.to_string(),
        kind: kind_name(kind).to_string(),
        artefact_id: unsigned
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string),
        artefact_type: string_list(unsigned.get("type")),
        valid_from: unsigned
            .get("validFrom")
            .and_then(Value::as_str)
            .map(str::to_string),
        valid_until: unsigned
            .get("validUntil")
            .and_then(Value::as_str)
            .map(str::to_string),
        digest,
        created: created_str,
        proofs: proofs.clone(),
    };
    deps.issued_credentials_ks
        .insert(format!("{RECORD_PREFIX}{record_id}"), &record)
        .await
        .map_err(|e| {
            AttestRefusal::TaskFailed(format!(
                "the attestation could not be recorded, so nothing is returned: {e}"
            ))
        })?;

    Ok(Attested {
        document: Value::Object(document),
        proofs,
        created,
        record_id,
    })
}

/// Consumer items 1 and 2: `did` is a key-role identity held here that the
/// caller reaches, and the caller holds `sign-attestation` for it.
async fn resolve_and_authorize(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
) -> Result<(Vec<SelfKey>, HeldBy), AttestRefusal> {
    let reached = crate::operations::dids::get(deps.stores(), auth, did)
        .await
        .map_err(|e| AttestRefusal::TaskFailed(e.to_string()))?;
    if reached.is_none() {
        return Err(AttestRefusal::NotFound);
    }
    let keys = match attestation_keys(deps, did).await {
        Ok(Some(keys)) if !keys.is_empty() => keys,
        // A key-role identity that binds no `attestation` key (VTI-KEY-072).
        Ok(Some(_)) => return Err(AttestRefusal::NoAttestationKey),
        Ok(None) => return Err(AttestRefusal::NotKeyRoleIdentity),
        // The document's roles cannot be read: not a missing key.
        Err(e) => return Err(AttestRefusal::TaskFailed(e.to_string())),
    };
    let context = reached.and_then(|r| r.context_id);
    let held_by = authorize(deps, auth, did, context.as_deref()).await?;
    Ok((keys, held_by))
}

/// Whether [`attest`] would admit `auth` to sign as `did` and has a key to
/// sign with — items 1, 2 and 4's key selection (`noAttestationKey`,
/// `keyUnavailable`), nothing parsed or signed — for an operation that issues
/// an artefact as `did` only after side effects of its own, so that it refuses
/// before any of them (R2.1): provisioning an integration, whose authorization
/// credential is an attestation artefact of the VTA's own identity at level 2
/// or 3. [`attest`] selects the keys again when it signs. A refusal is audited
/// as `did.attest`, as [`attest`]'s are.
pub async fn preflight(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    origin: Originating<'_>,
    channel: &str,
) -> Result<(), AttestRefusal> {
    let checked = match resolve_and_authorize(deps, auth, did).await {
        Ok((keys, _)) => active_keys(deps, auth, did, &keys, channel)
            .await
            .map(|_| ()),
        Err(refusal) => Err(refusal),
    };
    let Err(refusal) = checked else {
        return Ok(());
    };
    let detail = format!(
        "{} for {}: {}",
        refusal.code(),
        origin.task,
        refusal.message()
    );
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        AUDIT_ACTION,
        &auth.did,
        Some(did),
        "denied",
        Some(channel),
        None,
        Some(&detail),
    )
    .await;
    Err(refusal)
}

/// The caller's `sign-attestation` for `did` (Appendix C.2; the
/// specification's *Authorization*), read from its stored entry. Reach is
/// already established: a qualified grant never makes an identity reachable.
/// `context` is the context the identity belongs to, as the reach check found
/// it, which a grant's writer must also reach (VTI-ACL-112).
async fn authorize(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    context: Option<&str>,
) -> Result<HeldBy, AttestRefusal> {
    let own = deps.is_own(did);
    let deny = |m: String| Err(AttestRefusal::PermissionDenied(m));
    let entry = get_acl_entry(deps.acl_ks, &auth.did)
        .await
        .map_err(|e| AttestRefusal::TaskFailed(e.to_string()))?;
    let Some(entry) = entry else {
        // No stored entry: only the offline command line and this VTA's own
        // steps stand without one, by their role.
        return if auth.stands_without_entry()
            && auth.role == Role::Admin
            && (!own || auth.is_super_admin())
        {
            Ok(HeldBy::Role)
        } else {
            deny(denial(own))
        };
    };
    let now = crate::auth::session::now_epoch();
    if !vti_common::acl::entry_stands(deps.acl_ks, &entry, now).await {
        return deny(denial(own));
    }
    match entry.role {
        Role::Admin => {
            if !entry_has_capability(&entry, Capability::SignAttestation) {
                return deny(format!(
                    "this entry's capabilities leave out sign-attestation, which signing as {did} \
                     needs"
                ));
            }
            if own && !entry.act_scope().is_unrestricted() {
                return deny(denial(true));
            }
            Ok(HeldBy::Role)
        }
        ref role if attestation_grants::role_admits_grant(role) => {
            // A suspended grant confers nothing until it is re-established
            // (VTI-ACL-075 item 2).
            let Some(grant) = entry
                .attestation_grant_for(did)
                .filter(|g| g.suspension.is_none())
            else {
                return deny(denial(own));
            };
            // VTI-ACL-112, checked at every use and for every identity: the
            // entry that wrote the grant, followed through its rotation and
            // rollover, must be live and still hold sign-attestation for this
            // identity (for the VTA's own, with unrestricted act authority).
            let writer = attestation_grants::writing_entry(deps.acl_ks, grant)
                .await
                .map_err(|e| AttestRefusal::TaskFailed(e.to_string()))?;
            match writer {
                Some(w) if attestation_grants::holds_sign_attestation(&w, own, context, now) => {
                    Ok(HeldBy::Grant {
                        granted_by: w.did.clone(),
                    })
                }
                _ => deny(format!(
                    "the sign-attestation grant for {did} is not honoured: the entry that wrote \
                     it (as {}) is no longer live or no longer holds sign-attestation for {did}{} \
                     (VTI-ACL-112). {}",
                    grant.granted_by,
                    if own {
                        " with unrestricted act authority"
                    } else {
                        ""
                    },
                    attestation_grants::restate_advice(&auth.did, did)
                )),
            }
        }
        _ => deny(denial(own)),
    }
}

fn denial(own: bool) -> String {
    if own {
        "signing as this VTA's own identity needs sign-attestation for it: an administrator \
         with unrestricted act scope, or an initiator or application entry holding a grant \
         qualified by its DID that a super-admin wrote (Appendix C.2)"
            .into()
    } else {
        "signing as this identity needs sign-attestation for it: an administrator whose act \
         scope reaches its context, or an initiator or application entry holding a grant \
         qualified by its DID (Appendix C.2)"
            .into()
    }
}

/// The specification's *Parsing*, in its order, repairing nothing; answers
/// the digest of the canonical form of the document without `proof`.
pub(crate) fn parse(
    document: &Map<String, Value>,
    did: &str,
    kind: ArtefactKind,
) -> Result<String, AttestRefusal> {
    let not = |r| Err(AttestRefusal::NotAttestationArtefact(r));
    // 1. A VC Data Model 2.0 credential. The specification's Parsing item 1
    // requires `type` to be an array including `VerifiableCredential`, so a
    // single string (which the data model alone would admit) is refused
    // `notCredential` here: nothing is repaired, and the array is what the
    // pinned version states.
    let context_ok = document
        .get("@context")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(Value::as_str)
        == Some(VC_V2_CONTEXT);
    let types = document.get("type").and_then(Value::as_array);
    let has_type = |t: &str| types.is_some_and(|ts| ts.iter().any(|v| v.as_str() == Some(t)));
    if !context_ok || !has_type("VerifiableCredential") {
        return not(ArtefactReason::NotCredential);
    }
    // 2. The type matches the kind.
    let status_list = has_type("BitstringStatusListCredential");
    let kind_ok = match kind {
        ArtefactKind::Credential => !status_list,
        ArtefactKind::StatusList => {
            status_list
                && document
                    .get("credentialSubject")
                    .and_then(|s| s.get("type"))
                    .and_then(Value::as_str)
                    == Some("BitstringStatusList")
        }
        _ => false,
    };
    if !kind_ok {
        return not(ArtefactReason::KindMismatch);
    }
    // 3. No proof.
    if document.contains_key("proof") {
        return Err(AttestRefusal::ProofPresent);
    }
    // 4. Issued by `did`.
    let issuer = match document.get("issuer") {
        Some(Value::String(s)) => Some(s.as_str()),
        Some(Value::Object(o)) => o.get("id").and_then(Value::as_str),
        _ => None,
    };
    if issuer != Some(did) {
        return Err(AttestRefusal::IssuerMismatch);
    }
    // 5. RFC 8785 serialises it unchanged.
    let value = Value::Object(document.clone());
    if vta_signing::canonical::check_i_json(&value).is_err() {
        return not(ArtefactReason::NotCanonicalizable);
    }
    let canonical = vta_signing::canonical::canonicalize(&value)
        .map_err(|_| AttestRefusal::NotAttestationArtefact(ArtefactReason::NotCanonicalizable))?;
    Ok(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    ))
}

fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// One key of the proof set.
struct ActiveKey<'k> {
    key: &'k SelfKey,
    /// The identity its record is named for: `did`, or a `did:scid`'s
    /// `did:webvh` log (VTI-KEY-161).
    identity: String,
    algorithm: SignAlgorithm,
    suite: Cryptosuite,
}

/// Every active `attestation` key of `did`, in role order (the
/// specification's *Which keys sign*): a staged key, a predecessor in its
/// overlap, and a retired, revoked or retiring key sign nothing. A key that
/// cannot sign now — no custodian record, an algorithm this VTA has no
/// suite for, a record bound to another use — refuses the whole request.
async fn active_keys<'k>(
    deps: &AttestDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    attestation: &'k [SelfKey],
    channel: &str,
) -> Result<Vec<ActiveKey<'k>>, AttestRefusal> {
    use vta_key_roles::rotate::ScheduledState;
    let now = crate::clock::now_secs();
    let mut out = Vec::with_capacity(attestation.len());
    for key in attestation {
        let unavailable = || AttestRefusal::KeyUnavailable {
            verification_method: key.vm_id.clone(),
        };
        let record: KeyRecord = match deps
            .keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&key.record_id))
            .await
        {
            Ok(Some(r)) => r,
            Ok(None) | Err(_) => return Err(unavailable()),
        };
        if record.status != KeyStatus::Active {
            continue;
        }
        match crate::operations::dids::role_keys::retirement_pending(deps.keys_ks, &key.record_id)
            .await
        {
            Ok(false) => {}
            Ok(true) => continue,
            Err(_) => return Err(unavailable()),
        }
        match crate::operations::dids::role_keys::schedule(deps.keys_ks, &key.record_id).await {
            Ok(None) => {}
            Ok(Some(schedule)) => match schedule.state_at(now) {
                ScheduledState::Active => {}
                // Staged, retiring, retired, or a state this build cannot
                // name: signs nothing.
                _ => continue,
            },
            Err(_) => return Err(unavailable()),
        }
        let Some(algorithm) = SignAlgorithm::for_key_type(&record.key_type) else {
            return Err(unavailable());
        };
        let Some(suite) = Cryptosuite::for_algorithm(algorithm.core()) else {
            // P-256 (`ecdsa-jcs-2019`): no signer here yet.
            return Err(unavailable());
        };
        let identity = key
            .record_id
            .split_once('#')
            .map_or(did, |(d, _)| d)
            .to_string();
        out.push(ActiveKey {
            key,
            identity,
            algorithm,
            suite,
        });
    }
    if out.is_empty() {
        return Err(AttestRefusal::NoAttestationKey);
    }
    // Every member held to its role before anything is signed: a custodian
    // record binding it to `attestation` of this identity (`check_use` holds
    // the binding's DID to `identity`). An unbound key is refused, whatever
    // the document says: a `did:webs` identity's role keys are bound when
    // minted and, for one minted before, at boot
    // (`did_webs::bindings::bind_held_role_keys`), so the general doors refuse
    // them too and this door is the only one that signs with them.
    for member in &out {
        crate::operations::key_custody::require_bound_key_use(
            deps.keys_ks,
            deps.audit,
            &auth.did,
            &member.key.record_id,
            vta_key_roles::key_use::KeyUse::AttestationArtefact {
                did: &member.identity,
            },
            channel,
        )
        .await
        .map_err(|_| AttestRefusal::KeyUnavailable {
            verification_method: member.key.vm_id.clone(),
        })?;
    }
    Ok(out)
}

#[cfg(test)]
#[path = "did_attest_tests.rs"]
mod tests;
