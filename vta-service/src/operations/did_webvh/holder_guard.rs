//! The interim held-key guard (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233;
//! `docs/05-design-notes/did-key-change-lifecycle.md`, *Interim guard*).
//!
//! A DID whose operating keys left this VTA — provisioned for an integration,
//! or its context's secrets exported to whoever operates it — has a holder
//! that signs and decrypts with them. Every operation that removes or
//! replaces one of those keys in the same entry that publishes its successor
//! (a raise, lowering a posture, a same-id rotation, a retirement, a
//! revocation, an update dropping a key) strands that holder until it reloads:
//! senders encrypt to a key it lacks, and its own messages name a key the
//! document no longer lists. On a staging deployment a raise of the VTA's own
//! mediator did exactly that, and the VTA, reaching the world through it,
//! could not deliver the fix.
//!
//! Raising a posture removes nothing, and strands the holder all the same: it
//! publishes keys only this VTA has, which senders encrypt to and recipients
//! expect a signature from (VTI-KEY-228). So does adding a key, by
//! `vta/dids/keys/add` or `vta/webvh/dids/update`, and advertising the hybrid
//! post-quantum DIDComm profile, by which senders start to use an ML-KEM-1024
//! key the document lists. An update is read by key **and** relationship
//! ([`KeyChange`]).
//!
//! Until the phased change (deliver, acknowledge, publish beside, switch,
//! remove) is implemented, this guard:
//!
//! - refuses a planned change on a held DID with `heldElsewhere` unless the
//!   request carries an explicit acknowledgement, audited with the evidence it
//!   overrode (VTI-KEY-233) by whoever applies the change
//!   ([`AcknowledgedBreak`]);
//! - refuses any of them, with no online override, on the DID of the mediator
//!   this VTA connects through (`wouldStrandTransport`, VTI-KEY-231), save for
//!   one that only lists a key nobody uses yet ([`Break::Listed`]). VTI-KEY-231
//!   lets a holder's proof allow more; none can be recorded for that mediator
//!   (`dids::held_change` opens no change for it), so advertising the profile on
//!   it is offline;
//! - refuses, with no online override, a revocation that would leave a held
//!   DID's role with no other key of the revoked key's type
//!   (`vta/dids:lastKeyOfRole`, VTI-KEY-230). A revocation that leaves one is
//!   never blocked (VTI-KEY-182).
//!
//! The codes are `vta/dids:*` for the `vta/dids/*` tasks and `vta/webvh:*` for
//! the `vta/webvh/dids/*` ones (SPEC §8.5: an extended code's namespace is a
//! prefix of the task's slug).
//!
//! **On the wire.** The versions of these tasks before `vta/dids/_shared/0.6`
//! §22 declare none of the codes, so there each refusal is the VTA's existing
//! conflict (`taskFailed`, `details.reason: conflict`, which the SDK reads as
//! `VtaError::Conflict`) with the code as the first word of its message, and
//! the acknowledgement is read from the framework's extension point,
//! `ext["org.openvtc.holder-break"] = { "acknowledge": true }`, which every
//! such version admits. The §22 versions (`vta/dids/upgrade/1.5`,
//! `keys/retire/1.5`, `keys/revoke/1.5`, `posture/set/1.1`,
//! `vta/webvh/dids/update/1.5`, `rotate-keys/1.1`) declare the codes and carry
//! the typed `acknowledgeHolderBreak` member: there the refusal is the declared
//! code with `details.holders` and `details.safeSequence` (§22.5), and only the
//! typed member acknowledges ([`acknowledged`]). [`Refusal`] carries both
//! forms; [`Refusal::declared`] says which one the request's version takes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;
use crate::operations::dids::plans::PlanStore;

/// The `ext` namespace carrying the interim acknowledgement.
pub const OVERRIDE_NAMESPACE: &str = "org.openvtc.holder-break";
/// The typed member the §22 task versions carry.
pub const OVERRIDE_MEMBER: &str = "acknowledgeHolderBreak";
/// The audit action of an acknowledged break.
pub const HOLDER_BREAK_ACTION: &str = "did.keys.holder_break";

/// Which task family is refusing: its codes' namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// `vta/dids/*`.
    Dids,
    /// `vta/webvh/dids/*`.
    Webvh,
}

impl Family {
    /// A planned change on a DID whose keys are held outside this VTA.
    pub fn held_elsewhere(self) -> &'static str {
        match self {
            Self::Dids => "vta/dids:heldElsewhere",
            Self::Webvh => "vta/webvh:heldElsewhere",
        }
    }

    /// A change that would strand the transport this VTA depends on.
    pub fn would_strand_transport(self) -> &'static str {
        match self {
            Self::Dids => "vta/dids:wouldStrandTransport",
            Self::Webvh => "vta/webvh:wouldStrandTransport",
        }
    }
}

/// A revocation that would leave a held DID's role with no key its holder
/// holds (`vta/dids/keys/revoke`, `vta/dids/upgrade` only).
pub const LAST_KEY_OF_ROLE: &str = "vta/dids:lastKeyOfRole";

/// This VTA does not own the DID's key changes (VTI-KEY-226, `vta/dids/*`
/// only): `details.owner` names the party that does.
pub const NOT_OWNER: &str = "vta/dids:notOwner";

/// Every code a held-key refusal can carry.
pub const CODES: [&str; 6] = [
    "vta/dids:heldElsewhere",
    "vta/dids:wouldStrandTransport",
    LAST_KEY_OF_ROLE,
    NOT_OWNER,
    "vta/webvh:heldElsewhere",
    "vta/webvh:wouldStrandTransport",
];

/// The stores the guard reads. Built by [`GuardStores::from_app_state`];
/// `#[non_exhaustive]`, so a store the guard comes to read is not a breaking
/// change again.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct GuardStores<'a> {
    pub webvh_ks: &'a KeyspaceHandle,
    pub collection_ks: &'a KeyspaceHandle,
    pub audit_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    /// The DID of the mediator this VTA connects through, if any.
    pub mediator_did: Option<&'a str>,
    /// The ACL keyspace, where holders of record under
    /// `context-secrets-release` are kept beside their entries (VTI-CTX-035).
    pub acl_ks: &'a KeyspaceHandle,
}

impl<'a> GuardStores<'a> {
    /// From the running VTA's state. `mediator_did` is read from a config
    /// snapshot the caller has already released (no lock across an await).
    pub fn from_app_state(
        state: &'a crate::server::AppState,
        mediator_did: Option<&'a str>,
    ) -> Self {
        Self {
            webvh_ks: &state.webvh_ks,
            collection_ks: &state.collection_ks,
            audit_ks: &state.audit_ks,
            audit: &state.audit_sink,
            mediator_did,
            acl_ks: &state.acl_ks,
        }
    }

    /// From the keyspaces an offline command opened.
    pub fn offline(
        webvh_ks: &'a KeyspaceHandle,
        collection_ks: &'a KeyspaceHandle,
        acl_ks: &'a KeyspaceHandle,
        audit_ks: &'a KeyspaceHandle,
        audit: &'a vta_audit::SharedAuditSink,
        mediator_did: Option<&'a str>,
    ) -> Self {
        Self {
            webvh_ks,
            collection_ks,
            audit_ks,
            audit,
            mediator_did,
            acl_ks,
        }
    }
}

/// The configured mediator DID, when one is set.
pub fn mediator_did(config: &crate::config::AppConfig) -> Option<&str> {
    config
        .messaging
        .as_ref()
        .map(|m| m.mediator_did.as_str())
        .filter(|d| !d.is_empty())
}

/// Why a DID counts as held outside this VTA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// It is the DID of the mediator this VTA connects through.
    Transport,
    /// `provision-integration` minted it for another party.
    Provisioned,
    /// Its secrets were released, first over this channel.
    SecretsExported(String),
    /// The audit trail records an export of one of its keys.
    AuditedExport,
}

impl Evidence {
    /// The evidence's kind on the wire (`details.holders[].kind`).
    fn kind(&self) -> &'static str {
        match self {
            Self::Transport => "transport",
            Self::Provisioned => "provisioned",
            Self::SecretsExported(_) => "secretsExported",
            Self::AuditedExport => "auditedExport",
        }
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Transport => "it is the mediator this VTA connects through".into(),
            Self::Provisioned => "it was provisioned for an integration".into(),
            Self::SecretsExported(ch) => format!("its keys were exported ({ch})"),
            Self::AuditedExport => "the audit trail records an export of its keys".into(),
        }
    }
}

/// The evidence that a DID's keys are held outside this VTA; empty when none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holding {
    pub evidence: Vec<Evidence>,
}

impl Holding {
    pub fn is_held(&self) -> bool {
        !self.evidence.is_empty()
    }

    pub fn is_transport(&self) -> bool {
        self.evidence.contains(&Evidence::Transport)
    }

    pub fn describe(&self) -> String {
        self.evidence
            .iter()
            .map(Evidence::describe)
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// `details.holders` (§22.5): the evidence of each holder.
    pub(super) fn holders(&self) -> Value {
        Value::Array(
            self.evidence
                .iter()
                .map(|e| json!({ "kind": e.kind(), "evidence": e.describe() }))
                .collect(),
        )
    }
}

/// Whether two DIDs name one identity (a did:scid and its log DID alike). For a
/// check that asks for more on a match; one that a match skips compares the DID
/// itself.
pub fn same_identity(a: &str, b: &str) -> bool {
    crate::operations::standing_documents::same_subject(a, b)
}

/// What says `did`, or its log under any of its names, is held outside this
/// VTA. The audit trail is read only when neither durable marker is set:
/// it covers releases made before the markers existed.
pub async fn holding(
    stores: GuardStores<'_>,
    did: &str,
    log_did: &str,
) -> Result<Holding, AppError> {
    use crate::operations::dids::holder_record;

    let mut names = holder_record::names(stores.webvh_ks, log_did).await?;
    if !names.iter().any(|n| n == did) {
        names.insert(0, did.to_string());
    }
    // The operator's corrections (`holder_record::clear`): what was recorded
    // until then no longer says the keys are held. An unreadable row refuses.
    let record = holder_record::row(stores.webvh_ks, log_did).await?;
    let mut evidence = holder_record::marker_evidence(stores, &names, &record).await?;
    // A holder of record a release under `context-secrets-release` recorded,
    // by its entry (VTI-CTX-035). Removed with the entry or the capability
    // (VTI-CTX-032), so a change never waits on a holder that is gone.
    if !evidence
        .iter()
        .any(|e| matches!(e, Evidence::SecretsExported(_)))
    {
        for n in &names {
            if let Some(h) = vti_common::acl::secrets_holders(stores.acl_ks, n)
                .await?
                .into_iter()
                .next()
            {
                evidence.push(Evidence::SecretsExported(format!(
                    "{} entry {}",
                    crate::operations::context_secrets_release::AUTHORITY,
                    h.entry
                )));
                break;
            }
        }
    }
    let named = |evidence: &[Evidence]| {
        evidence
            .iter()
            .any(|e| matches!(e, Evidence::Provisioned | Evidence::SecretsExported(_)))
    };
    // A credential that took the keys since the markers were cleared.
    if !named(&evidence)
        && let Some(t) = record.taken.iter().max_by_key(|t| t.last_at)
    {
        evidence.push(Evidence::SecretsExported(t.through.clone()));
    }
    if !named(&evidence)
        && holder_record::Exports::load(stores.audit_ks)
            .await?
            .any(&names, record.cleared_at)
    {
        evidence.push(Evidence::AuditedExport);
    }
    Ok(Holding { evidence })
}

/// Whether `type_uri` is a §22 version (`vta/dids/_shared/0.6`): it declares
/// the held-key codes and, where an override exists, carries
/// `acknowledgeHolderBreak`. Read from the pinned specification, so a version
/// that is not pinned is not one (and its refusal stays the conflict).
pub fn speaks_held_keys(type_uri: &str) -> bool {
    CODES.iter().any(|c| declares(type_uri, c))
}

/// Whether `type_uri`'s specification declares `code`.
pub fn declares(type_uri: &str, code: &str) -> bool {
    vti_specs::schema_index::error_codes_for(type_uri)
        .is_some_and(|codes| codes.iter().any(|d| d.code == code))
}

/// Whether the request carries the explicit acknowledgement: the typed
/// member on a §22 version (`typed`), the interim `ext` namespace on the
/// versions before it. Each reads only its own form, so a request is
/// acknowledged exactly as its version's specification says.
pub fn acknowledged(raw: &Value, typed: bool) -> bool {
    if typed {
        return raw.get(OVERRIDE_MEMBER).and_then(Value::as_bool) == Some(true);
    }
    raw.get("ext")
        .and_then(|e| e.get(OVERRIDE_NAMESPACE))
        .and_then(|n| n.get("acknowledge"))
        .and_then(Value::as_bool)
        == Some(true)
}

/// A held-key refusal, in both of its wire forms: the declared code with
/// `details` on a §22 version ([`Self::declared`]), else the conflict whose
/// message starts with the code (`From<Refusal> for AppError`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Refusal {
    /// The code (`vta/dids:*` or `vta/webvh:*`).
    pub code: &'static str,
    /// What is refused and why, without the code.
    pub message: String,
    /// `holders` and `safeSequence` (§22.5), or `owner` ([`NOT_OWNER`]).
    pub details: Value,
    /// Whether the request's version declares `code`.
    pub declared: bool,
}

impl From<Refusal> for AppError {
    fn from(r: Refusal) -> Self {
        refusal(r.code, r.message)
    }
}

/// What the change does to a held key.
#[derive(Debug, Clone)]
pub enum Break {
    /// A planned change that removes or replaces held keys. `what` says
    /// which; `safe` is the sequence that avoids the break.
    Planned { what: String, safe: String },
    /// A planned change that takes nothing from the holder and has nobody use
    /// what it lacks: listing an ML-KEM-1024 key the document does not
    /// advertise the hybrid profile for, or a key of the caller's own. It asks
    /// for the acknowledgement as [`Self::Planned`] does, and takes it on the
    /// transport DID too, where VTI-KEY-231 forbids only removing, revoking or
    /// replacing a key.
    Listed { what: String, safe: String },
    /// A revocation leaving a role with no other key of the revoked key's
    /// type.
    LastKey { what: String },
    /// A revocation that leaves another key in every role it touches: never
    /// blocked (VTI-KEY-182), refused only on the transport DID.
    Revocation { what: String },
}

/// The refusal: the code as the first word of a `conflict`, so a client
/// that predates the declared codes still reads it ([`refusal_code`]).
pub fn refusal(code: &str, message: impl std::fmt::Display) -> AppError {
    AppError::Conflict(format!("{code}: {message}"))
}

/// The held-key code a refusal message carries, if it is one.
pub fn refusal_code(message: &str) -> Option<&'static str> {
    CODES
        .into_iter()
        .find(|c| message.contains(&format!("{c}:")))
}

const OFFLINE: &str = "There is no online path: stop the VTA and make the change offline, \
     then re-deliver the keys to the holder (`vta contexts reprovision --id <context> \
     --recipient <request.json>`, installed at the holder), then restart. The offline command \
     for this change is not yet available";

/// [`OFFLINE`] for `vta/dids/upgrade`.
const OFFLINE_UPGRADE: &str = "There is no online path: stop the VTA and the mediator and raise \
     it with `vta did-mgmt dids upgrade --did <did>`, then re-deliver its keys (`vta contexts \
     reprovision --id <context> --recipient <request.json>`, installed at the mediator) and \
     start the mediator, then the VTA. docs/02-vta/did-webvh-update.md has the steps";

/// [`OFFLINE`] for `vta/webvh/dids/update`, and `vta/dids/update` (refused only
/// for the hybrid profile), which have their offline command.
const OFFLINE_UPDATE: &str = "There is no online path: stop the VTA and make the change with \
     `vta did-mgmt dids edit --did <did> --options-file <update.json>`. Go on only when that \
     ended without an error. Where the change is to keys, re-deliver them to the holder (`vta \
     contexts reprovision --id <context> --recipient <request.json>`, installed at the holder), \
     then restart both. docs/02-vta/did-webvh-update.md has the steps for a host the offline \
     command cannot reach and for a DID nobody hosts";

/// Check `brk` against what holds `did`. `Ok` when nothing is held, when the
/// change is a revocation leaving held keys, or when a planned change carries
/// the acknowledgement its version takes. Then the answer is the
/// [`AcknowledgedBreak`], for whoever applies the change to record: nothing is
/// audited here, where nothing has happened yet.
/// `type_uri` is the request's task version: it decides the refusal's form
/// and which acknowledgement counts. A store error is a refusal (fail closed),
/// as the conflict form of an internal error.
#[allow(clippy::too_many_arguments)]
pub async fn check(
    stores: GuardStores<'_>,
    family: Family,
    actor: &str,
    did: &str,
    log_did: &str,
    type_uri: &str,
    raw: &Value,
    brk: Break,
) -> Result<Option<AcknowledgedBreak>, CheckError> {
    let held = holding(stores, did, log_did).await?;
    if !held.is_held() {
        return Ok(None);
    }
    let typed = speaks_held_keys(type_uri);
    let evidence = held.describe();
    let refused = |code: &'static str, message: String, safe: &str| {
        tracing::warn!(security_alert = true, actor, did, code, evidence = %evidence,
            "a key change that would strand the DID's holder was refused");
        CheckError::Refused(Refusal {
            code,
            message,
            details: json!({ "holders": held.holders(), "safeSequence": safe }),
            declared: declares(type_uri, code),
        })
    };
    if held.is_transport() && !matches!(brk, Break::Listed { .. }) {
        let updates = ["/vta/webvh/dids/update/", "/vta/dids/update/"];
        let offline = if updates.iter().any(|t| type_uri.contains(t)) {
            OFFLINE_UPDATE
        } else if type_uri.contains("/vta/dids/upgrade/") && !matches!(brk, Break::LastKey { .. }) {
            OFFLINE_UPGRADE
        } else {
            OFFLINE
        };
        let what = match &brk {
            Break::Planned { what, .. }
            | Break::Listed { what, .. }
            | Break::LastKey { what }
            | Break::Revocation { what } => what,
        };
        return Err(refused(
            family.would_strand_transport(),
            format!(
                "{did} is the mediator this VTA connects through, and {what}; applied online it \
                 would cut the VTA off from its own transport (VTI-KEY-231). {offline}"
            ),
            offline,
        ));
    }
    match brk {
        Break::Revocation { .. } => Ok(None),
        Break::LastKey { what } => {
            let safe = "Add a second key to the role first and let the holder load it, or \
                        revoke offline.";
            // A §22 version that does not declare `lastKeyOfRole` (a raise
            // with `previousKeys: revoke`, `upgrade/1.5`) answers its
            // `heldElsewhere`, with no override all the same (§22.5: never
            // honoured where §22.4 applies).
            let code = if typed && !declares(type_uri, LAST_KEY_OF_ROLE) {
                family.held_elsewhere()
            } else {
                LAST_KEY_OF_ROLE
            };
            Err(refused(
                code,
                format!(
                    "{did}'s keys are held outside this VTA ({evidence}), and {what}: it would \
                     leave the holder no key of that type in the role (VTI-KEY-230). {safe} \
                     {OFFLINE}"
                ),
                safe,
            ))
        }
        Break::Planned { what, safe } | Break::Listed { what, safe }
            if !acknowledged(raw, typed) =>
        {
            let how = if typed {
                format!("`{OVERRIDE_MEMBER}: true`")
            } else {
                format!("`ext[\"{OVERRIDE_NAMESPACE}\"] = {{\"acknowledge\": true}}`")
            };
            // A plan is bound to the request it previewed, acknowledgement
            // included, so one previewed without it cannot be applied with it.
            let again = match family {
                Family::Dids => format!("preview again with {how} and apply that preview"),
                Family::Webvh => format!("re-send with {how}"),
            };
            Err(refused(
                family.held_elsewhere(),
                format!(
                    "{did}'s keys are held outside this VTA ({evidence}), and {what}; the holder \
                     cannot use a key it does not have. {safe} To proceed anyway, \
                     {again} (VTI-KEY-233)"
                ),
                &safe,
            ))
        }
        Break::Planned { what, .. } | Break::Listed { what, .. } => {
            tracing::warn!(security_alert = true, actor, did, evidence = %evidence,
                "a key change that strands the DID's holder was acknowledged and allowed");
            Ok(Some(AcknowledgedBreak {
                actor: actor.to_string(),
                did: did.to_string(),
                what,
                evidence,
                begun: Arc::default(),
            }))
        }
    }
}

/// `brk` of whoever holds `did`, answered for by the operator of a stopped VTA:
/// the [`AcknowledgedBreak`] to record, as [`check`]'s, without its refusals.
///
/// For the offline command alone. [`check`] refuses a change of the mediator
/// this VTA connects through, because online nobody could deliver the new keys
/// to it; offline the operator does. So only the local command line is
/// answered here, and only for a planned change: one that revokes is not.
pub(crate) async fn answered_offline(
    stores: GuardStores<'_>,
    auth: &AuthClaims,
    did: &str,
    log_did: &str,
    brk: Break,
) -> Result<AcknowledgedBreak, AppError> {
    let (true, Break::Planned { what, .. }) = (auth.is_local_cli_principal(), brk) else {
        return Err(AppError::Forbidden(
            "only the offline command, for a planned change, answers for a DID's holder".into(),
        ));
    };
    let held = holding(stores, did, log_did).await?;
    Ok(AcknowledgedBreak {
        actor: auth.did.clone(),
        did: did.to_string(),
        what,
        evidence: held.describe(),
        begun: Arc::default(),
    })
}

/// A break of what holds a DID that its caller acknowledged ([`check`]), and
/// its [`HOLDER_BREAK_ACTION`] rows.
///
/// Whoever applies the change writes them: `pending` before the first step
/// that cannot be taken back ([`Self::begin`]), without which the change is
/// not made, then `success` once it is applied or `failure` where it is not.
/// The outcome cannot be a precondition of what has happened, so one that
/// cannot be written is logged with `security_alert`, and the `pending` row
/// stands. A dry run and a refusal write no row of a break that happened.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[must_use = "an acknowledged break is recorded by whoever applies the change"]
pub struct AcknowledgedBreak {
    actor: String,
    did: String,
    what: String,
    evidence: String,
    /// Whether [`Self::begin`] wrote its row, shared by every clone: from then
    /// on the outcome is the applying step's to record.
    #[serde(skip)]
    begun: Arc<AtomicBool>,
}

impl AcknowledgedBreak {
    /// Record that the change is about to be made, as `reference` (the plan,
    /// or the operation). An error means the change is not to be made.
    pub async fn begin(
        &self,
        audit: &vta_audit::SharedAuditSink,
        reference: &str,
        channel: &str,
    ) -> Result<(), AppError> {
        vta_audit::record_with_detail_or_withhold(
            audit,
            HOLDER_BREAK_ACTION,
            &self.actor,
            Some(&self.did),
            "pending",
            Some(channel),
            None,
            Some(&self.detail(reference, "about to be applied")),
        )
        .await?;
        self.begun.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Take it that an earlier attempt wrote the `pending` row.
    pub fn begun_before(&self) {
        self.begun.store(true, Ordering::SeqCst);
    }

    /// Record that the change is applied; `how` says what that means here.
    pub async fn applied(
        &self,
        audit: &vta_audit::SharedAuditSink,
        reference: &str,
        how: &str,
        channel: &str,
    ) {
        self.outcome(audit, "success", &self.detail(reference, how), channel)
            .await;
    }

    /// Record that the change was not applied, and `why`.
    pub async fn not_applied(
        &self,
        audit: &vta_audit::SharedAuditSink,
        reference: &str,
        why: &str,
        channel: &str,
    ) {
        // An error's text may quote a host or a request.
        let why = vti_common::error::quote_untrusted(why, 500);
        let how = format!("not applied: {why}");
        self.outcome(audit, "failure", &self.detail(reference, &how), channel)
            .await;
    }

    /// Record that the request came to nothing before anything began, and
    /// `why`. Nothing once [`Self::begin`] has written its row: whoever wrote
    /// that one records the outcome.
    pub async fn refused(
        &self,
        audit: &vta_audit::SharedAuditSink,
        reference: &str,
        why: &str,
        channel: &str,
    ) {
        if !self.begun.load(Ordering::SeqCst) {
            self.not_applied(audit, reference, why, channel).await;
        }
    }

    fn detail(&self, reference: &str, how: &str) -> String {
        format!(
            "{how}; reference: {reference}; acknowledged: {}; evidence: {}",
            self.what, self.evidence
        )
    }

    async fn outcome(
        &self,
        audit: &vta_audit::SharedAuditSink,
        outcome: &str,
        detail: &str,
        channel: &str,
    ) {
        if let Err(e) = vta_audit::record_with_detail(
            audit,
            HOLDER_BREAK_ACTION,
            &self.actor,
            Some(&self.did),
            outcome,
            Some(channel),
            None,
            Some(detail),
        )
        .await
        {
            tracing::error!(security_alert = true, actor = %self.actor, did = %self.did, outcome,
                detail, error = %e,
                "the outcome of an acknowledged break of a DID's holder could not be recorded");
        }
    }
}

/// Whether `e` says that the `pending` row of a break could not be written, so
/// nothing was changed ([`AcknowledgedBreak::begin`]).
pub fn is_unrecorded(e: &AppError) -> bool {
    e.to_string() == vta_audit::audit_unavailable(HOLDER_BREAK_ACTION).to_string()
}

/// Begin `brk` for plan `preview_id` ([`AcknowledgedBreak::begin`]), kept with
/// the plan first, so that whoever ends the apply can record how it ended.
pub async fn begin_planned_break(
    plans: &PlanStore<'_>,
    audit: &vta_audit::SharedAuditSink,
    preview_id: &str,
    brk: &AcknowledgedBreak,
    channel: &str,
) -> Result<(), AppError> {
    plans.keep_holder_break(preview_id, brk).await?;
    let begun = brk.begin(audit, preview_id, channel).await;
    if begun.is_err() {
        forget_break(plans, preview_id).await;
    }
    begun
}

/// Record that the acknowledged break kept with plan `preview_id`, if there is
/// one, is applied: its entry `version_id` is committed here.
pub async fn planned_break_applied(
    plans: &PlanStore<'_>,
    audit: &vta_audit::SharedAuditSink,
    preview_id: &str,
    version_id: &str,
    channel: &str,
) {
    if let Some(brk) = kept_break(plans, preview_id).await {
        let how = format!("applied as version {version_id}");
        brk.applied(audit, preview_id, &how, channel).await;
        forget_break(plans, preview_id).await;
    }
}

/// Record that the acknowledged break kept with plan `preview_id`, if there is
/// one, did not happen, and `why`.
pub async fn planned_break_not_applied(
    plans: &PlanStore<'_>,
    audit: &vta_audit::SharedAuditSink,
    preview_id: &str,
    why: &str,
    channel: &str,
) {
    if let Some(brk) = kept_break(plans, preview_id).await {
        brk.not_applied(audit, preview_id, why, channel).await;
        forget_break(plans, preview_id).await;
    }
}

async fn kept_break(plans: &PlanStore<'_>, preview_id: &str) -> Option<AcknowledgedBreak> {
    match plans.holder_break(preview_id).await {
        Ok(brk) => brk,
        Err(e) => {
            tracing::error!(security_alert = true, preview_id, error = %e,
                "whether a change broke a DID's holder could not be read; its outcome is not \
                 recorded");
            None
        }
    }
}

/// A row left behind is dropped with its plan
/// ([`PlanStore::drop_orphaned_observations`]).
async fn forget_break(plans: &PlanStore<'_>, preview_id: &str) {
    if let Err(e) = plans.forget_holder_break(preview_id).await {
        tracing::warn!(preview_id, error = %e, "a recorded holder break was not dropped");
    }
}

/// Refuse a change to `log_did` while another party owns its key changes
/// (VTI-KEY-226), whatever the change: a second author would fork the log. No
/// acknowledgement overrides it. In the form `type_uri` takes, as [`check`].
pub async fn check_owner(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    type_uri: &str,
) -> Result<(), CheckError> {
    use crate::operations::dids::holder_record::{not_owner, other_owner};
    let Some(owner) = other_owner(webvh_ks, log_did).await? else {
        return Ok(());
    };
    Err(CheckError::Refused(Refusal {
        code: NOT_OWNER,
        message: not_owner(log_did, &owner),
        details: json!({ "owner": owner.other() }),
        declared: declares(type_uri, NOT_OWNER),
    }))
}

/// Why [`check`] refused: the guard's refusal, or a store error reading
/// what holds the DID.
#[derive(Debug)]
#[non_exhaustive]
pub enum CheckError {
    Refused(Refusal),
    App(AppError),
}

impl From<AppError> for CheckError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<CheckError> for AppError {
    fn from(e: CheckError) -> Self {
        match e {
            CheckError::Refused(r) => r.into(),
            CheckError::App(e) => e,
        }
    }
}

pub use crate::operations::dids::role_keys::holder_may_hold;

/// The verification relationships of a DID document.
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

fn absolute(id: &str, did: &str) -> String {
    match id.starts_with('#') {
        true => format!("{did}{id}"),
        false => id.to_string(),
    }
}

/// A verification method's absolute id and its key material, as written.
fn method(vm: &Value, did: &str) -> Option<(String, String)> {
    let id = absolute(vm.get("id")?.as_str()?, did);
    let material = vm
        .get("publicKeyMultibase")
        .or_else(|| vm.get("publicKeyJwk"))
        .map(Value::to_string)
        .unwrap_or_default();
    Some((id, material))
}

fn entries<'a>(document: &'a Value, member: &str) -> impl Iterator<Item = &'a Value> {
    document
        .get(member)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

/// The verification methods of `document`, those written inside a relationship
/// included.
fn methods(document: &Value, did: &str) -> Vec<(String, String)> {
    std::iter::once("verificationMethod")
        .chain(RELATIONSHIPS)
        .flat_map(|member| entries(document, member))
        .filter_map(|vm| method(vm, did))
        .collect()
}

/// What each relationship of `document` lists, as `(relationship, absolute id,
/// key material)`: a reference is resolved, and one to a method the document
/// does not have carries no material.
fn uses(document: &Value, did: &str) -> Vec<(&'static str, String, String)> {
    let methods = methods(document, did);
    let mut out = Vec::new();
    for relationship in RELATIONSHIPS {
        for entry in entries(document, relationship) {
            if let Some((id, material)) = method(entry, did) {
                out.push((relationship, id, material));
            } else if let Some(id) = entry.as_str().map(|id| absolute(id, did)) {
                let before = out.len();
                for (_, material) in methods.iter().filter(|(i, _)| *i == id) {
                    out.push((relationship, id.clone(), material.clone()));
                }
                if out.len() == before {
                    out.push((relationship, id, String::new()));
                }
            }
        }
    }
    out
}

/// Whether a `DIDCommMessaging` service of `document` advertises the hybrid
/// post-quantum profile: from then on senders use an ML-KEM-1024 key it lists
/// (`did_webvh::pq_accept`).
pub fn advertises_pq_hybrid(document: &Value) -> bool {
    vta_sdk::did_templates::set_pq_hybrid_accept(&mut document.clone(), false)
}

/// What an update does to the keys a holder uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyChange {
    /// Keys removed or replaced, and keys taken out of a relationship.
    pub dropped: Vec<String>,
    /// Keys listed for the first time: the method's id and its material, as
    /// written in the document (JSON).
    pub added: Vec<(String, String)>,
    /// Keys listed before that a relationship now lists as well.
    pub used: Vec<String>,
    /// An ML-KEM-1024 key the VTA mints and lists.
    pub lists_ml_kem: bool,
    /// The hybrid post-quantum profile appears.
    pub advertises: bool,
    /// The document has that profile afterwards.
    pub advertised: bool,
}

impl KeyChange {
    /// From `before` to `after`, compared by key and relationship: a method
    /// that stays while a relationship no longer lists it is as lost to its
    /// holder as one that is gone. The order of a list, and whether an id is
    /// written relative or absolute, change nothing.
    pub fn between(before: &Value, after: &Value, did: &str) -> Self {
        let (had, has) = (methods(before, did), methods(after, did));
        let (had_uses, has_uses) = (uses(before, did), uses(after, did));
        let mut out = Self {
            advertised: advertises_pq_hybrid(after),
            ..Self::default()
        };
        out.advertises = out.advertised && !advertises_pq_hybrid(before);
        for m in had.iter().filter(|m| !has.contains(m)) {
            if !out.dropped.contains(&m.0) {
                out.dropped.push(m.0.clone());
            }
        }
        for u in had_uses.iter().filter(|u| !has_uses.contains(u)) {
            if !out.dropped.contains(&u.1) {
                out.dropped.push(format!("{} from `{}`", u.1, u.0));
            }
        }
        // By the key, whatever its id: a holder has it under another id too.
        // One replaced under its id is told as that.
        for m in &has {
            if !had.iter().any(|(_, key)| *key == m.1)
                && !out.dropped.contains(&m.0)
                && !out.added.contains(m)
            {
                out.added.push(m.clone());
            }
        }
        for (relationship, id, key) in &has_uses {
            let known = key.is_empty() || had.iter().any(|(_, k)| k == key);
            let listed = had_uses
                .iter()
                .any(|(r, i, k)| r == relationship && k == key && (!key.is_empty() || i == id));
            if known && !listed {
                out.used.push(format!("{id} in `{relationship}`"));
            }
        }
        out
    }

    /// The change as the guard judges it, `None` when it touches no key.
    /// `own` are the ids of added keys this VTA does not hold: the caller's.
    pub fn into_break(self, own: &[String]) -> Option<Break> {
        let is_own = |id: &String| own.contains(id);
        let mut does = Vec::new();
        if !self.dropped.is_empty() {
            does.push(format!("removes or replaces {}", self.dropped.join(", ")));
        }
        let mut added: Vec<String> = self
            .added
            .iter()
            .map(|(id, _)| match is_own(id) {
                true => format!("{id}, which this VTA does not hold and so cannot deliver"),
                false => id.clone(),
            })
            .collect();
        if self.lists_ml_kem {
            added.push("a new ML-KEM-1024 key-agreement key".into());
        }
        if !added.is_empty() {
            does.push(format!("publishes {}", added.join(", ")));
        }
        if !self.used.is_empty() {
            does.push(format!("lists {} as well", self.used.join(", ")));
        }
        if self.advertises {
            does.push(
                "advertises the hybrid post-quantum DIDComm profile, from which on senders use \
                 its ML-KEM-1024 key"
                    .into(),
            );
        }
        if does.is_empty() {
            return None;
        }
        let what = format!("the update {}", does.join(" and "));
        let only_own = !self.added.is_empty() && self.added.iter().all(|(id, _)| is_own(id));
        let safe = if !self.dropped.is_empty() {
            redeliver_after("an update that drops a key")
        } else if only_own && !self.lists_ml_kem && !self.advertises && self.used.is_empty() {
            "A key this VTA does not hold is the caller's own: list it once the service that \
             holds the DID's other keys has it and uses it."
                .into()
        } else if self.advertises && added.is_empty() {
            advertise_when_held()
        } else {
            deliver_before_adding()
        };
        let unused_ml_kem = !self.advertised
            && self
                .added
                .iter()
                .all(|(id, key)| is_own(id) || is_ml_kem_1024(key));
        let takes_nothing = self.dropped.is_empty() && self.used.is_empty() && !self.advertises;
        Some(
            match takes_nothing && (unused_ml_kem || (only_own && !self.lists_ml_kem)) {
                true => Break::Listed { what, safe },
                false => Break::Planned { what, safe },
            },
        )
    }
}

/// Whether `material`, a method's key as written, is an ML-KEM-1024 one.
fn is_ml_kem_1024(material: &str) -> bool {
    serde_json::from_str::<String>(material).is_ok_and(|key| {
        vta_sdk::keys::KeyType::from_public_multibase(&key)
            == Some(vta_sdk::keys::KeyType::MlKem1024)
    })
}

/// The ids of the keys in `added` this VTA holds in no key record, so the
/// caller's own. Fail closed: one that is not written as the records write it,
/// or any record that cannot be read, is not said to be.
pub async fn not_held_here(
    keys_ks: &KeyspaceHandle,
    added: &[(String, String)],
) -> Result<Vec<String>, AppError> {
    let mut own: Vec<(&String, String)> = added
        .iter()
        .filter_map(|(id, key)| Some((id, serde_json::from_str::<String>(key).ok()?)))
        .filter(|(_, key)| key.starts_with('z'))
        .collect();
    if own.is_empty() {
        return Ok(Vec::new());
    }
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<crate::keys::KeyRecord>(&value) else {
            return Ok(Vec::new());
        };
        own.retain(|(_, key)| *key != record.public_key);
    }
    Ok(own.into_iter().map(|(id, _)| id.clone()).collect())
}

/// The safe sequence for a key published before its holder has it
/// (VTI-KEY-228).
pub fn deliver_before_adding() -> String {
    "The VTA cannot yet deliver an added key before it publishes it. First confirm that the \
     holder's software loads and uses a key of this type, then add it, re-deliver the keys at \
     once (`vta contexts reprovision --id <context> --recipient <request.json>`, installed at \
     the holder) and restart the holder."
        .to_string()
}

/// The safe sequence for advertising the hybrid post-quantum profile: the key
/// is listed already, and used from then on.
pub fn advertise_when_held() -> String {
    "First confirm that the holder has loaded every ML-KEM-1024 key the document lists and \
     accepts the hybrid envelope: it fetches the key at its next secrets refresh or restart, or \
     gets it with `vta contexts reprovision --id <context> --recipient <request.json>`."
        .to_string()
}

/// The safe sequence for a change that re-delivery repairs.
pub fn redeliver_after(change: &str) -> String {
    format!(
        "Until the VTA supports overlap for {change}, apply it, then re-deliver the keys to the \
         holder at once (`vta contexts reprovision --id <context> --recipient <request.json>`, \
         installed at the holder) and restart the holder."
    )
}

/// The safe sequence for a change that publishes keys the holder has never
/// had: the holder first (VTI-KEY-228).
pub fn deliver_before_raise() -> String {
    "The holder must have the new keys, and run software that uses them, before the document \
     lists them (VTI-KEY-228), and the VTA cannot yet deliver them first for a posture change. \
     Leave the posture as it is until it can. If you must raise it now, first confirm that the \
     holder's software loads and uses every new key named here, stop the holder, apply the \
     change, re-deliver the keys at once (`vta contexts reprovision --id <context> --recipient \
     <request.json>`, installed at the holder) and start the holder again. A holder that cannot \
     use them stays cut off until the posture is lowered again, which retires the new keys for \
     good."
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A §22 version takes only the typed member, an earlier one only the
    /// interim `ext` namespace; anything else, or `false`, acknowledges
    /// nothing.
    #[test]
    fn the_acknowledgement_is_explicit_and_per_version() {
        let typed = json!({ "acknowledgeHolderBreak": true });
        let ext = json!({ "ext": { "org.openvtc.holder-break": { "acknowledge": true } } });
        assert!(acknowledged(&typed, true));
        assert!(!acknowledged(&typed, false));
        assert!(acknowledged(&ext, false));
        assert!(!acknowledged(&ext, true));
        for raw in [
            json!({}),
            json!({ "acknowledgeHolderBreak": false }),
            json!({ "acknowledgeHolderBreak": "true" }),
            json!({ "ext": { "org.openvtc.holder-break": { "acknowledge": false } } }),
            json!({ "ext": { "org.openvtc.holder-break": true } }),
            json!({ "ext": { "org.openvtc": { "acknowledge": true } } }),
        ] {
            assert!(!acknowledged(&raw, true), "{raw}");
            assert!(!acknowledged(&raw, false), "{raw}");
        }
    }

    /// The §22 versions declare the codes their family can emit; the versions
    /// before them declare none, so their refusal stays the conflict.
    #[test]
    fn the_section_22_versions_declare_the_held_key_codes() {
        use vta_sdk::trust_tasks as t;
        for (uri, codes) in [
            (
                t::TASK_VTA_DIDS_UPGRADE_1_5,
                &["vta/dids:heldElsewhere", "vta/dids:wouldStrandTransport"][..],
            ),
            (
                t::TASK_VTA_DIDS_KEYS_RETIRE_1_5,
                &["vta/dids:heldElsewhere", "vta/dids:wouldStrandTransport"][..],
            ),
            (
                t::TASK_VTA_DIDS_KEYS_REVOKE_1_5,
                &[LAST_KEY_OF_ROLE, "vta/dids:wouldStrandTransport"][..],
            ),
            (
                t::TASK_VTA_DIDS_POSTURE_SET_1_1,
                &["vta/dids:heldElsewhere", "vta/dids:wouldStrandTransport"][..],
            ),
            (
                t::TASK_WEBVH_DIDS_UPDATE_1_5,
                &["vta/webvh:heldElsewhere", "vta/webvh:wouldStrandTransport"][..],
            ),
            (
                t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1,
                &["vta/webvh:heldElsewhere", "vta/webvh:wouldStrandTransport"][..],
            ),
        ] {
            assert!(speaks_held_keys(uri), "{uri}");
            for code in codes {
                assert!(declares(uri, code), "{uri} {code}");
            }
        }
        for uri in [
            t::TASK_VTA_DIDS_UPGRADE_1_3,
            t::TASK_VTA_DIDS_KEYS_RETIRE_1_3,
            t::TASK_VTA_DIDS_KEYS_REVOKE_1_3,
            t::TASK_VTA_DIDS_POSTURE_SET_1_0,
            t::TASK_WEBVH_DIDS_UPDATE_1_4,
            t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
        ] {
            assert!(!speaks_held_keys(uri), "{uri}");
        }
    }

    /// A removed id and a same-id rotation are drops; relative and absolute
    /// ids name one method; a kept key is not.
    #[test]
    fn dropped_methods_are_removals_and_same_id_replacements() {
        let did = "did:webvh:Qm:x.example";
        let before = json!({ "verificationMethod": [
            { "id": "#key-0", "publicKeyMultibase": "z6MkA" },
            { "id": format!("{did}#key-1"), "publicKeyMultibase": "z6LSB" },
            { "id": "#key-2", "publicKeyMultibase": "z6MkC" },
        ]});
        let after = json!({ "verificationMethod": [
            { "id": format!("{did}#key-0"), "publicKeyMultibase": "z6MkA" },
            { "id": "#key-1", "publicKeyMultibase": "z6LSNew" },
        ]});
        let change = |b: &Value, a: &Value| KeyChange::between(b, a, did);
        let ids = |c: &KeyChange| c.added.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>();
        let c = change(&before, &after);
        assert_eq!(c.dropped, [format!("{did}#key-1"), format!("{did}#key-2")]);
        assert!(c.added.is_empty(), "replaced under its id: told as that");
        assert_eq!(change(&before, &before), KeyChange::default());
        // A method written inside a relationship is one all the same.
        let mut inside = before.clone();
        inside["keyAgreement"] = json!([
            { "id": "#key-3", "publicKeyMultibase": "z6LSD" },
        ]);
        let key_3 = [format!("{did}#key-3")];
        assert_eq!(ids(&change(&before, &inside)), key_3);
        assert_eq!(change(&inside, &before).dropped, key_3);
        // The same key under another id is not new to its holder.
        let renamed = json!({ "verificationMethod": [
            { "id": "#other", "publicKeyMultibase": "z6MkA" },
        ]});
        assert!(change(&before, &renamed).added.is_empty());
    }

    /// A key taken out of a relationship is lost to it although its method
    /// stays, and one put into another is a change too; the order of a list and
    /// the way an id is written are not.
    #[test]
    fn a_change_is_read_by_key_and_relationship() {
        let did = "did:webvh:Qm:x.example";
        let document = |relationship: &str, listed: Value| {
            json!({
                "verificationMethod": [
                    { "id": "#key-0", "publicKeyMultibase": "z6MkA" },
                    { "id": "#key-1", "publicKeyMultibase": "z6LSB" },
                ],
                relationship: listed,
            })
        };
        let change = |b: &Value, a: &Value| KeyChange::between(b, a, did);
        for relationship in RELATIONSHIPS {
            let both = document(relationship, json!(["#key-0", "#key-1"]));
            let one = document(relationship, json!(["#key-0"]));
            let named = [format!("{did}#key-1 from `{relationship}`")];
            assert_eq!(change(&both, &one).dropped, named);
            let emptied = change(&both, &document(relationship, json!([])));
            assert_eq!(emptied.dropped.len(), 2, "{relationship}");
            let absent = change(&both, &document("service", json!([])));
            assert_eq!(absent.dropped.len(), 2, "{relationship}");
            assert!(matches!(
                emptied.into_break(&[]),
                Some(Break::Planned { what, .. }) if what.contains(relationship)
            ));

            let c = change(&one, &both);
            assert_eq!(c.used, [format!("{did}#key-1 in `{relationship}`")]);
            assert!(c.dropped.is_empty() && c.added.is_empty());
            assert!(matches!(c.into_break(&[]), Some(Break::Planned { .. })));

            for same in [
                json!(["#key-1", "#key-0"]),
                json!([format!("{did}#key-0"), format!("{did}#key-1")]),
                json!(["#key-0", { "id": "#key-1", "publicKeyMultibase": "z6LSB" }]),
            ] {
                let same = document(relationship, same);
                assert_eq!(change(&both, &same), KeyChange::default(), "{same}");
                assert!(change(&both, &same).into_break(&[]).is_none());
            }
        }
    }

    /// Senders use an ML-KEM-1024 key only once the profile is advertised, so
    /// listing one is told from advertising it.
    #[test]
    fn advertising_the_profile_is_a_change_and_listing_a_key_is_told_from_it() {
        let did = "did:webvh:Qm:x.example";
        let plain = json!({ "service": [{
            "id": "#didcomm", "type": "DIDCommMessaging",
            "serviceEndpoint": [{ "uri": "https://m.example", "accept": ["didcomm/v2"] }],
        }]});
        let mut hybrid = plain.clone();
        assert!(vta_sdk::did_templates::set_pq_hybrid_accept(
            &mut hybrid,
            true
        ));
        assert!(advertises_pq_hybrid(&hybrid) && !advertises_pq_hybrid(&plain));
        let advertised = KeyChange::between(&plain, &hybrid, did);
        assert!(matches!(
            advertised.into_break(&[]),
            Some(Break::Planned { .. })
        ));
        assert!(
            KeyChange::between(&hybrid, &plain, did)
                .into_break(&[])
                .is_none()
        );
        assert!(
            KeyChange::between(&hybrid, &hybrid, did)
                .into_break(&[])
                .is_none()
        );

        let lists = |advertised| KeyChange {
            lists_ml_kem: true,
            advertised,
            ..KeyChange::default()
        };
        assert!(matches!(
            lists(false).into_break(&[]),
            Some(Break::Listed { .. })
        ));
        assert!(matches!(
            lists(true).into_break(&[]),
            Some(Break::Planned { .. })
        ));

        let added = KeyChange {
            added: vec![(format!("{did}#key-9"), "\"z6MkNew\"".into())],
            ..KeyChange::default()
        };
        assert!(matches!(
            added.clone().into_break(&[]),
            Some(Break::Planned { .. })
        ));
        assert!(matches!(
            added.into_break(&[format!("{did}#key-9")]),
            Some(Break::Listed { what, .. }) if what.contains("does not hold")
        ));
    }

    /// SPEC §8.5: each family's codes sit in its own namespace, and every
    /// one is recognised in a refusal's message.
    #[test]
    fn codes_are_namespaced_by_family_and_recognised() {
        assert_eq!(Family::Dids.held_elsewhere(), "vta/dids:heldElsewhere");
        assert_eq!(Family::Webvh.held_elsewhere(), "vta/webvh:heldElsewhere");
        assert_eq!(
            Family::Webvh.would_strand_transport(),
            "vta/webvh:wouldStrandTransport"
        );
        for code in CODES {
            let AppError::Conflict(msg) = refusal(code, "x") else {
                panic!("a conflict");
            };
            assert_eq!(refusal_code(&msg), Some(code));
        }
        assert_eq!(refusal_code("already exists"), None);
    }
}
