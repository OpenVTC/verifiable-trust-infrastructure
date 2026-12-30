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
//! `vta/dids/keys/add` or `vta/webvh/dids/update`.
//!
//! Until the phased change (deliver, acknowledge, publish beside, switch,
//! remove) is implemented, this guard:
//!
//! - refuses a planned change on a held DID with `heldElsewhere` unless the
//!   request carries an explicit acknowledgement, audited with the evidence it
//!   overrode (VTI-KEY-233);
//! - refuses any of them, with no online override, on the DID of the mediator
//!   this VTA connects through (`wouldStrandTransport`, VTI-KEY-231);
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

use serde_json::{Value, json};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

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

/// [`OFFLINE`] for `vta/webvh/dids/update`, which has its offline command.
const OFFLINE_UPDATE: &str = "There is no online path: stop the VTA, make the change with \
     `vta did-mgmt dids edit --did <did> --options-file <update.json>`, re-deliver the keys to \
     the holder (`vta contexts reprovision --id <context> --recipient <request.json>`, \
     installed at the holder), then restart both";

/// Check `brk` against what holds `did`. `Ok` when nothing is held, when the
/// change is a revocation leaving held keys, or when a planned change carries
/// the acknowledgement its version takes (audited here, `security_alert`).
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
) -> Result<(), CheckError> {
    let held = holding(stores, did, log_did).await?;
    if !held.is_held() {
        return Ok(());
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
    if held.is_transport() {
        let offline = match type_uri.contains("/vta/webvh/dids/update/") {
            true => OFFLINE_UPDATE,
            false => OFFLINE,
        };
        let what = match &brk {
            Break::Planned { what, .. } | Break::LastKey { what } | Break::Revocation { what } => {
                what
            }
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
        Break::Revocation { .. } => Ok(()),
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
        Break::Planned { what, safe } if !acknowledged(raw, typed) => {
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
                     cannot use the new keys until it reloads them. {safe} To proceed anyway, \
                     {again} (VTI-KEY-233)"
                ),
                &safe,
            ))
        }
        Break::Planned { what, .. } => {
            tracing::warn!(security_alert = true, actor, did, evidence = %evidence,
                "a key change that strands the DID's holder was acknowledged and allowed");
            vta_audit::record_with_detail_best_effort(
                stores.audit,
                HOLDER_BREAK_ACTION,
                actor,
                Some(did),
                "success",
                None,
                None,
                Some(&format!("acknowledged: {what}; evidence: {evidence}")),
            )
            .await;
            Ok(())
        }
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

/// Whether a holder outside this VTA can hold a key of `role`: never an
/// `attestation` or `update` key, which never leave the VTA (CONVENTIONS
/// §5.5, `ExportPolicy::never_exportable`), so a change to one strands
/// nobody.
pub fn holder_may_hold(role: vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole) -> bool {
    !vta_key_roles::role_keys::ExportPolicy::of(
        role,
        vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
    )
    .never_exportable
}

/// The verification methods of `document` as `(absolute id, key material)`,
/// those written inside a relationship included.
fn methods(document: &Value, did: &str) -> Vec<(String, String)> {
    [
        "verificationMethod",
        "authentication",
        "assertionMethod",
        "keyAgreement",
        "capabilityInvocation",
        "capabilityDelegation",
    ]
    .into_iter()
    .filter_map(|member| document.get(member)?.as_array())
    .flatten()
    .filter_map(|vm| {
        let id = vm.get("id")?.as_str()?;
        let id = if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        };
        let material = vm
            .get("publicKeyMultibase")
            .or_else(|| vm.get("publicKeyJwk"))
            .map(Value::to_string)
            .unwrap_or_default();
        Some((id, material))
    })
    .collect()
}

/// The verification methods of `before` that `after` drops or replaces: an
/// id gone, or the same id over other key material (a same-id rotation).
pub fn dropped_methods(before: &Value, after: &Value, did: &str) -> Vec<String> {
    let after = methods(after, did);
    methods(before, did)
        .into_iter()
        .filter(|(id, material)| !after.iter().any(|(i, m)| i == id && m == material))
        .map(|(id, _)| id)
        .collect()
}

/// The verification methods of `after` that `before` does not have under any
/// id: keys the document would list for the first time.
pub fn added_methods(before: &Value, after: &Value, did: &str) -> Vec<String> {
    let before = methods(before, did);
    methods(after, did)
        .into_iter()
        .filter(|(_, material)| !before.iter().any(|(_, m)| m == material))
        .map(|(id, _)| id)
        .collect()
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
        assert_eq!(
            dropped_methods(&before, &after, did),
            [format!("{did}#key-1"), format!("{did}#key-2")]
        );
        assert!(dropped_methods(&before, &before, did).is_empty());
        assert_eq!(
            added_methods(&before, &after, did),
            [format!("{did}#key-1")]
        );
        assert!(added_methods(&before, &before, did).is_empty());
        // A method written inside a relationship is one all the same.
        let mut inside = before.clone();
        inside["keyAgreement"] = json!([
            "#key-1",
            { "id": "#key-3", "publicKeyMultibase": "z6LSD" },
        ]);
        let key_3 = [format!("{did}#key-3")];
        assert_eq!(added_methods(&before, &inside, did), key_3);
        assert_eq!(dropped_methods(&inside, &before, did), key_3);
        // The same key under another id is not new to its holder.
        let renamed = json!({ "verificationMethod": [
            { "id": "#other", "publicKeyMultibase": "z6MkA" },
        ]});
        assert!(added_methods(&before, &renamed, did).is_empty());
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
