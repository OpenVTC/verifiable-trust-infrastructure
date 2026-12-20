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
//! **On the wire.** The pinned versions of these tasks declare none of the
//! codes, so each refusal is the VTA's existing conflict (`taskFailed`,
//! `details.reason: conflict`, which the SDK reads as `VtaError::Conflict`)
//! with the code as the first word of its message ([`refusal`]), and the acknowledgement is
//! read from the framework's extension point,
//! `ext["org.openvtc.holder-break"] = { "acknowledge": true }`, which every
//! pinned version admits. The typed member (`acknowledgeHolderBreak`) and the
//! declared codes come with the next versions of the tasks
//! (dtgwg-trust-tasks-tf); [`acknowledged`] reads both.

use serde_json::Value;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The `ext` namespace carrying the interim acknowledgement.
pub const OVERRIDE_NAMESPACE: &str = "org.openvtc.holder-break";
/// The typed member the next task versions carry.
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

/// Every code a held-key refusal can carry.
pub const CODES: [&str; 5] = [
    "vta/dids:heldElsewhere",
    "vta/dids:wouldStrandTransport",
    LAST_KEY_OF_ROLE,
    "vta/webvh:heldElsewhere",
    "vta/webvh:wouldStrandTransport",
];

/// The stores the guard reads.
#[derive(Clone, Copy)]
pub struct GuardStores<'a> {
    pub webvh_ks: &'a KeyspaceHandle,
    pub collection_ks: &'a KeyspaceHandle,
    pub audit_ks: &'a KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    /// The DID of the mediator this VTA connects through, if any.
    pub mediator_did: Option<&'a str>,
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
    fn describe(&self) -> String {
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
}

/// Whether two DIDs name one identity (a did:scid and its log DID alike).
pub fn same_identity(a: &str, b: &str) -> bool {
    vta_sdk::notifications::identity(a) == vta_sdk::notifications::identity(b)
}

/// What says `did` (and its log DID, when the two differ) is held outside
/// this VTA. The audit trail is read only when neither durable marker is set:
/// it covers releases made before the markers existed.
pub async fn holding(
    stores: GuardStores<'_>,
    did: &str,
    log_did: &str,
) -> Result<Holding, AppError> {
    let forms: Vec<&str> = if did == log_did {
        vec![did]
    } else {
        vec![did, log_did]
    };
    let mut evidence = Vec::new();
    if let Some(mediator) = stores.mediator_did
        && forms.iter().any(|f| same_identity(f, mediator))
    {
        evidence.push(Evidence::Transport);
    }
    for f in &forms {
        if crate::operations::collection::is_provisioned(stores.collection_ks, f).await? {
            evidence.push(Evidence::Provisioned);
            break;
        }
    }
    for f in &forms {
        if let Some(channel) = crate::webvh_store::secrets_exported(stores.webvh_ks, f).await? {
            evidence.push(Evidence::SecretsExported(channel));
            break;
        }
    }
    if !evidence
        .iter()
        .any(|e| matches!(e, Evidence::Provisioned | Evidence::SecretsExported(_)))
        && audited_export(stores.audit_ks, &forms).await?
    {
        evidence.push(Evidence::AuditedExport);
    }
    Ok(Holding { evidence })
}

async fn audited_export(audit_ks: &KeyspaceHandle, forms: &[&str]) -> Result<bool, AppError> {
    Ok(
        crate::operations::audit::successful_rows(audit_ks, "key.secret_export")
            .await?
            .iter()
            .filter_map(|row| row.resource.as_deref())
            .filter_map(|key_id| key_id.split_once('#').map(|(d, _)| d))
            .any(|d| forms.iter().any(|f| same_identity(f, d))),
    )
}

/// Whether the request carries the explicit acknowledgement: the typed
/// member of the next task versions, or the interim `ext` namespace.
pub fn acknowledged(raw: &Value) -> bool {
    raw.get(OVERRIDE_MEMBER).and_then(Value::as_bool) == Some(true)
        || raw
            .get("ext")
            .and_then(|e| e.get(OVERRIDE_NAMESPACE))
            .and_then(|n| n.get("acknowledge"))
            .and_then(Value::as_bool)
            == Some(true)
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

/// Check `brk` against what holds `did`. `Ok` when nothing is held, when the
/// change is a revocation leaving held keys, or when a planned change carries
/// the acknowledgement (audited here, `security_alert`).
pub async fn check(
    stores: GuardStores<'_>,
    family: Family,
    actor: &str,
    did: &str,
    log_did: &str,
    raw: &Value,
    brk: Break,
) -> Result<(), AppError> {
    let held = holding(stores, did, log_did).await?;
    if !held.is_held() {
        return Ok(());
    }
    let evidence = held.describe();
    let refused = |code: &str, msg: String| {
        tracing::warn!(security_alert = true, actor, did, code, evidence = %evidence,
            "a key change that would strand the DID's holder was refused");
        refusal(code, msg)
    };
    if held.is_transport() {
        let what = match &brk {
            Break::Planned { what, .. } | Break::LastKey { what } | Break::Revocation { what } => {
                what
            }
        };
        return Err(refused(
            family.would_strand_transport(),
            format!(
                "{did} is the mediator this VTA connects through, and {what}; applied online it \
                 would cut the VTA off from its own transport (VTI-KEY-231). {OFFLINE}"
            ),
        ));
    }
    match brk {
        Break::Revocation { .. } => Ok(()),
        Break::LastKey { what } => Err(refused(
            LAST_KEY_OF_ROLE,
            format!(
                "{did}'s keys are held outside this VTA ({evidence}), and {what}: it would leave \
                 the holder no key of that type in the role (VTI-KEY-230). Add a second key to \
                 the role first and let the holder load it, or revoke offline. {OFFLINE}"
            ),
        )),
        Break::Planned { what, safe } if !acknowledged(raw) => Err(refused(
            family.held_elsewhere(),
            format!(
                "{did}'s keys are held outside this VTA ({evidence}), and {what}; the holder \
                 cannot use the new keys until it reloads them. {safe} To proceed anyway, \
                 re-send with `ext[\"{OVERRIDE_NAMESPACE}\"] = {{\"acknowledge\": true}}` \
                 (VTI-KEY-233)"
            ),
        )),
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

/// The verification methods of `document` as `(absolute id, key material)`.
fn methods(document: &Value, did: &str) -> Vec<(String, String)> {
    document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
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

/// The safe sequence for a change that re-delivery repairs.
pub fn redeliver_after(change: &str) -> String {
    format!(
        "Until the VTA supports overlap for {change}, apply it, then re-deliver the keys to the \
         holder at once (`vta contexts reprovision --id <context> --recipient <request.json>`, \
         installed at the holder) and restart the holder."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The typed member of the next versions and the interim `ext`
    /// namespace both acknowledge; anything else, or `false`, does not.
    #[test]
    fn the_acknowledgement_is_explicit() {
        assert!(acknowledged(&json!({ "acknowledgeHolderBreak": true })));
        assert!(acknowledged(
            &json!({ "ext": { "org.openvtc.holder-break": { "acknowledge": true } } })
        ));
        for raw in [
            json!({}),
            json!({ "acknowledgeHolderBreak": false }),
            json!({ "acknowledgeHolderBreak": "true" }),
            json!({ "ext": { "org.openvtc.holder-break": { "acknowledge": false } } }),
            json!({ "ext": { "org.openvtc.holder-break": true } }),
            json!({ "ext": { "org.openvtc": { "acknowledge": true } } }),
        ] {
            assert!(!acknowledged(&raw), "{raw}");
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
