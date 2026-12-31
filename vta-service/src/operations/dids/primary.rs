//! May this DID become its context's own DID? One answer for every path that
//! sets one — `vta/contexts/update-did/1.2`, a create with `setPrimary` of any
//! method, provisioning — so no path is the one that skips the check.
//!
//! VTI-KEY-193: a DID belongs to one class only. A persona or relationship DID
//! is never adopted as a node's or a service's identity, and a service DID does
//! not replace a person's. Before this module the rule was enforced for
//! `vta/webs/dids/create` alone (`vta/webs/_shared/0.2` CONVENTIONS.md §1.2),
//! while a did:webvh create and `update-did` would repoint any context at any
//! DID.

use vti_common::error::AppError;

use super::DidStores;

/// The DID class `did` is recorded in, as far as this VTA's records say.
///
/// This VTA's own DID is a service identity whatever store holds it. A
/// `did:webs` carries the class it was created in. Every other identity has no
/// recorded class, and none is inferred (CONVENTIONS.md §20.3).
pub async fn recorded_class(
    stores: DidStores<'_>,
    config: &vta_config::AppConfig,
    did: &str,
) -> Result<Option<&'static str>, AppError> {
    if config.vta_did.as_deref() == Some(did) {
        return Ok(Some("service"));
    }
    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:") {
        return Ok(crate::webs_store::get(stores.webs_ks, did)
            .await?
            .and_then(|r| r.did_class)
            .map(|c| c.as_str()));
    }
    let _ = stores;
    Ok(None)
}

/// Why a DID cannot become a context's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassConflict {
    /// The context's DID is a service identity, and the candidate is a
    /// persona or relationship DID. Only a service DID may take its place.
    NeedsService {
        current: String,
        class: &'static str,
    },
    /// The context's DID is a persona DID, and a service DID does not replace it.
    PersonaNotReplaced { current: String },
}

impl ClassConflict {
    /// The class a replacement would need, where one would be accepted.
    pub fn required_class(&self) -> Option<&'static str> {
        match self {
            Self::NeedsService { .. } => Some("service"),
            Self::PersonaNotReplaced { .. } => None,
        }
    }

    pub fn message(&self, context_id: &str) -> String {
        match self {
            Self::NeedsService { current, class } => format!(
                "context {context_id}'s DID {current} is a service identity: a {class} DID \
                 cannot become a node's or a service's identity (VTI-KEY-193)"
            ),
            Self::PersonaNotReplaced { current } => format!(
                "context {context_id}'s DID {current} is a persona DID: a service DID does not \
                 replace it (VTI-KEY-193)"
            ),
        }
    }
}

/// Whether a DID of `candidate_class` may become the DID of a context whose DID
/// is now `current`. A candidate with no recorded class is not refused on class.
pub async fn class_conflict(
    stores: DidStores<'_>,
    config: &vta_config::AppConfig,
    current: Option<&str>,
    candidate: &str,
    candidate_class: Option<&'static str>,
) -> Result<Option<ClassConflict>, AppError> {
    let (Some(current), Some(class)) = (current, candidate_class) else {
        return Ok(None);
    };
    if current == candidate {
        return Ok(None);
    }
    let current_class = recorded_class(stores, config, current).await?;
    Ok(match (class, current_class) {
        ("persona" | "relationship", Some("service")) => Some(ClassConflict::NeedsService {
            current: current.to_string(),
            class,
        }),
        ("service", Some("persona")) => Some(ClassConflict::PersonaNotReplaced {
            current: current.to_string(),
        }),
        _ => None,
    })
}

/// Whether a context's DID is this VTA's own identity, which no create may
/// replace: re-identifying a node installs new keys and tells its peers, which
/// setup does and a create that only repointed the context would not.
pub fn is_node_identity(config: &vta_config::AppConfig, current: Option<&str>) -> bool {
    current.is_some() && config.vta_did.as_deref() == current
}

/// Audit action for a create refused because its caller may not set the
/// context's primary DID.
pub const PRIMARY_DID_DENIED_ACTION: &str = "context.primary_did_denied";

/// Audit action for a primary DID set under `context-did-create`
/// (VTI-CTX-043 item 4): recorded as setting a primary DID, naming the entry,
/// the context and the identity.
pub const PRIMARY_DID_SET_ACTION: &str = "context.primary_did_set";

/// Audit action for a create refused under `context-did-create`: the entry
/// names the capability, and a condition of VTI-CTX-043 does not hold.
pub const CONTEXT_DID_CREATE_DENIED_ACTION: &str = "context.did_create_denied";

/// VTI-CTX-043: may `auth`, an entry that names `context-did-create`, make the
/// identity this create mints `context_id`'s primary DID without being an
/// administrator? What the entry must meet is [`context_did_create_grant`]; here
/// a context that has a primary DID already is refused too, because this create
/// would replace it.
///
/// `Ok(None)`: the entry does not name the capability, so VTI-CTX-028 decides
/// alone ([`require_primary_authority`]). `Ok(Some(entry_id))`: it may, and
/// the entry is named in the audit row the set writes. `Err`: it names the
/// capability and a condition does not hold — refused, audited and logged as a
/// security alert here, since an honest client of a service checks them first.
///
/// `mints_every_key`: the create derives every key of the identity itself,
/// from the context's own base, and builds the document from those keys alone
/// — no caller-named key, document or log, no pre-derived keys, and no key-slot
/// template but the built-in `context-signer-ml-dsa-87` without variables; a
/// key-role template, which can carry no key member, is not one
/// (items 2 and 3: the node's key derivation gives `messaging` its own path,
/// never the X25519 form of a signing key). Anything else could name a key the
/// service chose or another context's.
///
/// Every condition is read now, from the entries and the context record, and
/// anything that cannot be read refuses (VTI-CTX-040 item 3). The context's
/// having no primary DID is checked again when the DID is set
/// ([`set_primary_if_unset`]).
#[allow(clippy::too_many_arguments)]
pub async fn context_did_create_entry(
    acl_ks: &vti_common::store::KeyspaceHandle,
    contexts_ks: &vti_common::store::KeyspaceHandle,
    auth: &crate::auth::AuthClaims,
    audit_sink: &vta_audit::SharedAuditSink,
    context_id: &str,
    method: &str,
    mints_every_key: bool,
    channel: &str,
) -> Result<Option<String>, AppError> {
    let granted = context_did_create_grant(
        acl_ks,
        auth,
        audit_sink,
        context_id,
        method,
        mints_every_key,
        channel,
    )
    .await?;
    let Some(entry_id) = granted else {
        return Ok(None);
    };
    let refuse =
        |why: &'static str| did_create_refused(auth, audit_sink, context_id, method, channel, why);
    // A context that already has a primary DID: changing it is administrative.
    match crate::contexts::get_context(contexts_ks, context_id).await {
        Ok(Some(ctx)) if ctx.did.is_none() => Ok(Some(entry_id)),
        Ok(Some(_)) => Err(refuse(
            "the context already has a primary DID; changing it is an act of \
             administrative authority (VTI-CTX-028, VTI-CTX-043)",
        )
        .await),
        Ok(None) => Err(AppError::NotFound(format!(
            "context not found: {context_id}"
        ))),
        Err(_) => Err(refuse("the context record could not be read").await),
    }
}

/// [`context_did_create_entry`] without the state of the context: the entry, the
/// service it belongs to, its reach, and what the create mints. For a creation
/// that is no use of the grant once the context has a primary DID, and is then
/// approved as any other. Its caller reads the context once and asks this only
/// where it has none: a second look could find one set in between, and refuse
/// what is allowed with an approval.
pub(crate) async fn context_did_create_grant(
    acl_ks: &vti_common::store::KeyspaceHandle,
    auth: &crate::auth::AuthClaims,
    audit_sink: &vta_audit::SharedAuditSink,
    context_id: &str,
    method: &str,
    mints_every_key: bool,
    channel: &str,
) -> Result<Option<String>, AppError> {
    use vti_common::acl::{ActScope, Capability};
    let now = u64::try_from(crate::clock::now_secs()).unwrap_or(0);
    let entry = match vti_common::acl::get_acl_entry(acl_ks, &auth.did).await {
        Ok(Some(entry)) => entry,
        Ok(None) => return Ok(None),
        Err(_) => {
            return Err(did_create_refused(
                auth,
                audit_sink,
                context_id,
                method,
                channel,
                "the access control list could not be read",
            )
            .await);
        }
    };
    if !entry.capabilities.contains(&Capability::ContextDidCreate) {
        return Ok(None);
    }
    let refuse =
        |why: &'static str| did_create_refused(auth, audit_sink, context_id, method, channel, why);
    let Some(entry_id) = entry.entry_id.clone() else {
        return Err(refuse("the entry has no entry id to name in the audit trail").await);
    };
    if !entry.confers_authority(now) {
        return Err(refuse("the entry is expired or suspended").await);
    }
    // Item 1: a service owner or a sub-service, and only while the service
    // stands and every writer up to its root still holds the capability.
    if !(vti_common::acl::holds_service_owner(&entry) || entry.sub_service) {
        return Err(refuse(
            "context-did-create is held by an entry that is neither a service owner nor a \
             sub-service, so it confers nothing (VTI-CTX-043 item 1)",
        )
        .await);
    }
    if !matches!(
        vti_common::acl::writer_departed(acl_ks, &entry, now).await,
        Ok(false)
    ) || !matches!(
        vti_common::acl::service::delegation_stands(acl_ks, &entry, now).await,
        Ok(true)
    ) || !matches!(
        vti_common::acl::service::chain_holds(acl_ks, &entry, Capability::ContextDidCreate).await,
        Ok(true)
    ) {
        return Err(refuse(
            "the service this entry belongs to no longer stands, or a writer above it no \
             longer holds context-did-create (VTI-CTX-042, VTI-ACL-053)",
        )
        .await);
    }
    // Reach: the one context the act scope names and every descendant.
    match entry.act_scope() {
        ActScope::Contexts(cs)
            if cs.len() == 1
                && vti_common::context_path::is_ancestor_or_self(&cs[0], context_id) => {}
        _ => {
            return Err(refuse("the context is outside the service's reach (VTI-CTX-040)").await);
        }
    }
    // Item 2: an identity the node mints here, from the context's own keys.
    if !mints_every_key {
        return Err(refuse(
            "under context-did-create the VTA derives every key and builds the document \
             itself: send no signing or key-agreement key id, document or log, and no template \
             but the built-in `context-signer-ml-dsa-87` without variables (VTI-CTX-043 items 2 \
             and 3)",
        )
        .await);
    }
    Ok(Some(entry_id))
}

async fn did_create_refused(
    auth: &crate::auth::AuthClaims,
    audit_sink: &vta_audit::SharedAuditSink,
    context_id: &str,
    method: &str,
    channel: &str,
    why: &str,
) -> AppError {
    tracing::error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        context_id,
        method,
        channel,
        why,
        "primary DID refused under context-did-create",
    );
    vta_audit::record_with_detail_best_effort(
        audit_sink,
        CONTEXT_DID_CREATE_DENIED_ACTION,
        &auth.did,
        Some(context_id),
        "denied",
        Some(channel),
        Some(context_id),
        Some(why),
    )
    .await;
    AppError::Forbidden(format!(
        "this {method} create may not set the primary DID of context `{context_id}` under \
         context-did-create: {why}"
    ))
}

/// Set `did` as `context_id`'s primary DID under `context-did-create`, only
/// while the context still has none: a compare-and-set on the record as read
/// here, so of two racing creates one sets it and the other is refused — a
/// second would otherwise change a primary DID, which is administrative.
/// Audited (item 4) as `requested` before the write, which an audit sink that
/// refuses withholds, then with how the write ended.
#[allow(clippy::too_many_arguments)]
pub async fn set_primary_if_unset(
    contexts_ks: &vti_common::store::KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    entry_id: &str,
    context_id: &str,
    did: &str,
    now: std::time::SystemTime,
    channel: &str,
) -> Result<(), AppError> {
    let raw = crate::contexts::get_context_raw(contexts_ks, context_id)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("context not found: {context_id}")))?;
    let mut ctx: vta_support::contexts::ContextRecord = serde_json::from_slice(&raw)
        .map_err(|e| AppError::Internal(format!("context record {context_id}: {e}")))?;
    if ctx.did.is_some() {
        return Err(AppError::Conflict(format!(
            "context `{context_id}` was given a primary DID while {did} was being created; \
             {did} was created but is not its primary DID, and changing it is administrative \
             (VTI-CTX-043)"
        )));
    }
    let detail = format!("entry={entry_id} did={did} authority=context-did-create (VTI-CTX-043)");
    vta_audit::record_with_detail_or_withhold(
        audit_sink,
        PRIMARY_DID_SET_ACTION,
        actor,
        Some(context_id),
        "requested",
        Some(channel),
        Some(context_id),
        Some(&detail),
    )
    .await?;
    ctx.did = Some(did.to_string());
    ctx.updated_at = now;
    let set = crate::contexts::store_context_if_unchanged(contexts_ks, &ctx, raw).await?;
    vta_audit::record_with_detail_best_effort(
        audit_sink,
        PRIMARY_DID_SET_ACTION,
        actor,
        Some(context_id),
        if set { "success" } else { "conflict" },
        Some(channel),
        Some(context_id),
        Some(&detail),
    )
    .await;
    if !set {
        return Err(AppError::Conflict(format!(
            "context `{context_id}` changed while {did} was being created; {did} was created \
             but is not yet its primary DID (VTI-CTX-043)"
        )));
    }
    Ok(())
}

/// [`set_primary_if_unset`] for a key-role creation claimed under a service's
/// grant, safe to repeat: a resend or the reconciler may finish what a stopped
/// apply began. A context given another DID meanwhile keeps it; the identity
/// stays, and is not its primary DID.
pub async fn settle_service_primary(
    contexts_ks: &vti_common::store::KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    entry_id: &str,
    context_id: &str,
    did: &str,
    channel: &str,
) -> Result<(), AppError> {
    let current = crate::contexts::get_context(contexts_ks, context_id)
        .await?
        .map(|ctx| ctx.did);
    match current {
        Some(None) => {
            set_primary_if_unset(
                contexts_ks,
                audit_sink,
                actor,
                entry_id,
                context_id,
                did,
                crate::clock::now(),
                channel,
            )
            .await
        }
        Some(Some(current)) if current == did => Ok(()),
        _ => {
            tracing::warn!(
                context_id,
                did,
                "created under context-did-create, but its context is gone or was given another \
                 primary DID meanwhile: not set as its primary DID"
            );
            vta_audit::record_with_detail_best_effort(
                audit_sink,
                PRIMARY_DID_SET_ACTION,
                actor,
                Some(context_id),
                "skipped",
                Some(channel),
                Some(context_id),
                Some(&format!(
                    "entry={entry_id} did={did}: the context is gone or has another primary DID"
                )),
            )
            .await;
            Ok(())
        }
    }
}

/// VTI-CTX-028: may `auth` make the DID a create mints (`method`: a
/// `did:webvh`, `did:scid` or `did:webs`) `context_id`'s primary DID?
///
/// Setting or replacing a context's primary DID is an act of administrative
/// authority. The one exception VTI-CTX-028 makes — the entry that created the
/// context under `context-create`, naming a `did:key` of a signing key the
/// context holds, while the context has none — never applies to a create here,
/// because none of these methods is a `did:key`; that path is
/// `vta/contexts/update-did` (`operations::contexts::provision_context_did`).
/// So the answer is the administrator role, the same authority `update-did`
/// requires, within the act scope the caller's context check already proved.
///
/// Without this, a create's `setPrimary` (true unless sent false, for
/// `did:webvh`) let any `key-mint` holder — an initiator — repoint the primary
/// DID of every context it reaches, including one it did not create and one
/// whose primary DID was already set.
///
/// A refusal is audited and logged as a security alert: an honest client of a
/// non-administrator sends `setPrimary: false`.
pub async fn require_primary_authority(
    auth: &crate::auth::AuthClaims,
    audit_sink: &vta_audit::SharedAuditSink,
    context_id: &str,
    method: &str,
    channel: &str,
) -> Result<(), AppError> {
    if auth.require_admin().is_ok() {
        return Ok(());
    }
    let reason = format!(
        "setting the primary DID of context `{context_id}` is an act of administrative \
         authority (VTI-CTX-028); a {method} create by a non-administrator must send \
         setPrimary false"
    );
    tracing::error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        role = %auth.role,
        context_id,
        method,
        channel,
        "primary DID change refused: caller is not an administrator",
    );
    vta_audit::record_with_detail_best_effort(
        audit_sink,
        PRIMARY_DID_DENIED_ACTION,
        &auth.did,
        Some(context_id),
        "denied",
        Some(channel),
        Some(context_id),
        Some(&reason),
    )
    .await;
    Err(AppError::Forbidden(format!(
        "{reason}. Create the DID with setPrimary false (pnm: `--no-primary`), and ask an \
         administrator of `{context_id}` to set it as the context's DID: \
         `pnm contexts update-did {context_id} <DID>`"
    )))
}
