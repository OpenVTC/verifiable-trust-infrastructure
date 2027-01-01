//! Key custody gates for the operations layer.
//!
//! **The rules live in [`vta_keys::custody`]. Read its module documentation
//! first.** This module applies them where the VTA has what the pure checks
//! lack: the caller's claims, the context store, and the audit sink. Every
//! refusal here is:
//!
//! - **audited** (VTI-AUD-003: refusals as well as successes), as
//!   `key.custody_violation` or `authority.instance_required`, with the reason
//!   in `detail`;
//! - **logged at `error!` with `security_alert = true`**, so a pipeline can
//!   route it without matching on message text. A refusal here is never a
//!   routine mistake: an honest client does not choose a foreign derivation
//!   path, and the CLI never sends a scoped admin to a seed operation.
//!
//! Any operation that loads the seed, derives a key or chooses a path on a
//! network caller's behalf goes through one of these functions. The
//! `key_custody_census` test pins the raw call sites that do not.

use tracing::error;

use vti_common::store::KeyspaceHandle;

use crate::audit;
use crate::auth::AuthClaims;
use crate::contexts::{get_context, list_contexts, list_contexts_strict};
use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::keys::custody::{self, CustodyViolation, RecordKey};
use crate::keys::seed_store::SeedStore;
use vta_sdk::context_policy::ContextPolicy;
use vta_sdk::keys::KeyOrigin;

/// Audit action for a refused derivation or path.
pub const CUSTODY_VIOLATION_ACTION: &str = "key.custody_violation";
/// Audit action for a caller refused an instance-wide operation.
pub const INSTANCE_AUTHORITY_ACTION: &str = "authority.instance_required";

/// Require unrestricted act authority (a super-admin, VTI-ACL-022) for an
/// instance-wide operation, auditing a refusal.
///
/// Use this in the **operation**, not only at a transport. The operation is
/// what every transport (REST, Trust Task, DIDComm) shares. A gate that lives
/// only on routes is how `keys/seeds` stayed open on DIDComm, and how a
/// transport-level refusal went unaudited.
///
/// `action` is the operation's own audit action (e.g. `seed.rotate`); it is
/// recorded as the refused resource so the audit row says what was attempted.
pub async fn require_instance_authority(
    auth: &AuthClaims,
    action: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    if auth.is_super_admin() {
        return Ok(());
    }
    error!(
        audit = true,
        security_alert = true,
        did = %auth.did,
        role = %auth.role,
        action,
        channel,
        "instance-wide operation refused: caller is not a super-admin",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        INSTANCE_AUTHORITY_ACTION,
        &auth.did,
        Some(action),
        "denied",
        Some(channel),
        None,
        Some("requires unrestricted act authority (super-admin)"),
    )
    .await;
    Err(AppError::Forbidden(format!(
        "`{action}` is an instance-wide operation and requires a super-admin \
         (an admin ACL entry with unrestricted context scope). A context-scoped \
         admin cannot perform it"
    )))
}

/// Derive the key a stored record names, through the custody check (rule 6).
///
/// The **only** way network-reachable code should obtain derived key material
/// for a [`KeyRecord`]. The caller must already have authorized `actor` for
/// the record (its context, or super-admin for a context-less record). This
/// adds the check that the record's path really belongs to that context, so a
/// record carrying a foreign path cannot be used or exported. `actor` is used
/// only for the audit row of a refusal.
#[allow(clippy::too_many_arguments)]
pub async fn derive_record_key(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    record: &KeyRecord,
    channel: &str,
) -> Result<RecordKey, AppError> {
    let base = match record.context_id.as_deref() {
        Some(ctx) => get_context(contexts_ks, ctx).await?.map(|c| c.base_path),
        None => None,
    };
    derive_with_base(
        keys_ks, seed_store, audit_sink, actor, record, base, channel,
    )
    .await
}

/// One key's context as key custody reads it for a signature: the effective
/// policy of the whole context chain and the context's own custody base path,
/// from a single walk of the chain.
///
/// Only [`load_sign_context`] constructs one (the fields are private), so the
/// base path [`derive_record_key_in`] checks a derivation against always comes
/// from key custody's own read, made in the same request. A caller cannot hand
/// in a cached, stale or foreign context record. That is what lets the signing
/// path read the context once, for its policy and for custody, without
/// widening what key custody trusts.
#[derive(Debug)]
pub struct CustodyContext {
    context_id: String,
    base_path: Option<String>,
    policy: ContextPolicy,
}

impl CustodyContext {
    /// The effective policy of the context chain (root to leaf, narrowed).
    pub fn policy(&self) -> &ContextPolicy {
        &self.policy
    }

    /// The context this was read for.
    pub fn context_id(&self) -> &str {
        &self.context_id
    }
}

/// Read `context_id` for a signature: its effective [`ContextPolicy`] and its
/// custody base path, in one walk of the context chain.
pub async fn load_sign_context(
    contexts_ks: &KeyspaceHandle,
    context_id: &str,
) -> Result<CustodyContext, AppError> {
    let (policy, record) =
        crate::contexts::effective_context_policy_and_record(contexts_ks, context_id).await?;
    Ok(CustodyContext {
        context_id: context_id.to_string(),
        base_path: record.map(|r| r.base_path),
        policy,
    })
}

/// [`derive_record_key`] for the signing path, which may already have read the
/// record's context with [`load_sign_context`].
///
/// `context` supplies the base path only when it was read for the record's own
/// context. Anything else (`None`, a context-less record, or a context read for
/// another key) falls back to [`derive_record_key`]'s own read, so a
/// mismatched `CustodyContext` can cost a read but never supply a base path.
#[allow(clippy::too_many_arguments)]
pub async fn derive_record_key_in(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    record: &KeyRecord,
    context: Option<&CustodyContext>,
    channel: &str,
) -> Result<RecordKey, AppError> {
    let Some(context) =
        context.filter(|c| record.context_id.as_deref() == Some(c.context_id.as_str()))
    else {
        return derive_record_key(
            contexts_ks,
            keys_ks,
            seed_store,
            audit_sink,
            actor,
            record,
            channel,
        )
        .await;
    };
    let base = context.base_path.clone();
    derive_with_base(
        keys_ks, seed_store, audit_sink, actor, record, base, channel,
    )
    .await
}

/// Rule 6 against a base path key custody itself read.
async fn derive_with_base(
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    record: &KeyRecord,
    base: Option<String>,
    channel: &str,
) -> Result<RecordKey, AppError> {
    let authorized = match custody::authorize_record_derivation(record, base.as_deref()) {
        Ok(a) => a,
        Err(v) => {
            report(
                audit_sink,
                actor,
                &v,
                Some(&record.key_id),
                record.context_id.as_deref(),
                channel,
            )
            .await;
            return Err(v.into());
        }
    };
    authorized.load(keys_ks, seed_store).await
}

/// The 32-byte seed of a hidden-vetting (PCS) member key at `path`, in
/// `context_id` (`vta/pcs/*`). The context's base is read here, from the
/// context store, and the path is held to it (rules 3 and 6); a refusal is
/// audited and logged like every other custody violation. A context that no
/// longer exists is refused the same way: a PCS key outlives nothing it was
/// derived for.
#[allow(clippy::too_many_arguments)]
pub async fn derive_pcs_member_seed(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    context_id: &str,
    path: &str,
    seed_id: Option<u32>,
    channel: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, AppError> {
    let base = get_context(contexts_ks, context_id)
        .await?
        .map(|c| c.base_path)
        .unwrap_or_default();
    let authorized = match custody::authorize_pcs_derivation(path, context_id, &base, seed_id) {
        Ok(a) => a,
        Err(v) => {
            report(audit_sink, actor, &v, None, Some(context_id), channel).await;
            return Err(v.into());
        }
    };
    authorized.seed(keys_ks, seed_store).await
}

/// Audit action for a search over a context's PCS member keys.
pub const PCS_KEY_SEARCH_ACTION: &str = "key.pcs_search";

/// Search the PCS member keys `context_id` can derive — every path its counter
/// has handed out, under every seed generation still held, less `skip` — for
/// the one whose seed `matches` accepts (`vta/pcs/vetter/recover`). Bounded by
/// [`vta_keys::custody::PCS_SEARCH_MAX_DERIVATIONS`].
///
/// The bulk counterpart of [`derive_pcs_member_seed`]: the context's base is
/// read here, the search is held to it by [`custody::authorize_pcs_search`],
/// and a refusal is audited and logged as a custody violation. A search that
/// runs is audited once, with how many keys it derived and whether one
/// matched — never a path, a seed or an identifier.
#[allow(clippy::too_many_arguments)]
pub async fn search_pcs_member_keys<F>(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    context_id: &str,
    skip: &std::collections::HashSet<String>,
    matches: F,
    channel: &str,
) -> Result<custody::PcsSearchOutcome, AppError>
where
    F: Fn(&[u8; 32]) -> bool + Send + 'static,
{
    let base = get_context(contexts_ks, context_id)
        .await?
        .map(|c| c.base_path)
        .unwrap_or_default();
    // The base's own counter, then that of each branch a restore drew.
    let counted = if base.is_empty() {
        Vec::new()
    } else {
        crate::keys::paths::counted_bases(keys_ks, &base).await?
    };
    let count = counted.first().map_or(0, |b| b.next);
    let authorized = match custody::authorize_pcs_search(context_id, &base, count) {
        Ok(a) => counted
            .iter()
            .filter_map(|b| b.branch.map(|branch| (branch, b.next)))
            .fold(a, |a, (branch, next)| a.and_branch(branch, next)),
        Err(v) => {
            report(audit_sink, actor, &v, None, Some(context_id), channel).await;
            return Err(v.into());
        }
    };
    let outcome = authorized.find(keys_ks, seed_store, skip, matches).await?;
    let (result, detail) = match &outcome {
        custody::PcsSearchOutcome::Found { .. } => ("success", "a key matched".to_string()),
        custody::PcsSearchOutcome::NotFound { derived } => {
            ("failure", format!("{derived} keys derived, none matched"))
        }
        custody::PcsSearchOutcome::TooMany { candidates } => (
            "failure",
            format!(
                "{candidates} candidate keys exceed the bound of {}; none derived",
                custody::PCS_SEARCH_MAX_DERIVATIONS
            ),
        ),
    };
    audit::record_with_detail_best_effort(
        audit_sink,
        PCS_KEY_SEARCH_ACTION,
        actor,
        None,
        result,
        Some(channel),
        Some(context_id),
        Some(&detail),
    )
    .await;
    Ok(outcome)
}

/// Rule 7: require that `key_id`, referenced from a resource in
/// `scope_context`, is a key in that context's subtree. Audits a refusal.
///
/// Call this **before** loading a key under `InternalAuthority` whenever the key
/// id came from data a caller wrote (a vault entry's `signingKeyId`). A
/// missing key is `NotFound`, not a violation. Nothing was attempted against
/// a key that does not exist.
pub async fn require_referenced_key_in_scope(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    scope_context: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: &str,
) -> Result<(), AppError> {
    let record: KeyRecord = keys_ks
        .get(crate::keys::store_key(key_id))
        .await?
        .ok_or_else(|| AppError::NotFound(format!("key {key_id} not found")))?;
    if let Err(v) = custody::check_key_in_scope(&record, scope_context) {
        report(
            audit_sink,
            actor,
            &v,
            Some(key_id),
            Some(scope_context),
            channel,
        )
        .await;
        return Err(v.into());
    }
    Ok(())
}

/// Rule 8: require that `record` is `context_id`'s own key, by its record and
/// by the owner of its derivation path among the contexts that exist now, read
/// whole. Audits a refusal.
///
/// Call this **after** the caller's scope check on the key, so a caller learns
/// it only of a key it could already reach, and before recording an existing key
/// again in `context_id` (a new DID's verification method named by
/// `signingKeyId` / `kaKeyId`), so no record in one context carries a key from
/// another's hierarchy.
pub async fn require_key_of_context(
    contexts_ks: &KeyspaceHandle,
    record: &KeyRecord,
    context_id: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: &str,
) -> Result<(), AppError> {
    let contexts = list_contexts_strict(contexts_ks).await?;
    let pairs = contexts
        .iter()
        .map(|c| (c.id.as_str(), c.base_path.as_str()));
    if let Err(v) = custody::check_key_of_context(record, context_id, pairs) {
        report(
            audit_sink,
            actor,
            &v,
            Some(&record.key_id),
            Some(context_id),
            channel,
        )
        .await;
        return Err(v.into());
    }
    Ok(())
}

/// Authorize a caller-chosen derivation path for a new key record (rules 3–5).
///
/// Only a super-admin may choose a path at all. Everyone else is allocated one
/// under the context's base. The chosen path must then belong to the context
/// the record will carry (or to none, for a context-less record) and must not
/// lie in the sign-only delegated subtree.
pub async fn authorize_explicit_key_path(
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    path: &str,
    context_id: Option<&str>,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    if !auth.is_super_admin() {
        let v = CustodyViolation::ForeignPath {
            path: path.to_string(),
            requested_context: context_id.map(str::to_string),
            owning_context: None,
        };
        report(audit_sink, &auth.did, &v, None, context_id, channel).await;
        return Err(AppError::Forbidden(format!(
            "only a super-admin may choose a derivation path (`{path}`); omit \
             `derivationPath` and the VTA allocates one under the context's base"
        )));
    }
    let contexts = list_contexts(contexts_ks).await?;
    let pairs = contexts
        .iter()
        .map(|c| (c.id.as_str(), c.base_path.as_str()));
    if let Err(v) = custody::check_explicit_key_path(path, context_id, pairs) {
        report(audit_sink, &auth.did, &v, None, context_id, channel).await;
        return Err(v.into());
    }
    Ok(())
}

/// Refuse a caller-chosen path below a context's base that is not below the
/// branch in force, once a restore drew one (`vti_common::store::branch`).
///
/// What lies at such a path may have been handed out after the backup was
/// taken, and nothing here remembers it: a key made there could be one that a
/// service or another role already holds. That goes for a key of no context too,
/// where the path lies in the tree of the contexts: which contexts were made
/// after the backup is not known. A path a record here has is known,
/// and is judged by [`refuse_retired_path`].
pub async fn refuse_path_before_restore(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    path: &str,
    context_id: Option<&str>,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    let context = match context_id {
        Some(id) => get_context(contexts_ks, id).await?,
        None => None,
    };
    let of_context = context.is_some();
    let base = context.map_or(crate::contexts::CONTEXT_KEY_BASE.to_string(), |c| {
        c.base_path
    });
    let in_force = crate::keys::paths::base_in_force(keys_ks, &base).await?;
    // `webvh_keys::lies_in_base`, which a build without `webvh` lacks.
    let within = |base: &str| match (custody::parse_path(base), custody::parse_path(path)) {
        (Ok(base), Ok(path)) => custody::is_strictly_within(&base, &path),
        _ => false,
    };
    let known_new = if of_context {
        within(&in_force)
    } else {
        !within(&base)
    };
    if in_force == base || known_new {
        return Ok(());
    }
    // Compared parsed: the parser reads `05'` as `5'`.
    let chosen = custody::parse_path(path)?;
    // Of the seed in use: at the same path another seed makes another key.
    let active = crate::keys::seeds::get_active_seed_id(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("active seed id: {e}")))?;
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        if serde_json::from_slice::<KeyRecord>(&value).is_ok_and(|r| {
            r.seed_id.is_none_or(|id| id == active)
                && custody::parse_path(&r.derivation_path).is_ok_and(|p| p == chosen)
        }) {
            return Ok(());
        }
    }
    let reason = format!(
        "this VTA was restored from a backup, and the key at `{path}` may have been made and \
         given to a service before that; no new key is made there"
    );
    error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        context_id = context_id.unwrap_or("-"),
        channel,
        reason = %reason,
        "key custody violation refused",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        CUSTODY_VIOLATION_ACTION,
        &auth.did,
        None,
        "denied",
        Some(channel),
        context_id,
        Some(&reason),
    )
    .await;
    Err(AppError::Conflict(format!(
        "{reason}. Omit `derivationPath` and the VTA allocates a fresh one"
    )))
}

/// Authorize a delegated-identity signature (`keys/derive-and-sign*`): a
/// super-admin, at a path inside [`custody::DELEGATED_IDENTITY_ROOT`].
///
/// Super-admin because the caller chooses the identity it signs as. The
/// subtree, because the delegated-identity oracle must never sign as a key a
/// record exists for, including the VTA's own. A super-admin with a stolen
/// token would otherwise gain a signature as the VTA's `did:webvh` update key
/// with no export, backup or audit trail.
pub async fn authorize_delegated_identity_path(
    auth: &AuthClaims,
    path: &str,
    action: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    require_instance_authority(auth, action, audit_sink, channel).await?;
    if let Err(v) = custody::check_delegated_identity_path(path) {
        report(audit_sink, &auth.did, &v, None, None, channel).await;
        return Err(v.into());
    }
    Ok(())
}

/// Authorize and derive a delegated identity's Ed25519 signing key (seed form).
///
/// The one door for `keys/derive-and-sign*`: [`authorize_delegated_identity_path`]
/// then a derivation at exactly that path. The seed and root are dropped
/// before this returns. Only the key at `path` leaves this function.
#[allow(clippy::too_many_arguments)]
pub async fn derive_delegated_identity(
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    auth: &AuthClaims,
    path: &str,
    action: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, AppError> {
    authorize_delegated_identity_path(auth, path, action, audit_sink, channel).await?;
    let parsed = custody::parse_path(path)?;
    let seed = crate::keys::seeds::load_seed_bytes(keys_ks, seed_store, None)
        .await
        .map_err(|e| AppError::Internal(format!("{e}")))?;
    let root = vti_common::slip10::ExtendedSigningKey::from_seed(&seed).map_err(|e| {
        crate::error::key_derivation_error(format!("failed to create BIP-32 root key: {e}"))
    })?;
    let node = root
        .derive(&parsed)
        .map_err(|e| crate::error::key_derivation_error(format!("derivation failed: {e}")))?;
    Ok(zeroize::Zeroizing::new(*node.signing_key.as_bytes()))
}

/// What [`scan_key_custody`] found.
#[derive(Debug, Default)]
pub struct CustodyScanReport {
    /// Derived records inspected.
    pub checked: usize,
    /// `(key_id, reason)` for each record whose path its context does not own.
    pub violations: Vec<(String, String)>,
}

/// Inspect every derived key record against rule 3 and report violations.
///
/// Runs at boot. It **does not** change or revoke anything, because a record
/// here may be a key someone depends on and deleting it is not this scan's
/// call. It makes the record visible (audit row plus `security_alert`) so an
/// operator can decide. The use-time check in [`derive_record_key`] already
/// makes such a record unusable for any key its context does not own.
///
/// This is also how a VTA finds out it was exploited before the fix: a record
/// created through the old unchecked `keys/create` path shows up here.
pub async fn scan_key_custody(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
) -> Result<CustodyScanReport, AppError> {
    let contexts = list_contexts(contexts_ks).await?;
    let pairs: Vec<(&str, &str)> = contexts
        .iter()
        .map(|c| (c.id.as_str(), c.base_path.as_str()))
        .collect();

    let mut report_out = CustodyScanReport::default();
    for (_, raw) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&raw) else {
            continue;
        };
        if record.origin != KeyOrigin::Derived {
            continue;
        }
        report_out.checked += 1;
        let violation = match custody::parse_path(&record.derivation_path) {
            Err(v) => Some(v),
            Ok(path) => {
                let owner = custody::owning_context(&path, pairs.iter().copied());
                // A context-less record inside a context's subtree is a second
                // handle on that context's key, outside its policy and audit.
                (owner != record.context_id.as_deref()).then(|| CustodyViolation::ForeignPath {
                    path: record.derivation_path.clone(),
                    requested_context: record.context_id.clone(),
                    owning_context: owner.map(str::to_string),
                })
            }
        };
        if let Some(v) = violation {
            report(
                audit_sink,
                "internal:key-custody-scan",
                &v,
                Some(&record.key_id),
                record.context_id.as_deref(),
                "boot",
            )
            .await;
            report_out
                .violations
                .push((record.key_id.clone(), v.to_string()));
        }
    }
    Ok(report_out)
}

async fn report(
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    violation: &CustodyViolation,
    key_id: Option<&str>,
    context_id: Option<&str>,
    channel: &str,
) {
    let reason = violation.to_string();
    error!(
        audit = true,
        security_alert = true,
        actor,
        key_id = key_id.unwrap_or("-"),
        context_id = context_id.unwrap_or("-"),
        channel,
        reason = %reason,
        "key custody violation refused",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        CUSTODY_VIOLATION_ACTION,
        actor,
        key_id,
        "denied",
        Some(channel),
        context_id,
        Some(&reason),
    )
    .await;
}

/// Delete the record of `key_id`. What it says of the key, its names and the
/// context it was in is kept first ([`vta_support::ties`]): the same key may
/// still be kept under another record.
pub async fn delete_key_record(keys_ks: &KeyspaceHandle, key_id: &str) -> Result<(), AppError> {
    let store_key = crate::keys::store_key(key_id);
    if let Some(raw) = keys_ks.get_raw(store_key.clone()).await? {
        match serde_json::from_slice(&raw) {
            Ok(record) => vta_support::ties::keep_key(keys_ks, &record).await?,
            Err(e) => tracing::error!(
                security_alert = true,
                key_id,
                error = %e,
                "a key record that cannot be read is deleted, and nothing is kept of it"
            ),
        }
    }
    keys_ks.remove(store_key).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use chrono::Utc;
    use vta_sdk::keys::{KeyStatus, KeyType};
    use vta_sdk::protocols::audit_management::list::AuditLogEntry;
    use vti_common::acl::Role;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    use crate::contexts::{ContextRecord, store_context};

    const VTA_KEY: &str = "did:webvh:vta.example#key-0";

    struct H {
        _dir: tempfile::TempDir,
        keys_ks: KeyspaceHandle,
        imported_ks: KeyspaceHandle,
        contexts_ks: KeyspaceHandle,
        audit_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        seed_store: Arc<dyn SeedStore>,
    }

    fn record(key_id: &str, ctx: Option<&str>, path: &str) -> KeyRecord {
        KeyRecord {
            key_id: key_id.into(),
            derivation_path: path.into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: String::new(),
            label: None,
            context_id: ctx.map(str::to_string),
            exportable: None,
            seed_id: None,
            origin: KeyOrigin::Derived,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    async fn harness() -> H {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        for (id, base, index) in [("vta", "m/26'/2'/0'", 0), ("tenant-a", "m/26'/2'/1'", 1)] {
            store_context(
                &contexts_ks,
                &ContextRecord {
                    id: id.into(),
                    name: id.into(),
                    did: None,
                    description: None,
                    parent: None,
                    base_path: base.into(),
                    index,
                    created_at: Utc::now(),
                    updated_at: Utc::now(),
                    context_policy: None,
                },
            )
            .await
            .unwrap();
        }
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        // The VTA's own key: context-less, outside every context's base.
        let vta_key = record(VTA_KEY, None, "m/26'/0'/0'/0'");
        keys_ks
            .insert(crate::keys::store_key(VTA_KEY), &vta_key)
            .await
            .unwrap();
        let audit_ks = store.keyspace(crate::keyspaces::AUDIT).unwrap();
        H {
            keys_ks,
            imported_ks: store.keyspace(crate::keyspaces::IMPORTED_SECRETS).unwrap(),
            contexts_ks,
            audit: vta_audit::shared_keyspace_sink(audit_ks.clone()),
            audit_ks,
            seed_store: Arc::new(crate::test_support::TestSeedStore(vec![7u8; 64])),
            _dir: dir,
        }
    }

    fn claims(contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: if contexts.is_empty() {
                "did:key:z6MkSuper".into()
            } else {
                "did:key:z6MkTenant".into()
            },
            role: Role::Admin,
            allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
            session_id: "internal:test".into(),
            amr: vec!["internal".into()],
            ..Default::default()
        }
    }

    async fn denied_rows(h: &H, action: &str) -> Vec<AuditLogEntry> {
        h.audit_ks
            .prefix_iter_raw("log:")
            .await
            .unwrap()
            .iter()
            .filter_map(|(_, v)| serde_json::from_slice::<AuditLogEntry>(v).ok())
            .filter(|r| r.action == action && r.outcome == "denied")
            .collect()
    }

    #[tokio::test]
    async fn instance_authority_refuses_and_audits_a_scoped_admin() {
        let h = harness().await;
        assert!(
            require_instance_authority(&claims(&[]), "seed.rotate", &h.audit, "t")
                .await
                .is_ok()
        );
        let err = require_instance_authority(&claims(&["tenant-a"]), "seed.rotate", &h.audit, "t")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        let denied = denied_rows(&h, INSTANCE_AUTHORITY_ACTION).await;
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].resource.as_deref(), Some("seed.rotate"));
    }

    /// VTI-KEY-032 at creation: only a super-admin chooses a path, and only
    /// one its context owns.
    #[tokio::test]
    async fn explicit_paths_are_super_admin_only_and_must_be_owned() {
        let h = harness().await;
        let (tenant, sup) = (claims(&["tenant-a"]), claims(&[]));
        let check = async |auth: &AuthClaims, path: &str, ctx: Option<&str>| {
            authorize_explicit_key_path(&h.contexts_ks, auth, path, ctx, &h.audit, "t").await
        };
        // A tenant may not choose a path at all, not even one in its own context.
        assert!(
            check(&tenant, "m/26'/2'/1'/9'", Some("tenant-a"))
                .await
                .is_err()
        );
        // The FTL-29904 exploit: the VTA's own path, recorded under tenant-a.
        assert!(
            check(&tenant, "m/26'/0'/0'/0'", Some("tenant-a"))
                .await
                .is_err()
        );
        // A super-admin may, inside the context that owns the path...
        assert!(
            check(&sup, "m/26'/2'/1'/9'", Some("tenant-a"))
                .await
                .is_ok()
        );
        // ...but may not mislabel another context's path...
        assert!(
            check(&sup, "m/26'/2'/0'/0'", Some("tenant-a"))
                .await
                .is_err()
        );
        // ...nor create a record in the sign-only delegated subtree.
        assert!(check(&sup, "m/26'/9'/0'", None).await.is_err());
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 4);
    }

    #[tokio::test]
    async fn delegated_signing_is_super_admin_only_and_confined() {
        let h = harness().await;
        let (tenant, sup) = (claims(&["tenant-a"]), claims(&[]));
        let derive = async |auth: &AuthClaims, path: &str| {
            derive_delegated_identity(
                &h.keys_ks,
                &*h.seed_store,
                auth,
                path,
                "keys.derive-and-sign",
                &h.audit,
                "t",
            )
            .await
        };
        assert!(derive(&sup, "m/26'/9'/0'").await.is_ok());
        // A tenant cannot sign as a fleet identity...
        assert!(matches!(
            derive(&tenant, "m/26'/9'/0'").await,
            Err(AppError::Forbidden(_))
        ));
        // ...and nobody signs through this oracle as a key a record exists for.
        for path in ["m/26'/0'/0'/0'", "m/26'/2'/1'/0'"] {
            assert!(
                matches!(derive(&sup, path).await, Err(AppError::Forbidden(_))),
                "{path}"
            );
        }
    }

    /// Rule 6: a record planted under tenant-a carrying the VTA's path is
    /// refused at derivation, whoever asks, and the refusal is audited.
    #[tokio::test]
    async fn a_planted_record_is_refused_at_use() {
        let h = harness().await;
        let derive = async |r: &KeyRecord| {
            derive_record_key(
                &h.contexts_ks,
                &h.keys_ks,
                &*h.seed_store,
                &h.audit,
                "did:key:z6MkTenant",
                r,
                "t",
            )
            .await
        };
        let planted = record("innocuous", Some("tenant-a"), "m/26'/0'/0'/0'");
        let err = derive(&planted).await.unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 1);

        let honest = record("fine", Some("tenant-a"), "m/26'/2'/1'/3'");
        assert!(derive(&honest).await.is_ok());
    }

    /// The signing path reads a key's context once, through
    /// [`load_sign_context`], and the base path rule 6 checks comes from that
    /// read and from nowhere else. A [`CustodyContext`] read for one context
    /// cannot vouch for a record in another: the record's own context is read
    /// instead, so a foreign path is still refused (and audited).
    #[tokio::test]
    async fn the_sign_contexts_base_comes_from_custodys_own_read() {
        let h = harness().await;
        let derive_in = async |r: &KeyRecord, c: &CustodyContext| {
            derive_record_key_in(
                &h.contexts_ks,
                &h.keys_ks,
                &*h.seed_store,
                &h.audit,
                "did:key:z6MkTenant",
                r,
                Some(c),
                "t",
            )
            .await
        };

        let tenant = load_sign_context(&h.contexts_ks, "tenant-a").await.unwrap();
        assert_eq!(tenant.context_id(), "tenant-a");
        let honest = record("fine", Some("tenant-a"), "m/26'/2'/1'/3'");
        assert!(derive_in(&honest, &tenant).await.is_ok());

        // In tenant-a, but under the `vta` context's base.
        let planted = record("innocuous", Some("tenant-a"), "m/26'/2'/0'/1'");
        let err = derive_in(&planted, &tenant).await.unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");

        // A context read for `vta` would accept that path, but it was not read
        // for the record's context, so tenant-a's base decides and refuses.
        let vta = load_sign_context(&h.contexts_ks, "vta").await.unwrap();
        let err = derive_in(&planted, &vta).await.unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 2);
    }

    /// Rule 7, end to end through the vault loader: a vault entry in tenant-a
    /// naming the VTA's own key is refused before the key is loaded.
    #[tokio::test]
    async fn a_vault_entry_cannot_sign_with_the_vtas_key() {
        let h = harness().await;
        let Err(err) = crate::operations::vault::load_signing_secret_by_id(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &*h.seed_store,
            &h.audit,
            VTA_KEY,
            "tenant-a",
        )
        .await
        else {
            panic!("a vault entry naming the VTA's key must be refused");
        };
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 1);
    }

    #[tokio::test]
    async fn the_boot_scan_reports_only_foreign_records() {
        let h = harness().await;
        for r in [
            record("honest", Some("tenant-a"), "m/26'/2'/1'/0'"),
            record("planted", Some("tenant-a"), "m/26'/0'/0'/5'"),
            record("shadow", None, "m/26'/2'/1'/1'"),
        ] {
            h.keys_ks
                .insert(crate::keys::store_key(&r.key_id), &r)
                .await
                .unwrap();
        }
        let report = scan_key_custody(&h.keys_ks, &h.contexts_ks, &h.audit)
            .await
            .unwrap();
        let mut flagged: Vec<_> = report.violations.iter().map(|(k, _)| k.as_str()).collect();
        flagged.sort();
        assert_eq!(flagged, ["planted", "shadow"]);
        // Three inserted here, plus the VTA's own key from the harness.
        assert_eq!(report.checked, 4);
    }
}
