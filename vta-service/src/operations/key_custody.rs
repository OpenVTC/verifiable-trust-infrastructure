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
use crate::contexts::{get_context, list_contexts};
use crate::error::AppError;
use crate::keys::KeyRecord;
use crate::keys::custody::{self, CustodyViolation, RecordKey};
use crate::keys::engine::KeyEngine;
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
    engine: &KeyEngine,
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
        keys_ks,
        engine,
        audit_sink,
        actor,
        record,
        base,
        channel,
        InForce::Strict,
    )
    .await
}

/// [`derive_record_key`] for the one door that may take a planned rotation's
/// `staged` successor: delivering it to the identity's holder of record under
/// `vta/contexts/secrets/2.0` (CONVENTIONS §10.2, §22.3: the holder holds the
/// successor before the switch, so a holder restarting before it fetches it
/// again, as `state: staged`). Every other condition of [`derive_record_key`]
/// holds, and a key in any other scheduled state — `retiring`, `retired` — is
/// refused as there. Crate-private: reached only through
/// `keys::release_under_context_secrets_release`, after the release decision
/// established that the requester is the holder of record.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn derive_staged_record_key_for_holder(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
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
        keys_ks,
        engine,
        audit_sink,
        actor,
        record,
        base,
        channel,
        InForce::StagedSuccessorToHolder,
    )
    .await
}

/// [`derive_record_key`] for the one door that may take a `messaging` key in
/// its **decryption hold** (VTI-KEY-236; CONVENTIONS §8): delivering it to a
/// holder of record of its identity under `vta/contexts/secrets/2.0`, as
/// `state: retiring`, for decryption only. Admitted is a `messaging` key that
/// is either a planned rotation's predecessor past its switch whose removal
/// is not yet published, or a key a published entry removed whose recorded
/// hold ([`crate::operations::dids::role_keys::DecryptionHold`]) still stands
/// for the same material. Every other condition of [`derive_record_key`]
/// holds; a revoked key, a key past its hold, a signing key, and a key a
/// change being published removes are refused as there. Crate-private:
/// reached only through `keys::release_under_context_secrets_release`, after
/// the release decision established that the requester is a holder of record
/// the hold names.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn derive_held_record_key_for_holder(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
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
        keys_ks,
        engine,
        audit_sink,
        actor,
        record,
        base,
        channel,
        InForce::DecryptionHoldToHolder,
    )
    .await
}

/// Which keys a derivation takes as in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InForce {
    /// Every rule of [`require_key_in_force`].
    Strict,
    /// As `Strict`, except that a planned rotation's successor before its
    /// switch (`staged`) is admitted: only for delivery to the identity's
    /// holder of record (see [`derive_staged_record_key_for_holder`]).
    StagedSuccessorToHolder,
    /// As `Strict`, except that a `messaging` key in its decryption hold is
    /// admitted (see [`in_decryption_hold`]): only for delivery to a holder of
    /// record the hold names, as `retiring`, for decryption only
    /// (VTI-KEY-236; see [`derive_held_record_key_for_holder`]). The one
    /// exception to "a retired or revoked key is refused for every use".
    DecryptionHoldToHolder,
}

/// Whether `record` is a `messaging` key standing in its **decryption hold**
/// at `now` (VTI-KEY-236; CONVENTIONS §8 "The hold"):
///
/// - its record is out of force (a published entry removed it) and its
///   recorded hold ([`crate::operations::dids::role_keys::DecryptionHold`])
///   is for this identity and this material and has not reached `holdUntil`;
///   or
/// - its record is active and it is a planned rotation's predecessor past its
///   switch (`retiring`, or past its planned hold while its removal is not
///   published, which §8 "`holdUntil`" item 3 says is still in its hold),
///   with no change removing it being published.
///
/// Never a key with no `messaging` custodian record (a signing key has nothing
/// to decrypt), never one a revocation for compromise took out (no hold row is
/// recorded for it), never one of a retiring room, and never one whose rows
/// cannot be read. Read by [`key_out_of_force_as`] under
/// [`InForce::DecryptionHoldToHolder`] alone.
pub(crate) async fn in_decryption_hold(
    keys_ks: &KeyspaceHandle,
    record: &KeyRecord,
    now: i64,
) -> bool {
    use crate::operations::dids::role_keys;
    let key_id = record.key_id.as_str();
    let Ok(Some(binding)) = role_keys::binding(keys_ks, key_id).await else {
        return false;
    };
    if binding.role != "messaging" {
        return false;
    }
    if crate::operations::room_retirement::key_refusal(keys_ks, key_id)
        .await
        .is_some()
    {
        return false;
    }
    if record.status != vta_sdk::keys::KeyStatus::Active {
        return matches!(
            role_keys::decryption_hold(keys_ks, key_id).await,
            Ok(Some(hold)) if hold.stands_at(now)
                && hold.key_id == key_id
                && hold.did == binding.did
                && hold.public_key == record.public_key
        );
    }
    if !matches!(
        role_keys::retirement_pending(keys_ks, key_id).await,
        Ok(false)
    ) {
        return false;
    }
    matches!(
        role_keys::schedule(keys_ks, key_id).await,
        Ok(Some(s)) if s.did == binding.did
            && s.side == vta_key_roles::rotate::ScheduleSide::Predecessor
            && matches!(
                s.state_at(now),
                vta_key_roles::rotate::ScheduledState::Retiring
                    | vta_key_roles::rotate::ScheduledState::Retired
            )
    )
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
    engine: &KeyEngine,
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
            engine,
            audit_sink,
            actor,
            record,
            channel,
        )
        .await;
    };
    let base = context.base_path.clone();
    derive_with_base(
        keys_ks,
        engine,
        audit_sink,
        actor,
        record,
        base,
        channel,
        InForce::Strict,
    )
    .await
}

/// [`derive_record_key`] for an offline command: the daemon stopped and the
/// operator on the host, so there is no network caller to audit against. The
/// same door (rules 1 and 6, the record's own seed generation), refusing what
/// the service would refuse.
pub async fn derive_record_key_offline(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    record: &KeyRecord,
) -> Result<RecordKey, AppError> {
    let base = match record.context_id.as_deref() {
        Some(ctx) => get_context(contexts_ks, ctx).await?.map(|c| c.base_path),
        None => None,
    };
    let authorized = custody::authorize_record_derivation(record, base.as_deref())?;
    // Offline too, a key out of force is derived for no one — `vta keys
    // secrets <id>` named explicitly included (VTI-KEY-122, VTI-KEY-125). The
    // operator holds the seed, but this door does not print what the rule
    // says cannot be used. No audit sink offline: logged, and refused.
    let out = if record.status != vta_sdk::keys::KeyStatus::Active {
        Some(format!(
            "key `{}` has been retired or revoked and is used for nothing",
            record.key_id
        ))
    } else {
        key_out_of_force(keys_ks, &record.key_id).await
    };
    if let Some(reason) = out {
        error!(
            security_alert = true,
            key_id = %record.key_id,
            reason = %reason,
            "an offline derivation of a key out of force was refused"
        );
        return Err(AppError::Forbidden(format!(
            "{KEY_ROLE_REFUSAL_PREFIX}{reason}"
        )));
    }
    authorized.load(keys_ks, engine).await
}

/// Rule 6 against a base path key custody itself read.
#[allow(clippy::too_many_arguments)]
async fn derive_with_base(
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    record: &KeyRecord,
    base: Option<String>,
    channel: &str,
    in_force: InForce,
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
    // A retired or revoked key, or one a rotation holds out of use, is not
    // derived for anyone (VTI-KEY-122, VTI-KEY-125): every derived key's
    // material passes here, whatever door asked for it. The record in hand is
    // read as well as the stored one, so neither a stale copy nor one not yet
    // stored passes.
    if record.status != vta_sdk::keys::KeyStatus::Active
        && !(in_force == InForce::DecryptionHoldToHolder
            && in_decryption_hold(keys_ks, record, crate::clock::now_secs()).await)
    {
        return Err(AppError::Forbidden(format!(
            "{KEY_ROLE_REFUSAL_PREFIX}key `{}` has been retired or revoked and is used for nothing",
            record.key_id
        )));
    }
    require_key_in_force_as(
        keys_ks,
        audit_sink,
        actor,
        &record.key_id,
        channel,
        in_force,
    )
    .await?;
    authorized.load(keys_ks, engine).await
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
    engine: &KeyEngine,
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
    authorized.seed(keys_ks, engine).await
}

/// The seed of a member's **events** key (`vta/pcs/member/*`, VTI-EVT-212): the
/// same custody as [`derive_pcs_member_seed`] — the path is held to the context's
/// base and a refusal is audited — under the events key's own domain, so it is
/// never the hidden-vetting key, even at the same path.
#[allow(clippy::too_many_arguments)]
pub async fn derive_pcs_events_seed(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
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
    authorized.events_seed(keys_ks, engine).await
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
    engine: &KeyEngine,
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
    let outcome = authorized.find(keys_ks, engine, skip, matches).await?;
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

/// Every context, read whole for a custody owner test (rules 3 and 9).
///
/// Only [`list_custody_contexts`] builds one, through the strict listing that
/// refuses when any context row is unreadable: skipping an unreadable child
/// would hand its paths to its parent, so the owner test would fail open. Read
/// once per request and passed to every owner test in it — a release of many
/// keys lists contexts once.
#[derive(Debug)]
pub struct CustodyContexts(Vec<crate::contexts::ContextRecord>);

impl CustodyContexts {
    /// Each context's id and base, for an owner test run outside this module
    /// (`context_secrets_release`'s VTI-CTX-037 check over the same set).
    pub(crate) fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|c| (c.id.as_str(), c.base_path.as_str()))
    }

    /// The base of the context `id`, when it is in the set.
    #[cfg_attr(not(feature = "webvh"), allow(dead_code))]
    pub(crate) fn base_of(&self, id: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.base_path.as_str())
    }

    /// `true` when every context's base parses. `owning_context` skips a base
    /// it cannot parse, so a caller that must *establish* attribution
    /// (VTI-CTX-033 item 3) checks this first and refuses otherwise.
    #[cfg_attr(not(feature = "webvh"), allow(dead_code))]
    pub(crate) fn every_base_parses(&self) -> bool {
        self.0
            .iter()
            .all(|c| vta_keys::custody::parse_path(&c.base_path).is_ok())
    }
}

/// Read [`CustodyContexts`], refusing (audited, `security_alert`) when any
/// context row cannot be read. The refusal says how many rows, never which.
pub async fn list_custody_contexts(
    contexts_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: &str,
) -> Result<CustodyContexts, AppError> {
    match crate::contexts::list_contexts_strict(contexts_ks).await {
        Ok(contexts) => Ok(CustodyContexts(contexts)),
        Err(e) => {
            let reason = e.to_string();
            error!(
                audit = true,
                security_alert = true,
                actor,
                channel,
                reason = %reason,
                hint = "a context record under the `ctx:` prefix of the contexts keyspace \
                        failed to deserialize; the warning `skipping undeserializable context \
                        row` logged just before names its key. Restore that record from a \
                        backup, or delete the context, then retry",
                "key custody refused: the context set could not be read whole",
            );
            audit::record_with_detail_best_effort(
                audit_sink,
                CUSTODY_VIOLATION_ACTION,
                actor,
                None,
                "denied",
                Some(channel),
                None,
                Some(&reason),
            )
            .await;
            Err(e)
        }
    }
}

/// Rule 9: require that `record` is `context_id`'s own key, by its record and
/// by the owner of its derivation path among `contexts` — the contexts that
/// exist now, read whole ([`list_custody_contexts`]). Audits a refusal.
///
/// Call this **after** the caller's scope check on the key, so a caller learns
/// it only of a key it could already reach, and:
///
/// - before recording an existing key again in `context_id` (a new DID's
///   verification method named by `signingKeyId` / `kaKeyId`), so no record in
///   one context carries a key from another's hierarchy;
/// - before releasing a stored record, with `context_id` = the record's own,
///   so a record whose path another context owns is never exported even where
///   rule 6 (inside the record's base) passes it.
pub async fn require_key_of_context(
    contexts: &CustodyContexts,
    record: &KeyRecord,
    context_id: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: &str,
) -> Result<(), AppError> {
    if let Err(v) = custody::check_key_of_context(record, context_id, contexts.pairs()) {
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
    let within = |base: &str| custody::lies_in_base(base, path).unwrap_or(false);
    let known_new = if of_context {
        within(&in_force)
    } else {
        !within(&base)
    };
    if in_force == base || known_new {
        return Ok(());
    }
    // Of the seed in use: at the same path another seed makes another key.
    let active = crate::keys::seeds::get_active_seed_id(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("active seed id: {e}")))?;
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        if serde_json::from_slice::<KeyRecord>(&value).is_ok_and(|r| {
            r.seed_id.is_none_or(|id| id == active)
                && same_derivation_path(&r.derivation_path, path)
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
    engine: &KeyEngine,
    auth: &AuthClaims,
    path: &str,
    action: &str,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, AppError> {
    authorize_delegated_identity_path(auth, path, action, audit_sink, channel).await?;
    custody::derive_delegated_identity_key(keys_ks, engine, path).await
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

/// The public half of a key minted for a key role (key-roles plan, step 5).
/// Nothing here can be used to sign or decrypt: the private half stays a
/// function of the seed and [`Self::derivation_path`], which only this door
/// chose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedRoleKey {
    /// The context whose base the key was derived under.
    pub context_id: String,
    /// The path the VTA allocated, strictly under that base.
    pub derivation_path: String,
    /// The seed generation it was derived from.
    pub seed_id: u32,
    /// Its `publicKeyMultibase`, multicodec-prefixed (VTI-KEY-012).
    pub public_key_multibase: String,
}

/// Mint a level-2 role key (VTI-KEY-110, VTI-KEY-116; CONVENTIONS §5.1): a
/// `key_type` key derived at a **fresh path the VTA allocates** under
/// `context_id`'s base, returning only its public half.
///
/// The caller names a context and an algorithm, never a path or a key id
/// (FTL-29904): the base is read here, the path comes from the context's
/// counter (so no two keys, of any role or identity, share one — CONVENTIONS
/// §2.1 item 3), and the allocated path is checked against every context's
/// base before anything is derived, so a path that would belong to a child
/// context, or fall in a reserved subtree, is refused and reported.
///
/// The gate is here, in the door, not only in the handler that will call it
/// (FTL-29904; the operation holds the gate, not the transport): `auth` must
/// be able to act in `context_id` (`has_context_access`, through its
/// `ActScope`), or nothing is allocated or derived. A refusal is audited as
/// `key.custody_violation` under the caller's DID and logged with
/// `security_alert = true`.
///
/// An X25519 key is the image of an Ed25519 key derived at its own fresh path
/// for that purpose alone and published nowhere, which VTI-KEY-184 permits and
/// which every existing secret door re-derives the same way.
pub async fn mint_role_key(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    context_id: &str,
    key_type: &crate::keys::KeyType,
) -> Result<MintedRoleKey, AppError> {
    if !auth.has_context_access(context_id) {
        let reason = format!("the caller may not act in context `{context_id}`");
        error!(
            audit = true,
            security_alert = true,
            actor = %auth.did,
            context_id,
            channel = "role-key",
            reason = %reason,
            "role key mint refused: caller has no authority in the context",
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            CUSTODY_VIOLATION_ACTION,
            &auth.did,
            None,
            "denied",
            Some("role-key"),
            Some(context_id),
            Some(&reason),
        )
        .await;
        return Err(AppError::Forbidden(format!(
            "a role key in context `{context_id}` needs authority to act in that context"
        )));
    }
    let contexts = list_contexts(contexts_ks).await?;
    let Some(base) = contexts
        .iter()
        .find(|c| c.id == context_id)
        .map(|c| c.base_path.clone())
    else {
        return Err(AppError::NotFound(format!(
            "context `{context_id}` does not exist"
        )));
    };
    let path = crate::keys::paths::allocate_path(keys_ks, &base).await?;
    let pairs = contexts
        .iter()
        .map(|c| (c.id.as_str(), c.base_path.as_str()));
    if let Err(v) = custody::check_explicit_key_path(&path, Some(context_id), pairs) {
        report(
            audit_sink,
            &auth.did,
            &v,
            None,
            Some(context_id),
            "role-key",
        )
        .await;
        return Err(v.into());
    }
    let seed_id = engine.active_seed_id(keys_ks).await?;
    let public_key_multibase = engine
        .public_key_at(keys_ks, seed_id, &path, key_type)
        .await?;
    Ok(MintedRoleKey {
        context_id: context_id.to_string(),
        derivation_path: path,
        seed_id,
        public_key_multibase,
    })
}

/// Audit action for a pending role key destroyed with its plan (CONVENTIONS
/// §6.1, §12). Distinct from `did.keys.destroy`, which §12 keeps for a
/// *retired* key's private half.
pub const PENDING_KEY_DESTROYED_ACTION: &str = "did.keys.pendingDestroyed";

/// Destroy the pending keys of a plan that lapsed, was superseded or aborted
/// (CONVENTIONS §6.1), before its row is dropped.
///
/// A level-2 key is derived: the plan's row is its only handle, so destroying
/// it is refusing that the key ever gained another. That is checked here —
/// a pending key is refused destruction, and its plan kept, if a custodian
/// record already binds the plan's keys (the plan was applied and must not be
/// reaped; keys only staged for a holder are left to the pass that destroys
/// them, [`only_staged_by`](crate::operations::dids::role_keys::only_staged_by)).
///
/// A key with a custodian record of another plan is not this plan's to destroy
/// either: the entry that publishes a key delivered to a holder has a plan of
/// its own, which names that key. It is left alone, and not audited.
///
/// Each destroyed key is audited with its public key, never its path. Its path
/// is never allocated again, so nothing derives it afterwards. Answers how many
/// were destroyed.
pub async fn destroy_pending_role_keys(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    plan: &vta_key_roles::plan::Plan,
) -> Result<usize, AppError> {
    if plan.pending_keys.is_empty() {
        return Ok(0);
    }
    if !crate::operations::dids::role_keys::only_staged_by(keys_ks, &plan.preview_id).await? {
        error!(
            security_alert = true,
            preview_id = %plan.preview_id,
            "a plan to be reaped has keys bound to an identity; its keys are not destroyed"
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            PENDING_KEY_DESTROYED_ACTION,
            "system:dids-plan-sweeper",
            Some(&plan.preview_id),
            "denied",
            None,
            None,
            Some("the plan's keys are bound to an identity"),
        )
        .await;
        return Err(AppError::Conflict(format!(
            "plan `{}` has keys bound to an identity; it is not reaped",
            plan.preview_id
        )));
    }
    let mut destroyed = 0;
    for key in &plan.pending_keys {
        // Recorded as a key of the identity, by this plan or another: it goes
        // with its record, not with the plan. A creation has no identity yet.
        if let vta_key_roles::plan::PlanSubject::Identity { did } = &plan.subject
            && let Ok(fragment) = key.fragment()
            && crate::operations::dids::role_keys::binding(keys_ks, &format!("{did}#{fragment}"))
                .await?
                .is_some()
        {
            continue;
        }
        match &key.material {
            vta_key_roles::role_keys::PendingMaterial::Derived { context_id, .. } => {
                let detail = format!(
                    "role={} slot={:?} publicKeyMultibase={}",
                    key.role, key.slot, key.public_key_multibase
                );
                audit::record_with_detail_best_effort(
                    audit_sink,
                    PENDING_KEY_DESTROYED_ACTION,
                    "system:dids-plan-sweeper",
                    Some(&plan.preview_id),
                    "success",
                    None,
                    Some(context_id),
                    Some(&detail),
                )
                .await;
                destroyed += 1;
            }
            // `#[non_exhaustive]`: a pending key held some other way (level 3's
            // generated keys) needs its own destruction. Refuse rather than drop
            // its handle and leave its material behind.
            other => {
                return Err(AppError::Internal(format!(
                    "plan `{}` holds a pending key this build cannot destroy: {other:?}",
                    plan.preview_id
                )));
            }
        }
    }
    Ok(destroyed)
}

/// Audit action for a key bound to a role, refused a use its role does not
/// permit.
pub const KEY_ROLE_USE_REFUSED_ACTION: &str = "key.role_use_refused";

/// The start of every [`require_key_use`] refusal's message, which is how
/// [`is_key_role_refusal`] recognises one.
const KEY_ROLE_REFUSAL_PREFIX: &str = "key role: ";

/// Require that `key_id`, if it is bound to a role of an identity, may be used
/// for `requested` (VTI-KEY-110, VTI-KEY-113, VTI-VTA-009; CONVENTIONS §5.5
/// item 1).
///
/// A key with no custodian record is not bound and passes unchanged. A bound
/// key is held to its role ([`vta_key_roles::key_use::check_use`]): an
/// `attestation` key signs only its own identity's attestation artefacts, an
/// `update` key only its own identity's history, a `messaging` key nothing.
/// A custodian record this VTA cannot read refuses every use, and so does a
/// failure to read one: the store's error is returned, never "unbound".
/// A key on either side of a planned rotation is also held to its schedule
/// ([`vta_key_roles::rotate::check_schedule`]): a `staged` successor is used
/// for nothing before its switch, and a `retiring` or `retired` predecessor is
/// used for nothing from it, a `messaging` key included (VTI-KEY-122,
/// VTI-KEY-125). Any key whose record is retired or revoked is refused too,
/// bound or not ([`require_key_in_force`]).
///
/// Called in the **operation**, before any key material is loaded, by every
/// door that signs with a stored key — the signing oracle's chokepoint
/// (`keys/sign*`, a room's credentials), the holder-key presentation doors,
/// the internal signer and the identifier-history signers. A refusal is
/// audited as [`KEY_ROLE_USE_REFUSED_ACTION`] and logged with
/// `security_alert = true`: no honest client asks an `attestation` key for an
/// opaque signature.
pub async fn require_key_use(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    requested: vta_key_roles::key_use::KeyUse<'_>,
    channel: &str,
) -> Result<(), AppError> {
    if let vta_key_roles::key_use::KeyUse::RaiseEntry { .. } = requested {
        // The raise's own door is the only one: no general gate admits it,
        // to a bound key or an unbound one.
        let reason = "a raise from key assurance level 1 is signed only through its own door";
        error!(
            audit = true,
            security_alert = true,
            actor,
            key_id,
            channel,
            reason,
            "a key was refused the raise of a level-1 identity through a general gate",
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            KEY_ROLE_USE_REFUSED_ACTION,
            actor,
            Some(key_id),
            "denied",
            Some(channel),
            None,
            Some(reason),
        )
        .await;
        return Err(AppError::Forbidden(format!(
            "{KEY_ROLE_REFUSAL_PREFIX}{reason}"
        )));
    }
    let Some(binding) = crate::operations::dids::role_keys::binding(keys_ks, key_id).await? else {
        // Outside the role model, but a retired or revoked key is still used
        // for nothing (VTI-KEY-125).
        return require_key_in_force(keys_ks, audit_sink, actor, key_id, channel).await;
    };
    let refusal = match vta_key_roles::key_use::check_use(&binding, requested) {
        Err(refusal) => refusal.to_string(),
        // The role permits the use; the key may still be out of force: its
        // record retired or revoked, or a planned rotation holding it out of
        // use — a `staged` successor before its switch, a `retiring`
        // predecessor from it, a `retired` one from its `overlapUntil`
        // (VTI-KEY-122, VTI-KEY-125; CONVENTIONS §10.2). A schedule or record
        // that cannot be read refuses, never passes (VTI-KEY-074).
        Ok(()) => match key_out_of_force(keys_ks, key_id).await {
            None => return Ok(()),
            Some(reason) => reason,
        },
    };
    Err(refuse_key_use(audit_sink, actor, key_id, &binding, &refusal, channel).await)
}

/// [`require_key_use`] for a door that serves key-role identities only: an
/// **unbound** key is refused too, audited and alerted, rather than passed as
/// a key outside the role model.
///
/// [`require_key_use`] passes an unbound key because single-key (level-1)
/// identities hold unbound keys and their doors are legitimate — a level-1
/// `did:webs` key event (`HistoryEntry`), a collected identifier's messaging
/// (`IdentityMessaging`). A door that exists only for key-role identities —
/// the key-role log append and its `keys::sign_history_entry` — has no such
/// case, so it denies by default.
pub async fn require_bound_key_use(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    requested: vta_key_roles::key_use::KeyUse<'_>,
    channel: &str,
) -> Result<(), AppError> {
    if crate::operations::dids::role_keys::binding(keys_ks, key_id)
        .await?
        .is_none()
    {
        let reason = "the key is bound to no role of any identity, and this use serves a \
                      key-role identity's role only";
        error!(
            audit = true,
            security_alert = true,
            actor,
            key_id,
            channel,
            reason,
            "an unbound key was refused a use only a role's key may serve",
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            KEY_ROLE_USE_REFUSED_ACTION,
            actor,
            Some(key_id),
            "denied",
            Some(channel),
            None,
            Some(reason),
        )
        .await;
        return Err(AppError::Forbidden(format!(
            "{KEY_ROLE_REFUSAL_PREFIX}{reason}"
        )));
    }
    require_key_use(keys_ks, audit_sink, actor, key_id, requested, channel).await
}

/// Require that `key_id`, one of this VTA's own keys, may sign `did`'s own
/// operational material: a sealed-transfer producer assertion (VTI-KEY-081,
/// VTI-KEY-082).
///
/// Two checks, both before any key material is loaded:
///
/// - **By the identity's own document**: a key the document binds to
///   `attestation` (`attestation`, from [`crate::self_keys::SelfKeys`]) is
///   refused whether or not a custodian record binds it — a `did:webs` own
///   identity's role keys have none — because an `attestation` key signs
///   nothing but attestation artefacts (VTI-VTA-009).
/// - **By the custodian record**: [`require_key_use`] with
///   [`vta_key_roles::key_use::KeyUse::OperationalMaterial`], so a bound key
///   serves only as `did`'s own `operational` key, never an `attestation` or
///   `update` key (VTI-KEY-113), and a key out of force serves nothing.
///
/// A refusal is audited as [`KEY_ROLE_USE_REFUSED_ACTION`] and logged with
/// `security_alert = true`.
pub async fn require_own_operational_key(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    did: &str,
    attestation: &[crate::self_keys::SelfKey],
    channel: &str,
) -> Result<(), AppError> {
    if attestation.iter().any(|k| k.record_id == key_id) {
        let reason = format!(
            "the key is an `attestation` key of {did} and signs nothing but that identity's \
             attestation artefacts; operational material is signed with its `operational` key"
        );
        error!(
            audit = true,
            security_alert = true,
            actor,
            key_id,
            did,
            channel,
            reason = %reason,
            "an attestation key was refused a use for operational material",
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            KEY_ROLE_USE_REFUSED_ACTION,
            actor,
            Some(key_id),
            "denied",
            Some(channel),
            None,
            Some(&reason),
        )
        .await;
        return Err(AppError::Forbidden(format!(
            "{KEY_ROLE_REFUSAL_PREFIX}{reason}"
        )));
    }
    require_key_use(
        keys_ks,
        audit_sink,
        actor,
        key_id,
        vta_key_roles::key_use::KeyUse::OperationalMaterial { did },
        channel,
    )
    .await
}

/// Require that `key_id` is bound to no role of any identity: for a door that
/// would make the key serve an identity other than the one it is bound to —
/// a new identifier built from keys a caller names. A key serves one role of
/// one identity for its whole life (CONVENTIONS §2.1 item 3; VTI-KEY-113), so
/// a bound key is refused whatever its role, audited and alerted as
/// [`require_key_use`] does.
pub async fn require_unbound(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    channel: &str,
) -> Result<(), AppError> {
    let Some(binding) = crate::operations::dids::role_keys::binding(keys_ks, key_id).await? else {
        return Ok(());
    };
    let reason = if binding.did.is_empty() {
        vta_key_roles::key_use::KeyUseRefusal::Unrecognised.to_string()
    } else {
        format!(
            "the key serves the `{}` role of {} and serves no other identity",
            binding.role, binding.did
        )
    };
    Err(refuse_key_use(audit_sink, actor, key_id, &binding, &reason, channel).await)
}

/// Require that `key_id` is neither an `update` nor an `attestation` key: for
/// the internal-authority loaders (`keys::get_key_secret_internal`,
/// `keys::get_key_signer_internal`), which hand the VTA a key to sign or
/// decrypt with as it chooses.
///
/// An `update` key signs only entries in its own identity's verifiable
/// history, through the history signers' own door
/// (`keys::sign_history_entry`, [`require_bound_key_use`] with
/// [`vta_key_roles::key_use::KeyUse::HistoryEntry`]). A process holding it
/// through a general loader could write that history (VTI-KEY-113).
///
/// An `attestation` key signs only attestation artefacts, through their one
/// door (`vta/dids/attest/0.1`, `operations::did_attest`), which parses the
/// artefact, checks the caller's `sign-attestation`, signs with every active
/// attestation key and records the signing (VTI-VTA-009). A loader handing
/// one out would be the unconstrained signer that door exists to rule out;
/// the VTA's own credential issuance and provisioning's authorization
/// credential go through the door at level 2 or 3 instead.
///
/// A custodian record this VTA cannot read, or whose role it does not
/// register, is refused too (VTI-KEY-074). An unbound key passes.
///
/// A refusal is audited as [`KEY_ROLE_USE_REFUSED_ACTION`] and logged with
/// `security_alert = true`.
pub async fn require_internally_loadable(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    channel: &str,
) -> Result<(), AppError> {
    let Some(binding) = crate::operations::dids::role_keys::binding(keys_ks, key_id).await? else {
        return Ok(());
    };
    use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
    let role = vta_key_roles::registry::registration_by_name(&binding.role)
        .map(|r| r.role())
        // The record step 5 reads in place of one it cannot parse names no
        // identity: nothing is permitted to it (VTI-KEY-074).
        .filter(|_| !binding.did.is_empty());
    let reason = match role {
        None => vta_key_roles::key_use::KeyUseRefusal::Unrecognised.to_string(),
        Some(IdentityKeyRole::Update) => format!(
            "the key is the `update` key of {} and signs only entries in that identity's \
             history, through the history signer; the VTA's internal loaders never load it \
             (VTI-KEY-113)",
            binding.did
        ),
        Some(IdentityKeyRole::Attestation) => format!(
            "the key is an `attestation` key of {} and signs only that identity's attestation \
             artefacts, through vta/dids/attest; the VTA's internal loaders never load it \
             (VTI-VTA-009)",
            binding.did
        ),
        Some(_) => return Ok(()),
    };
    Err(refuse_key_use(audit_sink, actor, key_id, &binding, &reason, channel).await)
}

/// Audit action for the one admission of a level-1 identity's update key to
/// sign the entry raising it to level 2 ([`require_raise_key_use`]).
pub const KEY_RAISE_USE_ACTION: &str = "key.raise_use";

/// What a raise is signed against: the level-1 head, as the operation read it
/// under the identity's update lock.
#[derive(Debug, Clone, Copy)]
pub struct RaiseHead<'a> {
    /// The identity.
    pub did: &'a str,
    /// The head's version.
    pub version_id: &'a str,
    /// The head's document.
    pub document: &'a serde_json::Value,
    /// The head's `nextKeyHashes` in force; empty without pre-rotation.
    pub next_key_hashes: &'a [String],
    /// The head's update keys in force (`active_update_keys`).
    pub active_update_keys: &'a [String],
}

/// The marker that the level-1 update key `public_key` of `did` has signed
/// its raise: `raised:<did>\0<public key>` in `dids_plans`.
pub(crate) fn raise_marker(did: &str, public_key: &str) -> Vec<u8> {
    format!("{RAISE_MARKER_PREFIX}{did}\0{public_key}").into_bytes()
}

/// The `dids_plans` family of [`raise_marker`]s.
pub const RAISE_MARKER_PREFIX: &str = "raised:";

/// Whether a level-1 update key's one admission was spent on the plan
/// `preview_id` (a [`RaiseMarker`] of one of `dids` names it): the raise
/// signed its entry. A marker of these identities this build cannot read
/// refuses (`true`), so an unreadable marker never lets a spent raise be
/// handed back to a request that cannot finish.
#[cfg(feature = "webvh")] // the reconciler's `settle`, its one caller
pub(crate) async fn raise_admitted_for(
    plans_ks: &KeyspaceHandle,
    dids: &[String],
    preview_id: &str,
) -> Result<bool, AppError> {
    // Only the identity's own markers (`raised:<did>\0…`): another
    // identity's unreadable marker says nothing about this raise (#3283
    // re-review, L3). The family is one hidden segment (`vta-keyspaces`'
    // `raised` layout), so `raised:<did>\0` is not a scan prefix the store
    // accepts, and re-segmenting it would move every stored marker: the
    // family is scanned and its logical keys filtered here.
    let own: Vec<Vec<u8>> = dids
        .iter()
        .map(|did| format!("{RAISE_MARKER_PREFIX}{did}\0").into_bytes())
        .collect();
    for (key, raw) in plans_ks.prefix_iter_raw(RAISE_MARKER_PREFIX).await? {
        if !own.iter().any(|p| key.starts_with(p)) {
            continue;
        }
        match serde_json::from_slice::<RaiseMarker>(&raw) {
            Ok(m) if m.preview_id == preview_id => return Ok(true),
            Ok(_) => {}
            Err(_) => return Ok(true),
        }
    }
    Ok(false)
}

/// A recorded admission ([`require_raise_key_use`]).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RaiseMarker {
    /// The level-1 head the raise was signed against.
    pub base_version_id: String,
    /// The preview the raise belongs to.
    pub preview_id: String,
    /// Unix seconds.
    pub at: i64,
}

/// Admit `public_key` — a key held by a webvh handle, bound to no role — to
/// sign the one entry raising `head.did` from key assurance level 1 to level 2
/// (`vta/dids/upgrade`, CONVENTIONS §3.5; [`KeyUse::RaiseEntry`]).
///
/// A level-1 identity's update authority is its single key's: no role holds
/// it, so [`require_bound_key_use`] — deny by default — refuses it everywhere,
/// and the raise is the one entry it may still sign. This is the narrow door
/// for that entry, never a bypass of the role gate:
///
/// 1. the key is bound to no role of any identity — a bound key is held to
///    its role by [`require_key_use`], whose rule refuses
///    [`KeyUse::RaiseEntry`] to every role;
/// 2. the head declares level 1, so once the raise is committed no head this
///    key can sign against passes again, and level 2 is the most it raises to
///    (level 3 is refused by the operation before anything is minted);
/// 3. the key is the head's own update authority: under pre-rotation its hash
///    is in the head's `nextKeyHashes`, otherwise it is among the update keys
///    in force;
/// 4. it has not been admitted before — the [`raise_marker`], which this
///    function writes, compare-and-set, before it returns. A key is admitted
///    once whatever becomes of the signature.
///
/// Every refusal is audited as [`KEY_ROLE_USE_REFUSED_ACTION`] and logged with
/// `security_alert = true`; the admission is audited as [`KEY_RAISE_USE_ACTION`]
/// and logged with `security_alert = true` too, because it is the one use of an
/// unbound key a key-role door makes. Called by the signing chokepoint
/// (`operations::keys::sign_raise_entry`) and by nothing else.
#[allow(clippy::too_many_arguments)]
pub async fn require_raise_key_use(
    keys_ks: &KeyspaceHandle,
    plans_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    head: RaiseHead<'_>,
    public_key: &str,
    preview_id: &str,
    channel: &str,
) -> Result<(), AppError> {
    use vta_key_roles::key_use::KeyUse;
    let did = head.did;
    let requested = KeyUse::RaiseEntry { did };
    let refuse = |reason: String| async move {
        error!(
            audit = true,
            security_alert = true,
            actor,
            did,
            public_key,
            channel,
            reason = %reason,
            "a key was refused the raise of a level-1 identity",
        );
        audit::record_with_detail_best_effort(
            audit_sink,
            KEY_ROLE_USE_REFUSED_ACTION,
            actor,
            Some(did),
            "denied",
            Some(channel),
            None,
            Some(&format!("raiseEntry publicKey={public_key}: {reason}")),
        )
        .await;
        AppError::Forbidden(format!("{KEY_ROLE_REFUSAL_PREFIX}{reason}"))
    };

    // 1. Bound to no role: a bound key answers to its role, which never
    //    serves a raise.
    if let Some((binding, _)) =
        crate::operations::dids::role_keys::binding_for_public_key(keys_ks, public_key).await?
    {
        let reason = match vta_key_roles::key_use::check_use(&binding, requested) {
            Err(r) => r.to_string(),
            Ok(()) => format!(
                "the key serves the `{}` role of {}; a raise is signed by the level-1 key no \
                 role holds",
                binding.role, binding.did
            ),
        };
        return Err(refuse(reason).await);
    }
    // 2. A level-1 head.
    match vta_sdk::key_assurance::read_declaration(head.document) {
        Ok(d) if d.level == vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey => {}
        Ok(d) => {
            return Err(refuse(format!(
                "{did} declares key assurance level {} at {}; only a level-1 head is raised by \
                 its single key",
                d.level.number(),
                head.version_id
            ))
            .await);
        }
        Err(e) => {
            return Err(refuse(format!(
                "{did}'s key assurance declaration at {} cannot be read: {e}",
                head.version_id
            ))
            .await);
        }
    }
    // 3. The head's own update authority.
    let authority = if head.next_key_hashes.is_empty() {
        head.active_update_keys.iter().any(|k| k == public_key)
    } else {
        let hash = affinidi_tdk::secrets_resolver::secrets::Secret::base58_hash_string(public_key)
            .map_err(|e| AppError::Internal(format!("hash an update key: {e}")))?;
        head.next_key_hashes.contains(&hash)
    };
    if !authority {
        return Err(refuse(format!(
            "the key is not the update authority {did}'s head {} names",
            head.version_id
        ))
        .await);
    }
    // 4. Once.
    let marker = RaiseMarker {
        base_version_id: head.version_id.to_string(),
        preview_id: preview_id.to_string(),
        at: crate::clock::now_secs(),
    };
    if !plans_ks
        .insert_if_absent(raise_marker(did, public_key), &marker)
        .await?
    {
        return Err(refuse(format!(
            "the key has already been admitted to raise {did}; it is admitted once. If that \
             raise never signed (the process stopped before its entry was held), discard its \
             plan (`vta key-roles plans discard <previewId>`), rotate {did}'s level-1 update \
             key with vta/webvh/dids/rotate-keys, then preview the upgrade again"
        ))
        .await);
    }
    tracing::warn!(
        audit = true,
        security_alert = true,
        actor,
        did,
        public_key,
        base = head.version_id,
        preview_id,
        channel,
        "a level-1 update key was admitted, once, to sign the entry raising its identity to \
         level 2",
    );
    audit::record_with_detail_or_withhold(
        audit_sink,
        KEY_RAISE_USE_ACTION,
        actor,
        Some(did),
        "success",
        Some(channel),
        None,
        Some(&format!(
            "raiseEntry publicKey={public_key} base={} previewId={preview_id}",
            head.version_id
        )),
    )
    .await?;
    Ok(())
}

/// Audit and alert a refused use of a bound key, and build the refusal.
/// Whether `key_id` is still in force: a key that has been retired or revoked
/// is used for nothing, at any door (VTI-KEY-122, VTI-KEY-125).
///
/// Refused, audited [`KEY_ROLE_USE_REFUSED_ACTION`] with `security_alert`:
///
/// - a key whose record is not `active` — retired by a rotation, by
///   `keys/retire`, by an upgrade's `previousKeys: retire | revoke`, or
///   revoked outright;
/// - a key a planned rotation holds out of use at `now`: a `staged` successor
///   before its switch, a `retiring` predecessor from it, and a `retired` one
///   from its `overlapUntil` — whether or not the entry retiring it has been
///   published yet;
/// - a key whose schedule cannot be read (VTI-KEY-074).
///
/// A key with no record is not this check's to refuse: the door that would
/// load it fails on the missing record. Called by [`require_key_use`], by the
/// derivation every derived key goes through ([`derive_record_key`] and its
/// siblings) and by the internal-authority loaders, so a door cannot reach key
/// material of a key out of force by skipping the role gate.
pub async fn require_key_in_force(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    channel: &str,
) -> Result<(), AppError> {
    require_key_in_force_as(keys_ks, audit_sink, actor, key_id, channel, InForce::Strict).await
}

/// [`require_key_in_force`] under `in_force` (see [`InForce`]).
pub(crate) async fn require_key_in_force_as(
    keys_ks: &KeyspaceHandle,
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    channel: &str,
    in_force: InForce,
) -> Result<(), AppError> {
    let reason = match key_out_of_force_as(keys_ks, key_id, in_force).await {
        Some(reason) => reason,
        None => match own_refused_material(keys_ks, key_id).await {
            None => return Ok(()),
            Some(reason) => reason,
        },
    };
    error!(
        audit = true,
        security_alert = true,
        actor,
        key_id,
        channel,
        reason = %reason,
        "a key out of force was refused a use",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        KEY_ROLE_USE_REFUSED_ACTION,
        actor,
        Some(key_id),
        "denied",
        Some(channel),
        None,
        Some(&reason),
    )
    .await;
    Err(AppError::Forbidden(format!(
        "{KEY_ROLE_REFUSAL_PREFIX}{reason}"
    )))
}

/// Why `key_id`'s material is refused, when it is the material of this VTA's
/// own keys that its host refused, or a boot presumes refused, while a
/// rotation of its DID is pending (`own_identity::own_material_refused`;
/// #3284 sixth review, S8). By material, not by id: the record at the method
/// id is the held key until the completion promotes its successor there, and
/// the successor must load for the completion to install it. Every load from
/// the key store passes here — the issuer and VC-issuance signers, the
/// sealed-transfer producer key — so a retired own key signs nothing from it,
/// and neither does material a failed switch withdrew, until a switch
/// installs it again (`own_identity::admitting_withdrawn` scopes that one
/// load; #3342 re-review, L-J).
///
/// After a boot that could not read its staged rotations, which material is
/// held is not known, so the records the boot names are refused until the
/// first completion attempt reads them
/// (`own_identity::presume_all_own_keys_refused`): by the key id alone,
/// before any read; then any record of the same material under another id
/// (imported, or minted at an explicit path); and any record that cannot be
/// read, or whose material cannot be compared, while they stand.
async fn own_refused_material(keys_ks: &KeyspaceHandle, key_id: &str) -> Option<String> {
    use crate::operations::own_identity as own;
    if !own::any_own_store_refusal() {
        return None;
    }
    let did = key_id.split('#').next().unwrap_or_default();
    let refused = || Some(own::own_key_refused_message(did));
    if own::own_record_named_refused(key_id) {
        return refused();
    }
    let by_name = own::any_own_records_refused();
    let record: KeyRecord = match keys_ks.get(crate::keys::store_key(key_id)).await {
        Ok(Some(record)) => record,
        Ok(None) => return None,
        Err(_) if by_name => return refused(),
        Err(_) => return None,
    };
    if own::own_material_refused(&record.public_key) {
        return refused();
    }
    if by_name {
        match material_of_a_record_named_refused(keys_ks, &record.public_key).await {
            Ok(false) => {}
            Ok(true) | Err(_) => return refused(),
        }
    }
    None
}

/// Whether `public_key` is the material of a key record refused by name
/// (`own_identity::own_record_named_refused`). Asked only while a refusal by
/// name stands — the moments after a boot that could not read its staged
/// rotations — and answered from one scan per refusal state
/// (`own_identity::named_material_cached`; #3292 re-review, N-L1). The scan
/// decodes only the records named refused, chosen by the row's key: a record
/// of another DID that cannot be decoded refuses nothing, and one named
/// refused that cannot be decoded fails the scan, which refuses.
async fn material_of_a_record_named_refused(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
) -> Result<bool, AppError> {
    use crate::operations::own_identity as own;
    // Keyed by the names' generation, the keyspace and its write ticket: a
    // write to any key record (a new copy of refused material) or a change
    // of the names discards it; with a write in flight nothing is cached.
    // The keyspace too, as the cache is process-wide and a ticket counts
    // one keyspace's writes (#3292 review, L-b).
    let scope = keys_ks.cache_scope();
    let ticket = keys_ks.cache_ticket();
    if let Some(ticket) = ticket
        && let Some(material) = own::named_material_cached((scope, ticket))
    {
        return Ok(material.contains(public_key));
    }
    let generation = own::names_generation();
    let mut material = std::collections::BTreeSet::new();
    for (key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Some(key_id) = std::str::from_utf8(&key)
            .ok()
            .and_then(|k| k.strip_prefix("key:"))
        else {
            return Err(AppError::Internal("a key record's key is not text".into()));
        };
        if !own::own_record_named_refused(key_id) {
            continue;
        }
        let record: KeyRecord = serde_json::from_slice(&value)
            .map_err(|e| AppError::Internal(format!("unreadable key record {key_id}: {e}")))?;
        material.insert(record.public_key);
    }
    let found = material.contains(public_key);
    if let Some(ticket) = ticket
        && keys_ks.ticket_is_current(ticket)
    {
        own::cache_named_material(generation, (scope, ticket), material);
    }
    Ok(found)
}

/// Whether two derivation paths derive the same key: compared parsed, never
/// as strings, since the parser reads `05'` and `+5'` as `5'` (#3252
/// review). Two strings that do not both parse are the same only if equal.
pub(crate) fn same_derivation_path(a: &str, b: &str) -> bool {
    match (custody::parse_path(a), custody::parse_path(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Test-only seams to hold a key-record write at the point between its read
/// and its conditional write, or to fail a step, so a test can land a
/// concurrent change exactly there (#3268 review). Keyed by point and key (or
/// DID), so tests running in parallel never meet each other's.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, LazyLock, Mutex};
    use tokio::sync::Notify;

    /// A held write: `reached` fires when the code arrives, and it waits for
    /// `go`.
    #[derive(Default)]
    pub(crate) struct Pause {
        pub(crate) reached: Notify,
        pub(crate) go: Notify,
    }

    static PAUSES: LazyLock<Mutex<HashMap<String, Arc<Pause>>>> = LazyLock::new(Default::default);
    static FAILS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

    /// Hold the next arrival at `point` for `key`.
    pub(crate) fn arm(point: &str, key: &str) -> Arc<Pause> {
        let pause = Arc::new(Pause::default());
        PAUSES
            .lock()
            .unwrap()
            .insert(format!("{point}|{key}"), pause.clone());
        pause
    }

    /// Fail the next arrival at `point` for `key`.
    pub(crate) fn fail(point: &str, key: &str) {
        FAILS.lock().unwrap().insert(format!("{point}|{key}"));
    }

    pub(crate) async fn pause(point: &str, key: &str) {
        let armed = PAUSES.lock().unwrap().remove(&format!("{point}|{key}"));
        if let Some(pause) = armed {
            pause.reached.notify_one();
            pause.go.notified().await;
        }
    }

    pub(crate) fn should_fail(point: &str, key: &str) -> bool {
        FAILS.lock().unwrap().remove(&format!("{point}|{key}"))
    }
}

/// The stored bytes of `record`, a key record just read, for a write
/// conditional on it staying exactly as read. A record that changed (or was
/// moved or deleted) between the two reads is a `Conflict` to retry, never a
/// write over the change.
///
/// Every write of a key record that was read first goes through this and
/// [`rewrite_record_as_read`] (or a batch with the same `require_unchanged`):
/// a blind write of a record read before a retirement landed would put it back
/// `active`, and one written under the key's old id after a rename would leave
/// a second record of it — and a retired key is used for nothing
/// (VTI-KEY-125; #3268 review).
pub(crate) async fn record_as_read(
    keys_ks: &KeyspaceHandle,
    record: &KeyRecord,
) -> Result<Vec<u8>, AppError> {
    let changed = || {
        AppError::Conflict(format!(
            "key {} changed while this request read it; try again",
            record.key_id
        ))
    };
    let raw = keys_ks
        .get_raw(crate::keys::store_key(&record.key_id))
        .await?
        .ok_or_else(changed)?;
    let stored: KeyRecord = serde_json::from_slice(&raw).map_err(|_| changed())?;
    if serde_json::to_value(&stored).ok() != serde_json::to_value(record).ok() {
        return Err(changed());
    }
    Ok(raw.to_vec())
}

/// Write `record` back under its own id, only while that row still holds
/// `as_read` (from [`record_as_read`]); a `Conflict` to retry otherwise, with
/// nothing written.
pub(crate) async fn rewrite_record_as_read(
    keys_ks: &KeyspaceHandle,
    as_read: Vec<u8>,
    record: &KeyRecord,
) -> Result<(), AppError> {
    let store_key = crate::keys::store_key(&record.key_id);
    let mut batch = vti_common::store::Batch::new();
    batch.require_unchanged(store_key.clone(), as_read);
    batch.insert(store_key, record)?;
    if keys_ks.apply_batch(batch).await?.is_applied() {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "key {} changed while it was being updated; try again",
            record.key_id
        )))
    }
}

use vta_support::ties::KeyTie;
/// The tombstones of deleted key records, in `keys` and so backed up. Where a
/// record of a derived key is deleted with its identity or context, its path
/// stays refused ([`refuse_retired_path`], #3252 review). An imported or internal
/// key is no function of a path, so it is kept by material
/// ([`refuse_retired_material`], VTI-KEY-125). Each also says whose key it was
/// and where it was kept, which outlives the record
/// ([`subject_authority`](super::subject_authority)); none takes the place of
/// another.
pub use vta_support::ties::{RETIRED_MATERIAL_PREFIX, RETIRED_PATH_PREFIX};

/// The path as a tombstone's key names it.
fn retired_path_key(path: &str) -> String {
    let canonical = custody::parse_path(path)
        .map(|p| p.to_string())
        .unwrap_or_else(|_| path.to_string());
    format!("{RETIRED_PATH_PREFIX}{canonical}")
}

/// The key a tombstone of `tie`'s path is written under.
fn path_tombstone_key(path: &str, tie: &KeyTie) -> Result<String, AppError> {
    let seed = tie.seed_id.map_or_else(|| "-".into(), |id| id.to_string());
    Ok(format!(
        "{}@{seed}:{}",
        retired_path_key(path),
        tie.digest()?
    ))
}

/// The first tombstone of `path`, whatever seed the key was derived from.
pub(crate) async fn path_tombstone(
    keys_ks: &KeyspaceHandle,
    path: &str,
) -> Result<Option<Vec<u8>>, AppError> {
    let key = retired_path_key(path);
    if let Some(raw) = keys_ks.get_raw(key.clone()).await? {
        return Ok(Some(raw.to_vec()));
    }
    // By the whole family: a store that hides its keys finds one by its key or
    // reads them all.
    Ok(keys_ks
        .prefix_iter_raw(RETIRED_PATH_PREFIX)
        .await?
        .into_iter()
        .find(|(of, _)| {
            of.strip_prefix(key.as_bytes())
                .is_some_and(|rest| rest.starts_with(b"@"))
        })
        .map(|(_, raw)| raw.to_vec()))
}

fn material_tombstone_key(material: &[u8], tie: &KeyTie) -> Result<String, AppError> {
    Ok(format!(
        "{RETIRED_MATERIAL_PREFIX}{}:{}",
        hex::encode(material),
        tie.digest()?
    ))
}

/// Delete the record of `key_id`, leaving a tombstone in the same write: of
/// its derivation path (with its public key, for [`refuse_retired_material`])
/// when it is a derived key, and of its material ([`RETIRED_MATERIAL_PREFIX`])
/// when it is any other key. A key is a function of the seed and its path, so
/// a deleted identity's or context's key must not be derivable again at an
/// explicit path, and no deleted key's material may be imported again
/// (VTI-KEY-125). Compare-and-set on the record as read, so the tombstone
/// always names the key actually deleted, never a stale one a concurrent
/// rewrite under the same id replaced (#3253 review). A `Conflict` means
/// nothing was written: the record is as it was.
pub async fn delete_key_record(keys_ks: &KeyspaceHandle, key_id: &str) -> Result<(), AppError> {
    let store_key = crate::keys::store_key(key_id);
    for _ in 0..3 {
        let raw = keys_ks.get_raw(store_key.clone()).await?;
        let mut batch = vti_common::store::Batch::new();
        match &raw {
            Some(raw) => {
                batch.require_unchanged(store_key.clone(), raw.to_vec());
            }
            None => {
                batch.require_absent(store_key.clone());
            }
        }
        let parsed = raw
            .as_ref()
            .map(|raw| serde_json::from_slice::<KeyRecord>(raw));
        if let (Some(Err(e)), Some(raw)) = (&parsed, &raw) {
            // Not a whole record, but its public key may still be read: if so,
            // its material is tombstoned (#3268 review). Otherwise there is
            // nothing to tombstone it by; the record is unusable as it stands
            // (no door reads it), so it is still deleted, loudly.
            let loose = serde_json::from_slice::<serde_json::Value>(raw).ok();
            let public_key = loose
                .as_ref()
                .and_then(|v| v["public_key"].as_str().or(v["publicKey"].as_str()))
                .map(str::to_string);
            let key_type = loose.as_ref().and_then(|v| {
                serde_json::from_value::<vta_sdk::keys::KeyType>(
                    v.get("key_type").or(v.get("keyType")).cloned()?,
                )
                .ok()
            });
            let material = public_key
                .as_deref()
                .and_then(|pk| materials_of(pk, key_type.as_ref()).into_iter().next());
            match (material, public_key) {
                (Some(material), Some(public_key)) => {
                    let text = |a: &str, b: &str| {
                        let v = loose.as_ref()?;
                        v[a].as_str().or(v[b].as_str()).map(str::to_string)
                    };
                    let tie = KeyTie {
                        key_id: key_id.to_string(),
                        public_key,
                        key_type,
                        context_id: text("contextId", "context_id"),
                        label: text("label", "label"),
                        seed_id: None,
                        derivation_path: None,
                    };
                    batch.insert(material_tombstone_key(&material, &tie)?, &tie)?;
                }
                _ => error!(
                    security_alert = true,
                    key_id,
                    error = %e,
                    "a key record that cannot be read is deleted without a tombstone; if it \
                     named key material, that material is not refused to a later import"
                ),
            }
        }
        if let Some(Ok(record)) = &parsed {
            let tombstone = KeyTie {
                key_id: key_id.to_string(),
                ..KeyTie::from(record)
            };
            if record.origin == vta_sdk::keys::KeyOrigin::Derived
                && custody::parse_path(&record.derivation_path).is_ok()
            {
                batch.insert(
                    path_tombstone_key(&record.derivation_path, &tombstone)?,
                    &tombstone,
                )?;
            } else if let Some(material) =
                materials_of(&record.public_key, Some(&record.key_type)).first()
            {
                batch.insert(material_tombstone_key(material, &tombstone)?, &tombstone)?;
            } else {
                error!(
                    security_alert = true,
                    key_id,
                    "a key record whose public key does not decode is deleted without a \
                     tombstone; its material is not refused to a later import"
                );
            }
        }
        batch.remove(store_key.clone());
        if keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
    }
    Err(AppError::Conflict(format!(
        "the record of key `{key_id}` kept changing while it was being deleted; try again"
    )))
}

/// Refuse `path` for good without a key record to delete: the tombstone
/// [`delete_key_record`] leaves, written for a derived key that only an index
/// names — a `did:webvh` log's update and pre-rotation keys, held as handles
/// rather than records. Written when the identifier is retired
/// (`rooms/owner/retire/0.1` item 8, VTI-VTA-021: a key a seed derives is
/// destroyed by refusing ever to derive it again, VTI-KEY-125). An existing
/// tombstone is kept: the first names the key actually retired there. `key_type`
/// is the key's type as its public key names it (`None`, recorded `null`, when
/// it names none this VTA mints).
pub async fn retire_derivation_path(
    keys_ks: &KeyspaceHandle,
    path: &str,
    key_id: &str,
    public_key: &str,
    key_type: Option<&vta_sdk::keys::KeyType>,
) -> Result<(), AppError> {
    custody::parse_path(path)
        .map_err(|e| AppError::Internal(format!("retire derivation path `{path}`: {e}")))?;
    if path_tombstone(keys_ks, path).await?.is_some() {
        return Ok(());
    }
    let tie = KeyTie {
        key_id: key_id.to_string(),
        public_key: public_key.to_string(),
        key_type: key_type.cloned(),
        context_id: None,
        label: None,
        seed_id: None,
        derivation_path: Some(path.to_string()),
    };
    keys_ks.insert(path_tombstone_key(path, &tie)?, &tie).await
}

/// The key material a public key names (multicodec bytes), and, for an
/// Ed25519 key, the X25519 key converted from it: a secret imported as either
/// is the same secret.
///
/// A record written before #1743 may hold a raw, unprefixed 32-byte key: given
/// its `key_type`, it is read as that type's multicodec material, so it
/// compares equal to the same key spelled with its prefix (#3253 review).
/// Without a type, a raw key is compared only as itself.
pub(crate) fn materials_of(
    public_key: &str,
    key_type: Option<&vta_sdk::keys::KeyType>,
) -> Vec<Vec<u8>> {
    use vta_sdk::keys::KeyType;
    let Some(mut m) = crate::operations::dids::role_keys::material(public_key) else {
        return Vec::new();
    };
    if m.len() == 32 {
        match key_type {
            Some(KeyType::Ed25519) => m = [&[0xed, 0x01][..], &m[..]].concat(),
            Some(KeyType::X25519) => m = [&[0xec, 0x01][..], &m[..]].concat(),
            _ => {}
        }
    }
    let mut out = vec![m.clone()];
    if m.len() == 34
        && m[..2] == [0xed, 0x01]
        && let Ok(ed) = <[u8; 32]>::try_from(&m[2..])
        && let Ok(x) = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed)
    {
        out.push([&[0xec, 0x01][..], &x[..]].concat());
    }
    out
}

/// Whether two keys share material, each expanded by [`materials_of`]: an
/// Ed25519 key and the X25519 key converted from it are one secret, whichever
/// side is which.
pub(crate) fn share_material(a: &[Vec<u8>], b: &[Vec<u8>]) -> bool {
    a.iter().any(|m| b.contains(m))
}

/// The deleted key a tombstone (either prefix) names, and its material,
/// expanded. A tombstone written before `keyType` was recorded reads as
/// untyped.
fn tombstone_materials(value: &[u8]) -> Option<(String, Vec<Vec<u8>>)> {
    use vta_sdk::keys::KeyType;
    let t = serde_json::from_slice::<serde_json::Value>(value).ok()?;
    let key_type = serde_json::from_value::<KeyType>(t["keyType"].clone()).ok();
    let public_key = t["publicKey"].as_str()?;
    let materials = match key_type {
        Some(ref key_type) => materials_of(public_key, Some(key_type)),
        // Written before tombstones recorded the type (#3268 review): a raw
        // 32-byte key there is read as either type, so whichever it was, its
        // prefixed forms are refused.
        None => {
            let mut all = materials_of(public_key, None);
            for t in [KeyType::Ed25519, KeyType::X25519] {
                for m in materials_of(public_key, Some(&t)) {
                    if !all.contains(&m) {
                        all.push(m);
                    }
                }
            }
            all
        }
    };
    let key_id = t["keyId"].as_str().unwrap_or("(a deleted key)").to_string();
    Some((key_id, materials))
}

/// The key whose retirement makes `public_key`'s material unusable, if any: a
/// record of the material out of force (retired, revoked, retiring, or
/// unreadable as to its force), or a deleted record's tombstone (either
/// prefix). Both sides are expanded ([`materials_of`]): an Ed25519 key and the
/// X25519 key converted from it are one secret, and a raw pre-#1743 key reads
/// by its type. The lookup behind [`refuse_retired_material`], also used by
/// the offline `did:key` import, which has no caller to audit (#3268 review).
pub async fn retired_material_holder(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
    key_type: &vta_sdk::keys::KeyType,
) -> Result<Option<String>, AppError> {
    let targets = materials_of(public_key, Some(key_type));
    if targets.is_empty() {
        return Ok(None);
    }
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        if !share_material(
            &materials_of(&record.public_key, Some(&record.key_type)),
            &targets,
        ) {
            continue;
        }
        if key_out_of_force(keys_ks, &record.key_id).await.is_some() {
            return Ok(Some(record.key_id));
        }
    }
    for prefix in [RETIRED_PATH_PREFIX, RETIRED_MATERIAL_PREFIX] {
        for (_, value) in keys_ks.prefix_iter_raw(prefix).await? {
            if let Some((key_id, materials)) = tombstone_materials(&value)
                && share_material(&materials, &targets)
            {
                return Ok(Some(key_id));
            }
        }
    }
    Ok(None)
}

/// Refuse an import (`keys/import`) of key material a retired, revoked or
/// retiring record holds, or a deleted record's tombstone names — or the
/// X25519 key converted from such an Ed25519 key, or the Ed25519 key such an
/// X25519 key is converted from (#3253 review). Material is compared as
/// multicodec bytes, a pre-#1743 raw key read by its record's type. An admin who
/// exported a key before it was retired holds its bytes; importing them would
/// put the retired secret back in use under a new id (VTI-KEY-125). Audited
/// as a custody refusal and logged with `security_alert`.
pub async fn refuse_retired_material(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    public_key: &str,
    key_type: &vta_sdk::keys::KeyType,
    context_id: Option<&str>,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    let holder = retired_material_holder(keys_ks, public_key, key_type).await?;
    let Some(key_id) = holder else {
        return Ok(());
    };
    let reason = format!(
        "the imported key is key `{key_id}`'s, which has been retired, revoked or deleted (or is \
         being retired); a retired key is used for nothing"
    );
    error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        key_id = %key_id,
        context_id = context_id.unwrap_or("-"),
        channel,
        reason = %reason,
        "key custody violation refused",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        CUSTODY_VIOLATION_ACTION,
        &auth.did,
        Some(&key_id),
        "denied",
        Some(channel),
        context_id,
        Some(&reason),
    )
    .await;
    Err(AppError::Conflict(reason))
}

/// Refuse importing key material an active record bound to a key-role
/// identity's role holds (VTI-KEY-071: a key serves one role of one identity,
/// its material reused by no other record; #3279 review, M1). Audited as a
/// custody refusal and logged with `security_alert`; the answer names no
/// record, which may be another tenant's. A custodian record this build
/// cannot read refuses (fail closed).
pub async fn refuse_bound_material(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    public_key: &str,
    key_type: &vta_sdk::keys::KeyType,
    context_id: Option<&str>,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    let Some(holder) =
        crate::operations::dids::role_keys::bound_record_of_material(keys_ks, public_key, key_type)
            .await?
    else {
        return Ok(());
    };
    let reason = "the imported key is an active role key of a key-role identity held here; a \
                  key serves one role of one identity, and its material is reused by no other \
                  record (VTI-KEY-071)";
    error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        key_id = %holder.key_id,
        holder_context = holder.context_id.as_deref().unwrap_or("-"),
        context_id = context_id.unwrap_or("-"),
        channel,
        reason,
        "key custody violation refused",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        CUSTODY_VIOLATION_ACTION,
        &auth.did,
        Some(&holder.key_id),
        "denied",
        Some(channel),
        context_id,
        Some(reason),
    )
    .await;
    Err(AppError::Conflict(reason.into()))
}

/// Refuse an explicit derivation `path` that is not written in its canonical
/// form (`m/26'/2'/1'/5'`, not `…/05'` or `…/+5'`): a record names its key's
/// path one way, so no comparison of it can be led astray by a second
/// spelling (#3252 review). `malformedRequest`, naming the canonical form.
pub fn require_canonical_path(path: &str) -> Result<(), AppError> {
    let parsed = custody::parse_path(path).map_err(|e| AppError::Validation(e.to_string()))?;
    let canonical = parsed.to_string();
    if canonical != path {
        return Err(AppError::Validation(format!(
            "derivationPath `{path}` is not in canonical form: write it as `{canonical}`"
        )));
    }
    Ok(())
}

/// Refuse a new record at an explicit derivation `path` a retired, revoked or
/// retiring record holds (#3244 fourth review), or that a deleted record's
/// tombstone holds ([`RETIRED_PATH_PREFIX`], #3252 review): a key is a
/// function of the seed and the path, and an X25519 key is converted from the
/// Ed25519 key at its path (`vta-keys` `derive_x25519`), so a new record there
/// — of either type — would bring the retired secret back into use
/// (VTI-KEY-125). Paths are compared parsed, so no second spelling of one
/// gets past ([`same_derivation_path`]). Audited as a custody refusal and
/// logged with `security_alert`.
pub async fn refuse_retired_path(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    path: &str,
    context_id: Option<&str>,
    audit_sink: &vta_audit::SharedAuditSink,
    channel: &str,
) -> Result<(), AppError> {
    let mut holder: Option<String> = None;
    if let Some(raw) = path_tombstone(keys_ks, path).await? {
        holder = Some(
            serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v["keyId"].as_str().map(str::to_string))
                .unwrap_or_else(|| "(a deleted key)".to_string()),
        );
    }
    if holder.is_none() {
        for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
            let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
                continue;
            };
            if !same_derivation_path(&record.derivation_path, path) {
                continue;
            }
            if key_out_of_force(keys_ks, &record.key_id).await.is_some() {
                holder = Some(record.key_id);
                break;
            }
        }
    }
    let Some(key_id) = holder else {
        return Ok(());
    };
    let reason = format!(
        "derivation path `{path}` belongs to key `{key_id}`, which has been retired, revoked or \
         deleted (or is being retired); no new key is made from it"
    );
    error!(
        audit = true,
        security_alert = true,
        actor = %auth.did,
        key_id = %key_id,
        context_id = context_id.unwrap_or("-"),
        channel,
        reason = %reason,
        "key custody violation refused",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        CUSTODY_VIOLATION_ACTION,
        &auth.did,
        Some(&key_id),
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

/// Why `key_id` is out of force, if it is (see [`require_key_in_force`]).
pub async fn key_out_of_force(keys_ks: &KeyspaceHandle, key_id: &str) -> Option<String> {
    key_out_of_force_as(keys_ks, key_id, InForce::Strict).await
}

/// [`key_out_of_force`] under `in_force` (see [`InForce`]).
async fn key_out_of_force_as(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    in_force: InForce,
) -> Option<String> {
    let stored = keys_ks
        .get::<KeyRecord>(crate::keys::store_key(key_id))
        .await;
    // The one exception to "a retired or revoked key is refused for every
    // use" (VTI-KEY-236): a `messaging` key in its decryption hold, for
    // delivery to a holder of record the hold names and for nothing else. The
    // hold is checked whole here, so no other rule below is skipped for any
    // key outside it.
    if in_force == InForce::DecryptionHoldToHolder {
        return match stored {
            Ok(Some(record))
                if in_decryption_hold(keys_ks, &record, crate::clock::now_secs()).await =>
            {
                None
            }
            Ok(_) => Some(format!(
                "key `{key_id}` is not a messaging key in its decryption hold, and is released to \
                 no one as one"
            )),
            Err(_) => Some(format!(
                "the record of key `{key_id}` cannot be read; the key is not used while it stands"
            )),
        };
    }
    match stored {
        Ok(Some(record)) if record.status != vta_sdk::keys::KeyStatus::Active => {
            return Some(format!(
                "key `{key_id}` has been retired or revoked and is used for nothing"
            ));
        }
        Ok(_) => {}
        Err(_) => {
            return Some(format!(
                "the record of key `{key_id}` cannot be read; the key is not used while it stands"
            ));
        }
    }
    // The key belongs to a room being retired: out of force from the
    // retirement's first write, for every use but the retirement's own
    // (`room_retirement`, VTI-VTA-021).
    if let Some(reason) = crate::operations::room_retirement::key_refusal(keys_ks, key_id).await {
        return Some(reason);
    }
    // A signed entry removing the key is being published: out of force from
    // before its publication, so no crash leaves it usable (R2.1).
    match crate::operations::dids::role_keys::retirement_pending(keys_ks, key_id).await {
        Ok(false) => {}
        Ok(true) => {
            return Some(format!(
                "key `{key_id}` is being retired by a change being published, and is used for \
                 nothing"
            ));
        }
        Err(_) => {
            return Some(format!(
                "whether key `{key_id}` is being retired cannot be read; the key is not used \
                 while it stands"
            ));
        }
    }
    match crate::operations::dids::role_keys::schedule(keys_ks, key_id).await {
        Ok(None) => None,
        Ok(Some(schedule))
            if in_force == InForce::StagedSuccessorToHolder
                && schedule.state_at(crate::clock::now_secs())
                    == vta_key_roles::rotate::ScheduledState::Staged =>
        {
            None
        }
        Ok(Some(schedule)) => vta_key_roles::rotate::check_schedule(
            &schedule,
            vta_key_roles::key_use::KeyUse::GeneralSigning,
            crate::clock::now_secs(),
        )
        .err()
        .map(|refusal| refusal.to_string()),
        Err(e) => Some(e.to_string()),
    }
}

async fn refuse_key_use(
    audit_sink: &vta_audit::SharedAuditSink,
    actor: &str,
    key_id: &str,
    binding: &vta_key_roles::role_keys::RoleBinding,
    reason: &str,
    channel: &str,
) -> AppError {
    error!(
        audit = true,
        security_alert = true,
        actor,
        key_id,
        bound_did = %binding.did,
        role = %binding.role,
        channel,
        reason = %reason,
        "a key bound to a role was refused a use its role does not permit",
    );
    audit::record_with_detail_best_effort(
        audit_sink,
        KEY_ROLE_USE_REFUSED_ACTION,
        actor,
        Some(key_id),
        "denied",
        Some(channel),
        None,
        Some(reason),
    )
    .await;
    AppError::Forbidden(format!("{KEY_ROLE_REFUSAL_PREFIX}{reason}"))
}

/// Whether `err` is [`require_key_use`]'s refusal, so a task that declares a
/// code for a key that cannot sign in its current state can answer it with
/// that code (`…:failedPrecondition`).
pub fn is_key_role_refusal(err: &AppError) -> bool {
    key_role_refusal_reason(err).is_some()
}

/// The reason of a [`require_key_use`] refusal, as a task's error message
/// carries it; `None` for any other error.
pub fn key_role_refusal_reason(err: &AppError) -> Option<&str> {
    match err {
        AppError::Forbidden(m) => m.strip_prefix(KEY_ROLE_REFUSAL_PREFIX),
        _ => None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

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
        approvers: crate::operations::approvers::Approvers,
        #[cfg(feature = "webvh")]
        webvh_ks: KeyspaceHandle,
        #[cfg(feature = "webs")]
        webs_ks: KeyspaceHandle,
        audit_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        engine: KeyEngine,
    }

    impl H {
        fn stores(&self) -> crate::operations::persona::PersonaStores<'_> {
            crate::operations::persona::PersonaStores {
                approvers: Some(&self.approvers),
                keys_ks: &self.keys_ks,
                #[cfg(feature = "webvh")]
                webvh_ks: &self.webvh_ks,
                #[cfg(feature = "webs")]
                webs_ks: &self.webs_ks,
            }
        }
    }

    fn record(key_id: &str, ctx: Option<&str>, path: &str) -> KeyRecord {
        KeyRecord {
            owner: None,
            owner_handle: None,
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
            purpose: None,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        }
    }

    async fn harness() -> H {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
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
                    created_at: crate::clock::now(),
                    updated_at: crate::clock::now(),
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
            approvers: crate::test_support::stored_approvers(&store),
            #[cfg(feature = "webvh")]
            webvh_ks: store.keyspace(crate::keyspaces::WEBVH).unwrap(),
            #[cfg(feature = "webs")]
            webs_ks: store.keyspace(crate::keyspaces::WEBS).unwrap(),
            engine: KeyEngine::new(Arc::new(crate::test_support::TestSeedStore(vec![7u8; 64]))),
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
                &h.engine,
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
                &h.engine,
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

    /// Rule 9 at release: a record planted in a parent carrying its child's
    /// path is inside the parent's base, so rule 6 derives it — but it is the
    /// child's key, and it is never exported under the parent. Neither by
    /// `keys/export-secret` nor by `vta/contexts/secrets`, which releases
    /// through the same door.
    #[tokio::test]
    async fn a_record_carrying_a_descendants_path_is_never_released() {
        let h = harness().await;
        store_context(&h.contexts_ks, &child_of_tenant_a())
            .await
            .unwrap();
        let planted = record("copied", Some("tenant-a"), "m/26'/2'/1'/0'/2'");
        h.keys_ks
            .insert(crate::keys::store_key("copied"), &planted)
            .await
            .unwrap();
        let honest = record("own", Some("tenant-a"), "m/26'/2'/1'/3'");
        h.keys_ks
            .insert(crate::keys::store_key("own"), &honest)
            .await
            .unwrap();

        // Rule 6 alone passes it: the path is inside tenant-a's base.
        assert!(
            derive_record_key(
                &h.contexts_ks,
                &h.keys_ks,
                &h.engine,
                &h.audit,
                "did:key:z6MkTenant",
                &planted,
                "t",
            )
            .await
            .is_ok()
        );

        let acl_dir = tempfile::tempdir().unwrap();
        let acl_ks = Store::open(&StoreConfig {
            data_dir: acl_dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS)
        .keyspace(crate::keyspaces::ACL)
        .unwrap();
        let auth = claims(&["tenant-a"]);
        let export = async |key_id: &str| {
            crate::operations::keys::get_key_secret(
                &h.keys_ks,
                &h.imported_ks,
                &h.contexts_ks,
                &acl_ks,
                h.stores(),
                &h.engine,
                &h.audit,
                &auth,
                key_id,
                crate::operations::keys::ExportChannel::Local("t"),
            )
            .await
        };
        let err = export("copied").await.unwrap_err();
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 1);

        assert!(export("own").await.is_ok(), "the context's own key exports");
    }

    fn child_of_tenant_a() -> ContextRecord {
        ContextRecord {
            id: "tenant-a/child".into(),
            name: "child".into(),
            did: None,
            description: None,
            parent: Some("tenant-a".into()),
            base_path: "m/26'/2'/1'/0'".into(),
            index: 0,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
            context_policy: None,
        }
    }

    /// Rule 9 at reuse: a key of another context, of a child, or the VTA's own
    /// is refused for a new record in tenant-a, and each refusal is audited.
    #[tokio::test]
    async fn a_key_of_another_context_is_not_recorded_again_elsewhere() {
        let h = harness().await;
        store_context(&h.contexts_ks, &child_of_tenant_a())
            .await
            .unwrap();
        let contexts = list_custody_contexts(&h.contexts_ks, &h.audit, "did:key:z6MkT", "t")
            .await
            .unwrap();
        let check = async |r: &KeyRecord| {
            require_key_of_context(&contexts, r, "tenant-a", &h.audit, "did:key:z6MkT", "t").await
        };
        assert!(
            check(&record("own", Some("tenant-a"), "m/26'/2'/1'/3'"))
                .await
                .is_ok()
        );
        for r in [
            record("vta-ctx", Some("vta"), "m/26'/2'/0'/3'"),
            record("child", Some("tenant-a/child"), "m/26'/2'/1'/0'/2'"),
            record(VTA_KEY, None, "m/26'/0'/0'/0'"),
        ] {
            let err = check(&r).await.unwrap_err();
            assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
        }
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 3);
    }

    /// An unreadable context row: the owner test cannot know whether it was the
    /// owner of a path, so the custody listing refuses, audited — and so does a
    /// release that needs it.
    #[tokio::test]
    async fn an_unreadable_context_row_fails_custody_closed() {
        let h = harness().await;
        let own = record("own", Some("tenant-a"), "m/26'/2'/1'/3'");
        h.keys_ks
            .insert(crate::keys::store_key("own"), &own)
            .await
            .unwrap();
        h.contexts_ks
            .insert_raw("ctx:broken", b"not json".to_vec())
            .await
            .unwrap();
        let err = list_custody_contexts(&h.contexts_ks, &h.audit, "did:key:z6MkT", "t")
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        assert_eq!(denied_rows(&h, CUSTODY_VIOLATION_ACTION).await.len(), 1);

        let acl_dir = tempfile::tempdir().unwrap();
        let acl_ks = Store::open(&StoreConfig {
            data_dir: acl_dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS)
        .keyspace(crate::keyspaces::ACL)
        .unwrap();
        let released = crate::operations::keys::get_key_secret(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &acl_ks,
            h.stores(),
            &h.engine,
            &h.audit,
            &claims(&["tenant-a"]),
            "own",
            crate::operations::keys::ExportChannel::Local("t"),
        )
        .await;
        let Err(err) = released else {
            panic!("no release without the whole context set");
        };
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        let rows = denied_rows(&h, CUSTODY_VIOLATION_ACTION).await;
        assert_eq!(rows.len(), 2, "the release's refusal is audited too");
        let release_row = rows
            .iter()
            .find(|r| r.actor == "did:key:z6MkTenant")
            .expect("the release's own refusal row");
        assert_eq!(release_row.channel.as_deref(), Some("t"));
        assert!(
            release_row
                .detail
                .as_deref()
                .is_some_and(|d| d.contains("could not be read")),
            "{release_row:?}"
        );
        assert!(
            h.audit_ks
                .prefix_iter_raw("log:")
                .await
                .unwrap()
                .iter()
                .all(|(_, v)| !String::from_utf8_lossy(v).contains("key.secret_export")),
            "nothing was released"
        );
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
                &h.engine,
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
        let Err(err) = crate::operations::vault::load_entry_signer(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.engine,
            &h.audit,
            VTA_KEY,
            "tenant-a",
            crate::operations::vault::EntrySigningPurpose::SignTrustTask,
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

    /// One path under two seeds is two keys, and the deletion of the second
    /// leaves what the first one's said.
    #[tokio::test]
    async fn deletions_at_one_path_of_two_seeds_are_both_kept() {
        let ts = crate::test_support::open_test_store().await;
        for (seed, public) in [(1, "zOne"), (2, "zTwo")] {
            let id = format!("did:web:h.example#key-{seed}");
            crate::keys::save_key_record(
                &ts.keys_ks,
                &id,
                "m/26'/2'/0'",
                KeyType::Ed25519,
                public,
                &id,
                Some("c"),
                Some(seed),
                crate::keys::KeyPurpose::DidVerificationMethod,
            )
            .await
            .unwrap();
            delete_key_record(&ts.keys_ks, &id).await.unwrap();
        }
        let mut kept: Vec<_> = vta_support::ties::all_keys(&ts.keys_ks)
            .await
            .unwrap()
            .into_iter()
            .map(|key| (key.seed_id, key.public_key))
            .collect();
        kept.sort();
        assert_eq!(kept.len(), 2, "{kept:?}");
        assert_eq!((kept[0].0, kept[1].0), (Some(1), Some(2)));
        assert!(
            path_tombstone(&ts.keys_ks, "m/26'/2'/0'")
                .await
                .unwrap()
                .is_some()
        );
    }
}
