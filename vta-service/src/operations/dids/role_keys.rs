//! Role keys of key-role identities — the store side (key-roles plan, step 5,
//! level 2), over the pure model in [`vta_key_roles::role_keys`].
//!
//! A key's life, as this module keeps it:
//!
//! 1. **Minted at preview time** ([`mint_pending`]): derived through
//!    [`key_custody::mint_role_key`] at a fresh path the VTA allocates under
//!    the context's base, and held in the plan as a [`PendingKey`] — its
//!    public half and its path, nothing else. No key record and no custodian
//!    record exist for it, so no `keys/*` door, signing door or resolver can
//!    reach it: it is unusable and unpublished (CONVENTIONS §6.1).
//! 2. **Activated when the plan is applied** ([`activate_and_complete`]): the
//!    claimed plan's keys get their key records and their custodian records
//!    ([`RoleBinding`], CONVENTIONS §2.1 item 6) in one batch, and only then is
//!    the plan spent. Only a [`ClaimedPlan`] activates, and only
//!    [`PlanStore::claim`] makes one, so a key is activated only for the caller
//!    who previewed it, the request it was previewed for and the version it was
//!    computed against (§6.1 items 1 – 3).
//! 3. **Destroyed with its plan otherwise** — the plan sweep
//!    ([`super::plans::sweep`]) calls [`key_custody::destroy_pending_role_keys`]
//!    before it drops the row.
//!
//! Custodian records live in the `keys` keyspace beside the key records, under
//! [`BINDING_PREFIX`], so a level-2 key and its record are in the VTA's own
//! backup together (VTI-KEY-112) and a restore brings both back.
//!
//! What the records then refuse is `keys/*`'s: `keys/export-secret`
//! (`neverExportable`), `keys/set-exportability` (`notPermittedForThisKey`) and
//! `keys/revoke` (`boundToIdentifier`) read [`binding`] (CONVENTIONS §5.5).
//!
//! Nothing is served yet: the first caller is `vta/dids/create/1.2`
//! (key-roles plan, step 7).

use chrono::Utc;
use vta_key_roles::plan::Plan;
use vta_key_roles::registry::registration_by_name;
use vta_key_roles::role_keys::{
    ExportPolicy, KeySlot, PendingKey, PendingMaterial, RoleBinding, RoleKeyRefusal,
    RoleKeyRequest, plan_mint,
};
use vta_key_roles::rotate::{KeySchedule, ScheduleSide};
use vta_key_roles::sdk_key_type;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::KeyPurpose;
use vta_sdk::specs::vta::dids::create::v1_3::IdentityKeyRole;
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use super::plans::{ClaimedPlan, PlanStore};
use crate::auth::AuthClaims;
use crate::keys::engine::KeyEngine;
use crate::keys::{KeyOrigin, KeyRecord, KeyStatus};
use crate::operations::key_custody;

/// The prefix of a custodian record in the `keys` keyspace:
/// `role_binding:<key id>`.
pub const BINDING_PREFIX: &str = "role_binding:";

fn binding_key(key_id: &str) -> String {
    format!("{BINDING_PREFIX}{key_id}")
}

/// The prefix of a key's place in a planned rotation in the `keys` keyspace:
/// `role_schedule:<key id>` ([`KeySchedule`], CONVENTIONS §10.2). Beside the
/// custodian record, so it is in the VTA's own backup with the key it
/// governs: a restore that brought the keys back without their schedule would
/// let a staged key sign early.
pub const SCHEDULE_PREFIX: &str = "role_schedule:";

fn schedule_key(key_id: &str) -> String {
    format!("{SCHEDULE_PREFIX}{key_id}")
}

/// What a planned rotation's schedule says of `key_id`, if it is on either
/// side of one.
///
/// A row this build cannot read is an error, never "no schedule": the key it
/// governs may be a staged key that must not sign yet, so the use gate fails
/// closed (VTI-KEY-074).
pub async fn schedule(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
) -> Result<Option<KeySchedule>, AppError> {
    let Some(raw) = keys_ks.get_raw(schedule_key(key_id)).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&raw).map(Some).map_err(|_| {
        AppError::Internal(format!(
            "the rotation schedule of {key_id} cannot be read; the key is not used while it stands"
        ))
    })
}

/// Every schedule naming a key of `did`'s `role`. A row this build cannot
/// read is an error: no rotation is planned past what cannot be read.
pub async fn schedules_for(
    keys_ks: &KeyspaceHandle,
    did: &str,
    role: &str,
) -> Result<Vec<KeySchedule>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in keys_ks.prefix_iter_raw(SCHEDULE_PREFIX).await? {
        let s: KeySchedule = serde_json::from_slice(&raw).map_err(|_| {
            AppError::Internal(
                "a rotation schedule cannot be read; no rotation is planned while it stands".into(),
            )
        })?;
        if s.did == did && s.role == role {
            out.push(s);
        }
    }
    Ok(out)
}

/// The prefix of a pending retirement in the `keys` keyspace:
/// `retire_pending:<key id>` → a [`RetirementMark`] naming the plan whose
/// signed entry removes the key and the identity it removes it from. Written
/// before that entry is held, and spent, as the key's record is retired, when
/// the plan is activated ([`activate_and_complete`]). Between the two the key
/// is out of force (`key_custody::require_key_in_force`): a crash after the
/// entry is published and before its keys are retired leaves the key refused,
/// never usable (R2.1, fail-safe).
///
/// Lifted ([`clear_pending_retirements`]) only where the plan's entry is known
/// never to be committed: the apply did not hold it (and the plan, read again,
/// holds no signed entry from another attempt), the reconciler hands back a
/// plan that signed nothing, the sweep reaps a plan, the host never took it,
/// it was superseded, or its identity is gone. A plan whose fate is unknown
/// (stalled, quarantined) keeps them: its keys stay refused until it is
/// adopted or discarded — availability is given up, never the rule.
///
/// A mark whose plan no longer exists — the `keys` keyspace is backed up and
/// `dids_plans` is not, so a restore brings marks without their plans; or a
/// crash between two writes — is **resolved** by the reconciler, every pass
/// and shortly after boot (`key_role_reconcile::resolve_orphaned_marks`): if
/// the identity's document no longer lists the key, its record is retired;
/// otherwise the mark is lifted. Offline, `vta key-roles marks list` shows
/// every mark and `vta key-roles marks lift <keyId>` lifts one whose plan is
/// gone, audited with `security_alert`.
pub const RETIRE_PENDING_PREFIX: &str = "retire_pending:";

/// What a [`RETIRE_PENDING_PREFIX`] row holds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetirementMark {
    /// The plan whose entry removes the key.
    pub preview_id: String,
    /// The identity (its log DID) the entry removes it from.
    pub did: String,
}

fn retire_pending_key(key_id: &str) -> String {
    format!("{RETIRE_PENDING_PREFIX}{key_id}")
}

/// Whether a pending retirement holds `key_id` (see [`RETIRE_PENDING_PREFIX`]).
/// Any row does, readable or not: an unreadable one refuses, as every other
/// unreadable row the gate reads does.
pub async fn retirement_pending(keys_ks: &KeyspaceHandle, key_id: &str) -> Result<bool, AppError> {
    Ok(keys_ks.get_raw(retire_pending_key(key_id)).await?.is_some())
}

/// Every pending retirement: the key id, and its mark (`None` if this build
/// cannot read it).
pub async fn pending_retirements(
    keys_ks: &KeyspaceHandle,
) -> Result<Vec<(String, Option<RetirementMark>)>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(RETIRE_PENDING_PREFIX)
        .await?
        .into_iter()
        .map(|(raw_key, value)| {
            let key_id =
                String::from_utf8_lossy(&raw_key[RETIRE_PENDING_PREFIX.len()..]).into_owned();
            (key_id, serde_json::from_slice(&value).ok())
        })
        .collect())
}

/// Spend the pending retirement of `key_id` only while it still names
/// `preview_id` — compare-and-set, so a mark a later plan wrote in the
/// meantime is never spent for an earlier one (#3244 fourth review) — and,
/// with `retire`, revoke the key's active record in the same write. `false`
/// when the mark, or the record, changed: nothing is written.
pub async fn resolve_mark(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    preview_id: &str,
    retire: bool,
) -> Result<bool, AppError> {
    let mark_key = retire_pending_key(key_id);
    let Some(raw) = keys_ks.get_raw(mark_key.clone()).await? else {
        return Ok(false);
    };
    match serde_json::from_slice::<RetirementMark>(&raw) {
        Ok(m) if m.preview_id == preview_id => {}
        _ => return Ok(false),
    }
    let mut batch = Batch::new();
    batch.require_unchanged(mark_key.clone(), raw.to_vec());
    batch.remove(mark_key);
    if retire {
        let record_key = crate::keys::store_key(key_id);
        if let Some(raw) = keys_ks.get_raw(record_key.clone()).await?
            && let Ok(mut record) = serde_json::from_slice::<KeyRecord>(&raw)
            && record.status == KeyStatus::Active
        {
            batch.require_unchanged(record_key.clone(), raw.to_vec());
            record.status = KeyStatus::Revoked;
            record.updated_at = Utc::now();
            batch.insert(record_key, &record)?;
        }
    }
    Ok(keys_ks.apply_batch(batch).await?.is_applied())
}

/// Lift the pending retirement of `key_id`, whatever it names.
pub async fn lift_pending_retirement(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
) -> Result<(), AppError> {
    keys_ks.remove(retire_pending_key(key_id)).await?;
    Ok(())
}

/// Mark, before its entry is held, every record `plan` will retire when it is
/// activated (see [`RETIRE_PENDING_PREFIX`]). The same scope as the
/// retirement itself ([`plan_removal_scope`]); a change whose material a
/// foreign record holds is refused here, before it is published, as it was
/// at preview.
pub async fn mark_pending_retirements(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
) -> Result<(), AppError> {
    let scope = plan_removal_scope(keys_ks, plan, did).await?;
    if !scope.foreign.is_empty() {
        return Err(refuse_foreign(did, &scope.foreign));
    }
    if scope.retire.is_empty() {
        return Ok(());
    }
    let mark = RetirementMark {
        preview_id: plan.preview_id.clone(),
        did: did.to_string(),
    };
    let mut batch = Batch::new();
    for (_, _, record) in &scope.retire {
        batch.insert(retire_pending_key(&record.key_id), &mark)?;
    }
    keys_ks.apply_batch(batch).await?;
    Ok(())
}

/// The rows of the pending retirements `preview_id` holds, for a batch to
/// remove.
async fn marks_of(keys_ks: &KeyspaceHandle, preview_id: &str) -> Result<Vec<Vec<u8>>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(RETIRE_PENDING_PREFIX)
        .await?
        .into_iter()
        .filter(|(_, value)| {
            serde_json::from_slice::<RetirementMark>(value)
                .is_ok_and(|m| m.preview_id == preview_id)
        })
        .map(|(raw_key, _)| raw_key.to_vec())
        .collect())
}

/// Lift the pending retirements of the plan `preview_id`, whose entry is
/// known never to be committed (see [`RETIRE_PENDING_PREFIX`]): the keys it
/// would have removed are still the identity's, and in force again.
pub async fn clear_pending_retirements(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
) -> Result<(), AppError> {
    let mut batch = Batch::new();
    for raw_key in marks_of(keys_ks, preview_id).await? {
        batch.remove(raw_key);
    }
    if !batch.is_empty() {
        keys_ks.apply_batch(batch).await?;
    }
    Ok(())
}

/// What [`mint_pending`] could not do.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MintError {
    /// The change asks for a key this VTA may not mint (CONVENTIONS §2.2,
    /// §2.3, §17); [`RoleKeyRefusal::code`] is the family code.
    #[error(transparent)]
    Refused(#[from] RoleKeyRefusal),
    /// The key store, or key custody.
    #[error(transparent)]
    Store(#[from] AppError),
}

/// Mint the keys a change needs, at `level`, under `context_id`'s base, as
/// pending keys for its plan (CONVENTIONS §6.1: generated or derived when the
/// preview is computed, so the approval binds the exact public key).
///
/// The whole set is checked before anything is minted, so a refusal mints
/// nothing. `auth` is the caller: key custody refuses it, audited, unless it
/// may act in `context_id`, before any path is allocated.
#[allow(clippy::too_many_arguments)]
pub async fn mint_pending(
    contexts_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    audit_sink: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    context_id: &str,
    level: KeyAssuranceLevel,
    requests: &[RoleKeyRequest],
) -> Result<Vec<PendingKey>, MintError> {
    let planned = plan_mint(level, requests)?;
    let mut pending = Vec::with_capacity(planned.len());
    for (request, _origin) in planned {
        let Some(key_type) = sdk_key_type(request.key_type) else {
            // `plan_mint` refused every type without a codec; kept so this
            // never mints under a guess if that changes.
            return Err(RoleKeyRefusal::UnsupportedKeyType {
                role: request.role.to_string(),
                key_type: request.key_type.to_string(),
            }
            .into());
        };
        let minted = key_custody::mint_role_key(
            contexts_ks,
            keys_ks,
            engine,
            audit_sink,
            auth,
            context_id,
            &key_type,
        )
        .await?;
        pending.push(PendingKey {
            role: request.role.to_string(),
            slot: request.slot,
            key_type: request.key_type,
            public_key_multibase: minted.public_key_multibase,
            material: PendingMaterial::Derived {
                context_id: minted.context_id,
                derivation_path: minted.derivation_path,
                seed_id: minted.seed_id,
            },
            label: None,
            switch: None,
        });
    }
    Ok(pending)
}

/// The custodian record of `key_id`, if it is a role key of an identity.
pub async fn binding(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
) -> Result<Option<RoleBinding>, AppError> {
    let Some(raw) = keys_ks.get_raw(binding_key(key_id)).await? else {
        return Ok(None);
    };
    // A custodian record this build cannot read still says the key is bound:
    // read as the most restrictive binding rather than as none, so an
    // unreadable row never re-opens an export (absence is most restrictive).
    Ok(Some(serde_json::from_slice(&raw).unwrap_or_else(|_| {
        RoleBinding {
            key_id: key_id.to_string(),
            did: String::new(),
            role: String::new(),
            slot: KeySlot::Current,
            assurance_level: KeyAssuranceLevel::Recoverable.number(),
            export: ExportPolicy {
                never_exportable: true,
                in_backups: false,
            },
            preview_id: String::new(),
            bound_at: 0,
        }
    })))
}

/// The custodian record of the key whose `publicKeyMultibase` is
/// `public_key`, with that key's record, if any key holding it is bound to a
/// role of any identity. For a door admitting only a key bound to none
/// (`key_custody::require_raise_key_use`), which knows the key by its public
/// half, not a record id.
pub async fn binding_for_public_key(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
) -> Result<Option<(RoleBinding, KeyRecord)>, AppError> {
    for (_, raw) in keys_ks.prefix_iter_raw(BINDING_PREFIX).await? {
        // Unreadable: bound to something this build cannot name, which is
        // not "unbound" — fail closed (VTI-KEY-074).
        let Ok(b) = serde_json::from_slice::<RoleBinding>(&raw) else {
            return Err(AppError::Internal(
                "a custodian record cannot be read; no unbound key is admitted while it stands"
                    .into(),
            ));
        };
        let Some(record) = keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&b.key_id))
            .await?
        else {
            continue;
        };
        if record.public_key == public_key {
            return Ok(Some((b, record)));
        }
    }
    Ok(None)
}

/// Every custodian record bound to `did`, with the key record it binds, in
/// key-id order (`vta/dids/keys/list`'s custody projection, CONVENTIONS §11).
///
/// A custodian record this build cannot read is skipped here rather than
/// read as restrictive: a listing states what it can attribute, and an
/// unreadable row names no identity.
pub async fn bindings_for(
    keys_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<(RoleBinding, Option<KeyRecord>)>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in keys_ks.prefix_iter_raw(BINDING_PREFIX).await? {
        let Ok(b) = serde_json::from_slice::<RoleBinding>(&raw) else {
            continue;
        };
        if b.did != did {
            continue;
        }
        let record = keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&b.key_id))
            .await?;
        out.push((b, record));
    }
    out.sort_by(|a, b| a.0.key_id.cmp(&b.0.key_id));
    Ok(out)
}

/// Whether any custodian record names `preview_id` as the plan that minted
/// it: a plan with bound keys was applied, and is never reaped.
pub async fn plan_has_bound_keys(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
) -> Result<bool, AppError> {
    for (_, raw) in keys_ks.prefix_iter_raw(BINDING_PREFIX).await? {
        match serde_json::from_slice::<RoleBinding>(&raw) {
            Ok(b) if b.preview_id == preview_id => return Ok(true),
            Ok(_) => {}
            // Unreadable: it might name this plan. Fail closed.
            Err(_) => return Ok(true),
        }
    }
    Ok(false)
}

/// What [`activate_and_complete`] could not do.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ActivateError {
    /// The claimed plan is for another identity than `did`.
    #[error("the plan is for another identity")]
    WrongIdentity,
    /// A key record or custodian record already exists for one of the plan's
    /// keys, and is not this plan's own from an earlier attempt.
    #[error("a key of this plan is already recorded: {0}")]
    AlreadyRecorded(String),
    /// The plan names a key this build cannot record.
    #[error("the plan holds a key this build cannot activate: {0}")]
    Unrecordable(String),
    /// The store.
    #[error(transparent)]
    Store(#[from] AppError),
}

/// Activate the claimed plan's pending keys as `did`'s and spend the plan
/// (CONVENTIONS §6.1 item 3, §2.1 item 6) — once the change they serve is
/// durable (R2.1): the handler publishes first, then calls this.
///
/// Every key gets its key record and its custodian record in one batch, then
/// the plan is completed. A crash between the two leaves the plan claimed,
/// never reapable, and a retry by the claimant finds its own records and goes
/// on (each key's records are recognised by their path and the plan's
/// `previewId`), so keys are never re-minted for the same plan.
pub async fn activate_and_complete(
    plans: &PlanStore<'_>,
    keys_ks: &KeyspaceHandle,
    claimed: ClaimedPlan,
    did: &str,
) -> Result<Vec<String>, ActivateError> {
    let plan = claimed.plan().clone();
    if let vta_key_roles::plan::PlanSubject::Identity { did: subject } = &plan.subject
        && subject != did
    {
        return Err(ActivateError::WrongIdentity);
    }
    let level = KeyAssuranceLevel::from_number(u64::from(plan.assurance_level))
        .ok_or_else(|| ActivateError::Unrecordable("an unknown assurance level".into()))?;
    // Built from fresh reads and applied compare-and-set. A record the batch
    // retires that changed underneath it (a label, a rename) fails the batch;
    // it is rebuilt from what is stored now rather than left to stall the plan
    // with its keys still active (#3244 review). A conflict on the plan's own
    // records is not resolved by a retry and is answered as before.
    const ATTEMPTS: usize = 3;
    for attempt in 1..=ATTEMPTS {
        let (batch, key_ids) = activation_batch(keys_ks, &plan, did, level).await?;
        if batch.is_empty() || keys_ks.apply_batch(batch).await?.is_applied() {
            plans.complete(claimed).await?;
            return Ok(key_ids);
        }
        tracing::warn!(
            preview_id = %plan.preview_id,
            attempt,
            "a plan's activation met a concurrent change to a record it writes; rebuilding it"
        );
    }
    Err(ActivateError::AlreadyRecorded(
        "a key of this plan was recorded concurrently".into(),
    ))
}

/// One attempt's batch for [`activate_and_complete`], from what is stored now.
async fn activation_batch(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    level: KeyAssuranceLevel,
) -> Result<(Batch, Vec<String>), ActivateError> {
    let plan = plan.clone();
    let now = Utc::now();
    let mut batch = Batch::new();
    let mut key_ids = Vec::with_capacity(plan.pending_keys.len());
    for key in &plan.pending_keys {
        let (record, bound) = records_for(&plan, key, did, level, now)?;
        let record_key = crate::keys::store_key(&record.key_id);
        let binding_row = binding_key(&record.key_id);
        match (
            keys_ks.get::<KeyRecord>(record_key.clone()).await?,
            binding(keys_ks, &record.key_id).await?,
        ) {
            (None, None) => {
                batch.require_absent(record_key.clone());
                batch.require_absent(binding_row.clone());
                batch.insert(record_key, &record)?;
                batch.insert(binding_row, &bound)?;
                if let Some(switch) = &key.switch {
                    schedule_switch(
                        keys_ks,
                        &plan,
                        key,
                        &record.key_id,
                        switch,
                        did,
                        now,
                        &mut batch,
                    )
                    .await?;
                }
            }
            // This plan's own, from an attempt that wrote them and then failed
            // to complete the plan.
            (Some(existing), Some(b))
                if existing.derivation_path == record.derivation_path
                    && existing.public_key == record.public_key
                    && b.preview_id == plan.preview_id => {}
            _ => return Err(ActivateError::AlreadyRecorded(record.key_id)),
        }
        key_ids.push(record.key_id);
    }
    // Every record of the material the change took out, or binds, goes with
    // it. A foreign holder was refused before the entry was published; one
    // met now (it appeared since) is alerted and left: the change is durable.
    let scope = plan_removal_scope(keys_ks, &plan, did).await?;
    for record in &scope.foreign {
        alert_foreign(record, did, "met after the change was published");
    }
    for (raw_key, value, record) in scope.retire {
        let mut retired = record;
        retired.status = KeyStatus::Revoked;
        retired.updated_at = now;
        batch.require_unchanged(raw_key.clone(), value);
        batch.insert(raw_key, &retired)?;
    }
    // The plan's pending retirements are spent with it: the records they
    // held are retired in this batch (or were, by an earlier attempt).
    for raw_key in marks_of(keys_ks, &plan.preview_id).await? {
        batch.remove(raw_key);
    }
    Ok((batch, key_ids))
}

/// Write, in `batch`, both sides of a planned rotation's switch (CONVENTIONS
/// §10.2): the successor `successor_id` is staged until the switch, and the
/// predecessor it replaces is retiring from it. The switch is fixed now, at
/// activation — after the change is published (R2.1) — and never before the
/// publishing change's cache horizon
/// ([`vta_key_roles::rotate::Switch::effective_activation`]).
///
/// The predecessor must be a key of the same identity and role. Its row is
/// written compare-and-set against what was read: a predecessor that was
/// itself the successor of an earlier, finished rotation has its row replaced.
#[allow(clippy::too_many_arguments)]
async fn schedule_switch(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    key: &PendingKey,
    successor_id: &str,
    switch: &vta_key_roles::rotate::Switch,
    did: &str,
    now: chrono::DateTime<Utc>,
    batch: &mut Batch,
) -> Result<(), ActivateError> {
    let role = key.role.clone();
    match binding(keys_ks, &switch.replaces).await? {
        Some(b) if b.did == did && b.role == role => {}
        _ => {
            return Err(ActivateError::Unrecordable(format!(
                "the key {} this rotation replaces is not a `{role}` key of {did}",
                switch.replaces
            )));
        }
    }
    let version = plan
        .prepared
        .as_ref()
        .and_then(|p| p.get("versionId"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            ActivateError::Unrecordable("a rotation activated with no published entry".into())
        })?;
    let published_at = now.timestamp();
    let switch_at = switch.effective_activation(published_at);
    let side = |key_id: &str, side: ScheduleSide, counterpart: &str| KeySchedule {
        key_id: key_id.to_string(),
        did: did.to_string(),
        role: role.clone(),
        rotation_id: plan.preview_id.clone(),
        side,
        counterpart: counterpart.to_string(),
        started_in_version_id: version.to_string(),
        cache_horizon_at: published_at.saturating_add(switch.horizon_secs),
        switch_at,
        overlap_until: switch.effective_overlap_until(switch_at),
        auto_retire: switch.auto_retire,
    };
    let successor_row = schedule_key(successor_id);
    batch.require_absent(successor_row.clone());
    batch.insert(
        successor_row,
        &side(successor_id, ScheduleSide::Successor, &switch.replaces),
    )?;
    let predecessor_row = schedule_key(&switch.replaces);
    match keys_ks.get_raw(predecessor_row.clone()).await? {
        Some(raw) => batch.require_unchanged(predecessor_row.clone(), raw),
        None => batch.require_absent(predecessor_row.clone()),
    };
    batch.insert(
        predecessor_row,
        &side(&switch.replaces, ScheduleSide::Predecessor, successor_id),
    )?;
    Ok(())
}

/// The context the plan mints its keys in: the identity's own.
fn plan_context(plan: &Plan) -> Option<&str> {
    plan.pending_keys.iter().find_map(|k| match &k.material {
        PendingMaterial::Derived { context_id, .. } => Some(context_id.as_str()),
        #[allow(unreachable_patterns)]
        _ => None,
    })
}

/// Whether `record` is named as a key this VTA derived for the identity
/// `did`: under `did`, derived, and in the identity's context when it is
/// known.
fn named_for(record: &KeyRecord, did: &str, context: Option<&str>) -> bool {
    record.origin == KeyOrigin::Derived
        && record
            .key_id
            .strip_prefix(did)
            .is_some_and(|rest| rest.starts_with('#'))
        && context.is_none_or(|c| record.context_id.as_deref() == Some(c))
}

/// A record of a key a change takes out of an identity, or binds, that the
/// identity does not hold: alerted wherever it is met.
fn alert_foreign(record: &KeyRecord, did: &str, why: &str) {
    tracing::error!(
        audit = true,
        security_alert = true,
        did,
        key_id = %record.key_id,
        context = record.context_id.as_deref().unwrap_or("-"),
        why,
        "a change to an identity names key material another record holds"
    );
}

/// What a change does to the stored records of the keys it takes out of an
/// identity (its `retireKey` / `revokeKey` changes) and of the material it
/// binds to a role (`keep`): see [`removal_scope`].
#[derive(Debug, Default)]
pub struct RemovalScope {
    /// The identity's own records of that material, retired with the change,
    /// each with its raw key and stored value for a compare-and-set.
    pub retire: Vec<(Vec<u8>, Vec<u8>, KeyRecord)>,
    /// Active records of that material the identity does not hold: another
    /// context's, an imported one, the VTA's own, another identity's. A
    /// change with any is refused before it is published.
    pub foreign: Vec<KeyRecord>,
}

/// The key material a `publicKeyMultibase` names: its decoded bytes (the
/// multicodec prefix and the key), whatever multibase base spells it. Two
/// spellings of one key — `z6Mk…` and a `u7QH…` re-encoding — are one
/// material (#3244 fourth review).
pub(crate) fn material(multibase_key: &str) -> Option<Vec<u8>> {
    multibase::decode(multibase_key)
        .ok()
        .map(|(_, bytes)| bytes)
        .filter(|b| !b.is_empty())
}

/// One key the identity holds: its derivation path, seed generation and
/// material.
struct OwnKey {
    path: String,
    seed_id: u32,
    material: Option<Vec<u8>>,
}

/// Which stored records hold the key material a change to `did` takes out
/// (`removed`: each `(verificationMethod, publicKeyMultibase)`) or binds to a
/// role (`pending`, `keep`'s kept key among them), and of those which are the
/// identity's own.
///
/// "When a key has been retired, it can't be used" (VTI-KEY-125), and a key
/// serves one role of one identity (VTI-KEY-071): every active record of the
/// material must go with the change, or the private key stays reachable under
/// it.
///
/// - **Material** is compared as decoded bytes, never as the string a
///   document spells it with; and the stored public key of every record the
///   change names by id joins it, so a re-encoded method cannot hide the
///   named record of the same key (#3244 fourth review).
/// - A record is the identity's own when it is named under `did`, derived and
///   of the identity's context; or when it is **another record of the same
///   secret**: derived, of the same context, at the same derivation path as
///   one of the identity's keys (compared parsed: `05'` is `5'`), and either of
///   equal material or of the same seed generation (`None` read as 0, as the
///   seed store reads it). That covers the named record `vta/webvh/dids/create`
///   leaves beside the `{did}#key-0` it writes (`signing_key_id`), and an
///   X25519 record at an Ed25519 key's path, whose secret is converted from
///   it (`vta-keys` `derive_x25519`). Nobody outside a super-admin can plant
///   one: the path is under the context's base, the VTA allocates it, and
///   `keys/create` refuses a path a retired record holds.
/// - Every other active record of the material is `foreign`: retiring it
///   would reach a key the identity does not hold (public keys are public, so
///   a document can name anyone's), and leaving it would leave the key
///   usable. Such a change is refused at preview, at apply and before its
///   entry is held, never published.
/// - Records bound to this identity's roles (the key `keep` binds, a
///   re-attempt's own records) are neither, even when named by id: step 10's
///   `keys/retire` / `keys/revoke`, which retire a bound key, must retire it
///   themselves.
pub async fn removal_scope(
    keys_ks: &KeyspaceHandle,
    did: &str,
    context: Option<&str>,
    removed: &[(String, String)],
    pending: &[PendingKey],
) -> Result<RemovalScope, AppError> {
    use std::collections::HashSet;
    let mut scope = RemovalScope::default();
    if removed.is_empty() && pending.is_empty() {
        return Ok(scope);
    }
    let in_context = |r: &KeyRecord| context.is_none_or(|c| r.context_id.as_deref() == Some(c));
    let bound_ids: HashSet<String> = pending
        .iter()
        .filter_map(|k| k.fragment().ok().map(|f| format!("{did}#{f}")))
        .collect();
    let mut own: Vec<OwnKey> = pending
        .iter()
        .filter_map(|k| match &k.material {
            PendingMaterial::Derived {
                context_id,
                derivation_path,
                seed_id,
            } if context.is_none_or(|c| c == context_id) => Some(OwnKey {
                path: derivation_path.clone(),
                seed_id: *seed_id,
                material: material(&k.public_key_multibase),
            }),
            _ => None,
        })
        .collect();
    let mut materials: HashSet<Vec<u8>> = removed
        .iter()
        .map(|(_, pk)| pk.as_str())
        .chain(pending.iter().map(|k| k.public_key_multibase.as_str()))
        .filter_map(material)
        .collect();

    // Every active record, read once; the ones the change names by id add
    // their stored material.
    let mut records = Vec::new();
    for (raw_key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        if record.status != KeyStatus::Active || bound_ids.contains(&record.key_id) {
            continue;
        }
        let by_id = removed.iter().any(|(vm, _)| *vm == record.key_id);
        let mat = material(&record.public_key);
        if by_id && let Some(m) = &mat {
            materials.insert(m.clone());
        }
        records.push((raw_key.to_vec(), value.to_vec(), record, mat, by_id));
    }

    // The records the change names, by id or material: bound ones aside,
    // the identity's own are retired and their keys join `own`.
    let mut rest = Vec::new();
    for (raw_key, value, record, mat, by_id) in records {
        let named = by_id || mat.as_ref().is_some_and(|m| materials.contains(m));
        if !named {
            rest.push((raw_key, value, record, mat, false));
            continue;
        }
        if let Some(b) = binding(keys_ks, &record.key_id).await? {
            if b.did != did {
                scope.foreign.push(record);
            }
            continue;
        }
        if named_for(&record, did, context) {
            own.push(OwnKey {
                path: record.derivation_path.clone(),
                seed_id: record.seed_id.unwrap_or(0),
                material: mat,
            });
            scope.retire.push((raw_key, value, record));
        } else {
            rest.push((raw_key, value, record, mat, true));
        }
    }

    // Every other record: another record of one of the identity's secrets
    // is retired; one the change named that is not is foreign.
    for (raw_key, value, record, mat, named) in rest {
        let same_secret = record.origin == KeyOrigin::Derived
            && in_context(&record)
            && !record.derivation_path.is_empty()
            && own.iter().any(|k| {
                crate::operations::key_custody::same_derivation_path(
                    &k.path,
                    &record.derivation_path,
                ) && ((k.material.is_some() && k.material == mat)
                    || k.seed_id == record.seed_id.unwrap_or(0))
            });
        if same_secret {
            match binding(keys_ks, &record.key_id).await? {
                Some(b) if b.did == did => {}
                Some(_) => scope.foreign.push(record),
                None => scope.retire.push((raw_key, value, record)),
            }
        } else if named {
            scope.foreign.push(record);
        }
    }
    Ok(scope)
}

/// The `(verificationMethod, publicKeyMultibase)` of each `retireKey` and
/// `revokeKey` of `plan`'s previewed changes.
fn plan_removals(plan: &Plan) -> Vec<(String, String)> {
    plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| matches!(c["op"].as_str(), Some("retireKey" | "revokeKey")))
        .filter_map(|c| {
            Some((
                c["verificationMethod"].as_str()?.to_string(),
                c["publicKeyMultibase"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            ))
        })
        .collect()
}

/// [`removal_scope`] of the change `plan` holds for `did`.
pub async fn plan_removal_scope(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
) -> Result<RemovalScope, AppError> {
    removal_scope(
        keys_ks,
        did,
        plan_context(plan),
        &plan_removals(plan),
        &plan.pending_keys,
    )
    .await
}

/// The refusal of a change whose key material another record holds
/// ([`RemovalScope::foreign`]), alerted. Names no record: they may be
/// another tenant's.
pub fn refuse_foreign(did: &str, foreign: &[KeyRecord]) -> AppError {
    for record in foreign {
        alert_foreign(record, did, "refused before it was published");
    }
    AppError::Conflict(format!(
        "{did}'s change takes out or binds key material another key record this VTA holds also holds \
         (another context's, an imported key, this VTA's own or another \
         identity's). Retiring it with the change would reach a key {did} does not hold, and \
         leaving it would leave the key usable, so the change is refused and nothing is \
         published. Remove the method naming that key from {did}'s document, or revoke the \
         other record, and preview again",
    ))
}

/// The key record and custodian record of one pending key, as `did`'s.
fn records_for(
    plan: &Plan,
    key: &PendingKey,
    did: &str,
    level: KeyAssuranceLevel,
    now: chrono::DateTime<Utc>,
) -> Result<(KeyRecord, RoleBinding), ActivateError> {
    let Some(reg) = registration_by_name(&key.role) else {
        return Err(ActivateError::Unrecordable(format!("role `{}`", key.role)));
    };
    let key_type = sdk_key_type(key.key_type)
        .ok_or_else(|| ActivateError::Unrecordable(format!("key type {}", key.key_type)))?;
    let fragment = key
        .fragment()
        .map_err(|e| ActivateError::Unrecordable(e.to_string()))?;
    let export = ExportPolicy::of(reg.role(), level);
    let PendingMaterial::Derived {
        context_id,
        derivation_path,
        seed_id,
    } = &key.material
    else {
        return Err(ActivateError::Unrecordable(format!(
            "a pending `{}` key held other than derived",
            key.role
        )));
    };
    let key_id = format!("{did}#{fragment}");
    let record = KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: key_id.clone(),
        derivation_path: derivation_path.clone(),
        key_type,
        status: KeyStatus::Active,
        public_key: key.public_key_multibase.clone(),
        label: Some(match (&key.label, key.slot) {
            (Some(label), _) => label.clone(),
            (None, KeySlot::Successor) => format!("{} successor", key.role),
            (None, _) => key.role.clone(),
        }),
        context_id: Some(context_id.clone()),
        seed_id: Some(*seed_id),
        // Explicit, not absent: an `attestation` or `update` key is
        // non-exportable from the moment it is minted (CONVENTIONS §5.5 item 1).
        exportable: export.never_exportable.then_some(false),
        origin: KeyOrigin::Derived,
        // VTI-KEY-021: a role key belongs to the identity's DID document. The
        // `update` role holds the identity's history; every other role is one
        // of its verification methods. Never an administrator's credential.
        purpose: Some(if reg.role() == IdentityKeyRole::Update {
            KeyPurpose::DidUpdate
        } else {
            KeyPurpose::DidVerificationMethod
        }),
        created_at: now,
        updated_at: now,
    };
    let bound = RoleBinding {
        key_id,
        did: did.to_string(),
        role: key.role.clone(),
        slot: key.slot,
        assurance_level: level.number(),
        export,
        preview_id: plan.preview_id.clone(),
        bound_at: now.timestamp(),
    };
    Ok((record, bound))
}

#[cfg(test)]
#[path = "role_keys_tests.rs"]
mod tests;
