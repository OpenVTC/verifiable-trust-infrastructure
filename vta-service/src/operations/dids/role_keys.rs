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
    let now = Utc::now();
    let mut batch = Batch::new();
    let mut key_ids = Vec::with_capacity(plan.pending_keys.len());
    // The records this batch already retires, so none is written twice.
    let mut retired_ids = std::collections::HashSet::new();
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
                retire_other_records(keys_ks, &record, now, &mut batch, &mut retired_ids).await?;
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
    retire_removed_records(keys_ks, &plan, now, &mut batch, &retired_ids).await?;
    if !batch.is_empty() && !keys_ks.apply_batch(batch).await?.is_applied() {
        return Err(ActivateError::AlreadyRecorded(
            "a key of this plan was recorded concurrently".into(),
        ));
    }
    plans.complete(claimed).await?;
    Ok(key_ids)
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

/// Retire, in `batch`, every other active record of `record`'s key material
/// that no role holds — `keep`'s level-1 record of the key it binds as
/// `operational`. A key serves one role of one identity (VTI-KEY-071), and an
/// unbound record passes `require_key_use` for any use, so the old key id
/// must not stay usable beside the bound one (#3238 review). Each is
/// compare-and-set against the record read.
async fn retire_other_records(
    keys_ks: &KeyspaceHandle,
    record: &KeyRecord,
    now: chrono::DateTime<Utc>,
    batch: &mut Batch,
    retired_ids: &mut std::collections::HashSet<String>,
) -> Result<(), ActivateError> {
    for (raw_key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(other) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        if other.key_id == record.key_id
            || other.public_key != record.public_key
            || other.status != vta_sdk::keys::KeyStatus::Active
            || retired_ids.contains(&other.key_id)
            || binding(keys_ks, &other.key_id).await?.is_some()
        {
            continue;
        }
        retired_ids.insert(other.key_id.clone());
        let mut retired = other;
        retired.status = vta_sdk::keys::KeyStatus::Revoked;
        retired.updated_at = now;
        batch.require_unchanged(raw_key.clone(), value);
        batch.insert(raw_key, &retired)?;
    }
    Ok(())
}

/// Retire, in `batch`, the records of every key the published change took
/// out of the identity — each `retireKey` or `revokeKey` of the plan's
/// previewed changes (an upgrade's `previousKeys: retire | revoke`, and step
/// 10's `keys/retire` / `keys/revoke`). "When a key has been retired, it can't
/// be used" (VTI-KEY-125): a record left `active` would pass every door that
/// reads the record, and an unbound one every use `require_key_use` admits.
///
/// Matched by key id (the method id), and by public key among records no
/// role holds — the level-1 record of the same material — never a bound
/// record: `keep` binds the single key's material as `operational`, and that
/// record stays. Each is compare-and-set against the record read, in the
/// batch that records the change, after the entry is durable (R2.1).
async fn retire_removed_records(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    now: chrono::DateTime<Utc>,
    batch: &mut Batch,
    retired_ids: &std::collections::HashSet<String>,
) -> Result<(), ActivateError> {
    let removed: Vec<(&str, &str)> = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| matches!(c["op"].as_str(), Some("retireKey" | "revokeKey")))
        .filter_map(|c| {
            Some((
                c["verificationMethod"].as_str()?,
                c["publicKeyMultibase"].as_str().unwrap_or_default(),
            ))
        })
        .collect();
    if removed.is_empty() {
        return Ok(());
    }
    for (raw_key, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
            continue;
        };
        if record.status != vta_sdk::keys::KeyStatus::Active || retired_ids.contains(&record.key_id)
        {
            continue;
        }
        let by_id = removed.iter().any(|(vm, _)| *vm == record.key_id);
        let by_material = !by_id
            && removed
                .iter()
                .any(|(_, pk)| !pk.is_empty() && *pk == record.public_key)
            && binding(keys_ks, &record.key_id).await?.is_none();
        if !(by_id || by_material) {
            continue;
        }
        let mut retired = record;
        retired.status = vta_sdk::keys::KeyStatus::Revoked;
        retired.updated_at = now;
        batch.require_unchanged(raw_key.clone(), value);
        batch.insert(raw_key, &retired)?;
    }
    Ok(())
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
