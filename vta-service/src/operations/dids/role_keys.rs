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

use std::time::SystemTime;
use vta_key_roles::plan::Plan;
use vta_key_roles::registry::registration_by_name;
use vta_key_roles::role_keys::{
    ExportPolicy, KeySlot, PendingKey, PendingMaterial, RoleBinding, RoleKeyRefusal,
    RoleKeyRequest, plan_mint,
};
use vta_key_roles::rotate::{KeySchedule, ScheduleSide};
use vta_key_roles::rotation_record::KeyRotationRecord;
use vta_key_roles::sdk_key_type;
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::KeyPurpose;
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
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

/// The prefix of a removed `messaging` key's **decryption hold** in the `keys`
/// keyspace: `role_hold:<key id>` ([`DecryptionHold`]; VTI-KEY-236,
/// CONVENTIONS §8 "The hold" and "`holdUntil`").
///
/// Written by the activation of the plan whose published entry removed the
/// key ([`activate_and_complete_reporting`]), in the batch that retires its
/// record, so the hold is recorded exactly when the removal is committed
/// locally and never without it (R2.1). Only for a key of the `messaging`
/// role, removed by a planned retirement (`retireKey`, never a revocation for
/// compromise), of an identity that had at least one holder of record when the
/// entry was published. Beside the key's record, so a restore never brings a
/// hold back without the record it governs.
///
/// The row is the **one** exception to "a retired or revoked key is refused
/// for every use" (VTI-KEY-236): until its `holdUntil`, the key's private half
/// may be released through `vta/contexts/secrets/2.0` to a holder of record
/// the row names, as `state: retiring`, for decryption only. No other door
/// reads it ([`crate::operations::key_custody`]'s `InForce::DecryptionHold`,
/// reached only from that release; `tests/it/decryption_hold_census.rs`).
pub const HOLD_PREFIX: &str = "role_hold:";

fn hold_key(key_id: &str) -> String {
    format!("{HOLD_PREFIX}{key_id}")
}

/// The prefix of the keys a published revocation for compromise revoked, and
/// that a service may hold, in the `keys` keyspace: `role_revoked:<previewId>`
/// ([`OwedRevocation`]). Written by the activation, in the batch that revokes
/// the records, so no revocation is committed without it; removed once the
/// holders' notice is on record
/// (`operations::did_webvh::revocation_notices`).
pub const REVOKED_PREFIX: &str = "role_revoked:";

/// Whether a holder outside this VTA can hold a key of `role`: never an
/// `attestation` or `update` key, which never leave the VTA (CONVENTIONS
/// §5.5, `ExportPolicy::never_exportable`), so a change to one strands
/// nobody.
pub fn holder_may_hold(role: IdentityKeyRole) -> bool {
    !ExportPolicy::of(role, KeyAssuranceLevel::RoleSeparated).never_exportable
}

/// Keys revoked for compromise whose holders have still to be told
/// (VTI-VTA-063). Names keys by id; no key material.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwedRevocation {
    /// The plan that revoked them.
    pub preview_id: String,
    /// The identity (its log DID).
    pub did: String,
    /// Who asked for the revocation.
    pub revoked_by: String,
    /// When it was committed here, epoch seconds.
    pub at: i64,
    pub revoked: Vec<OwedKey>,
    /// The keys the same entry published, for the roles a service may hold.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<OwedKey>,
    /// Whether it is on record that something holds the notice up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delay_audited: bool,
    /// Attempts that failed after the time a holder has to answer was over.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub late_failures: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One key of an [`OwedRevocation`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwedKey {
    pub key_id: String,
    /// Whether it is a `messaging` key; else `operational`.
    pub messaging: bool,
}

/// What the holders of `did`'s keys are owed for `plan`; `None` where it
/// revokes no key a service may hold.
fn owed_revocation(plan: &Plan, did: &str, now: i64) -> Option<OwedRevocation> {
    let keys = |op: &str| {
        let mut out: Vec<OwedKey> = Vec::new();
        for c in plan.preview["changes"].as_array().into_iter().flatten() {
            let role = serde_json::from_value::<IdentityKeyRole>(c["role"].clone());
            let (Ok(role), Some(id)) = (role, c["verificationMethod"].as_str()) else {
                continue;
            };
            if c["op"] == op && holder_may_hold(role) && !out.iter().any(|k| k.key_id == id) {
                out.push(OwedKey {
                    key_id: id.to_string(),
                    messaging: role == IdentityKeyRole::Messaging,
                });
            }
        }
        out
    };
    let revoked = keys("revokeKey");
    (!revoked.is_empty()).then(|| OwedRevocation {
        preview_id: plan.preview_id.clone(),
        did: did.to_string(),
        revoked_by: plan.caller.clone(),
        at: now,
        revoked,
        added: keys("addKey"),
        delay_audited: false,
        late_failures: 0,
    })
}

/// The [`OwedRevocation`]s kept.
#[derive(Debug, Default)]
pub struct Owed {
    /// Oldest first, each with its row as read for [`settle_revocation`].
    pub rows: Vec<(OwedRevocation, Vec<u8>)>,
    /// The rows that cannot be read, by key, and why. They are left.
    pub unread: Vec<(String, String)>,
}

/// Every [`OwedRevocation`].
pub async fn owed_revocations(keys_ks: &KeyspaceHandle) -> Result<Owed, AppError> {
    let mut out = Owed::default();
    for (key, raw) in keys_ks.prefix_iter_raw(REVOKED_PREFIX).await? {
        match serde_json::from_slice(&raw) {
            Ok(owed) => out.rows.push((owed, raw.to_vec())),
            Err(e) => out
                .unread
                .push((String::from_utf8_lossy(&key).into_owned(), e.to_string())),
        }
    }
    out.rows
        .sort_by(|(a, _), (b, _)| (a.at, &a.preview_id).cmp(&(b.at, &b.preview_id)));
    Ok(out)
}

/// Keep `owed` in place of the row `raw`, as a failed attempt left it.
pub async fn note_owed_revocation(
    keys_ks: &KeyspaceHandle,
    owed: &OwedRevocation,
    raw: Vec<u8>,
) -> Result<(), AppError> {
    let key = format!("{REVOKED_PREFIX}{}", owed.preview_id);
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), raw);
    batch.insert(key, owed)?;
    // Not applied: the row is gone, or was written again.
    let _ = keys_ks.apply_batch(batch).await?;
    Ok(())
}

/// The holders are to be told, or there is nobody to tell: remove the row
/// `raw`.
pub async fn settle_revocation(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
    raw: Vec<u8>,
) -> Result<(), AppError> {
    let key = format!("{REVOKED_PREFIX}{preview_id}");
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), raw);
    batch.remove(key);
    // Not applied: another pass removed it, or the activation wrote it again.
    let _ = keys_ks.apply_batch(batch).await?;
    Ok(())
}

/// A removed `messaging` key's decryption hold (see [`HOLD_PREFIX`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DecryptionHold {
    /// The key's record id.
    pub key_id: String,
    /// The identity (its log DID) the entry removed it from.
    pub did: String,
    /// The key's public half as the record held it when the hold was
    /// recorded: a record with other material is not the key this hold is
    /// for.
    pub public_key: String,
    /// The plan whose entry removed it.
    pub preview_id: String,
    /// Unix seconds: when the removing entry was committed as published.
    pub published_at: i64,
    /// Unix seconds: the end of the hold, the removing entry's cache horizon
    /// (`published_at` plus [`vta_key_roles::rotate::horizon_secs`] of the
    /// document it published; CONVENTIONS §10.1) plus the delivery wait, the
    /// time a message sent at that horizon can still wait at a mediator
    /// ([`vta_key_roles::rotate::delivery_wait_secs`]; §8). From then on the
    /// key is `retired` and refused for every use, decryption included.
    pub hold_until: i64,
    /// The `entryId`s of the identity's holders of record when the entry was
    /// published: the only parties the key is released to during the hold
    /// (VTI-KEY-236 item 2). An entry that became a holder later never held
    /// the key, and takes nothing.
    pub holders: Vec<String>,
}

impl DecryptionHold {
    /// Whether the hold still stands at `now` (Unix seconds).
    pub fn stands_at(&self, now: i64) -> bool {
        now < self.hold_until
    }

    /// Whether `entry_id` is a holder of record the hold was recorded for.
    pub fn names_holder(&self, entry_id: &str) -> bool {
        self.holders.iter().any(|h| h == entry_id)
    }
}

/// `key_id`'s recorded decryption hold, if one was recorded, whether or not it
/// still stands. A row this build cannot read is an error, never "no hold": a
/// caller that cannot read it releases nothing.
///
/// This is also the `holdUntil` a `retire` notice of
/// `vta/contexts/secrets/changed/0.2` states for the key (its producer and
/// consumer items: "the hold the agent recorded … when it published the change
/// that removed them").
pub async fn decryption_hold(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
) -> Result<Option<DecryptionHold>, AppError> {
    let Some(raw) = keys_ks.get_raw(hold_key(key_id)).await? else {
        return Ok(None);
    };
    serde_json::from_slice(&raw).map(Some).map_err(|_| {
        AppError::Internal(format!(
            "the decryption hold of {key_id} cannot be read; the key is released to no one while \
             it stands"
        ))
    })
}

/// What a removed `messaging` key's hold is recorded from (VTI-KEY-236 item
/// 1), as the publisher of the change knows it **before** it publishes: the
/// identity's holders of record, and the validity period and delivery wait of
/// the document in force. Snapshot into the plan's [`HOLD_HOLDERS_PREFIX`] row by
/// [`snapshot_holders`] before the entry is held for publication, so the
/// activation — by the request or, hours later, by the reconciler — names the
/// holders as they were at publication, never an entry that became one since.
#[derive(Debug, Clone, Default)]
pub struct RemovalHolds {
    holders: Vec<String>,
    ttl: Option<u32>,
    delivery_wait: i64,
}

/// The prefix of a plan's holder snapshot in the `keys` keyspace:
/// `role_hold_holders:<previewId>` ([`HolderSnapshot`]). Written by
/// [`snapshot_holders`] before the plan's entry is held for publication, read
/// and removed by the activation that records the plan's decryption holds,
/// and removed with the plan's pending retirements when the plan is dropped
/// unpublished ([`clear_pending_retirements`]); one left behind is swept once
/// its plan is gone ([`sweep_holds`]).
pub const HOLD_HOLDERS_PREFIX: &str = "role_hold_holders:";

fn hold_holders_key(preview_id: &str) -> String {
    format!("{HOLD_HOLDERS_PREFIX}{preview_id}")
}

/// The holders of record of a plan's identity, and the document's validity
/// period, as they stood before the plan's entry was published.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HolderSnapshot {
    /// The identity (its log DID).
    pub did: String,
    /// The holders' `entryId`s.
    pub holders: Vec<String>,
    /// The `ttl` in force at the head the entry follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// Seconds: the delivery wait of the document the entry follows and the
    /// one it publishes, whichever is longer (CONVENTIONS §8). A row written
    /// before this member existed reads as an unknown expiry.
    #[serde(default = "unknown_delivery_wait")]
    pub delivery_wait_secs: i64,
}

fn unknown_delivery_wait() -> i64 {
    vta_key_roles::rotate::UNKNOWN_DELIVERY_WAIT_SECS
}

/// Snapshot `holds` for `plan`, before its entry is held for publication
/// (VTI-KEY-236 item 1). Only where a hold can follow: a plan that retires
/// (`retireKey`) a key while the identity has a holder of record, and revokes
/// nothing for compromise. A snapshot already written (an earlier attempt of
/// the same plan, also before publication) stands.
pub async fn snapshot_holders(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    holds: &RemovalHolds,
) -> Result<(), AppError> {
    let retires = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["op"] == "retireKey");
    if holds.holders.is_empty() || !retires || is_compromise_plan(plan) {
        return Ok(());
    }
    let key = hold_holders_key(&plan.preview_id);
    let mut batch = Batch::new();
    batch.require_absent(key.clone());
    batch.insert(
        key,
        &HolderSnapshot {
            did: did.to_string(),
            holders: holds.holders.clone(),
            ttl: holds.ttl,
            delivery_wait_secs: holds
                .delivery_wait
                .max(vta_key_roles::rotate::delivery_wait_secs([plan
                    .preview
                    .get("document")])),
        },
    )?;
    // Not applied: a snapshot of an earlier attempt stands.
    let _ = keys_ks.apply_batch(batch).await?;
    Ok(())
}

/// Sweep the decryption-hold rows nothing reads any more (the plan sweep,
/// [`super::plans::sweep`]): a hold whose `holdUntil` has passed or whose key
/// record is gone (its context deleted), and a holder snapshot whose plan is
/// gone. Each removed compare-and-set against what was read. The count
/// removed.
pub async fn sweep_holds(
    keys_ks: &KeyspaceHandle,
    plans: &PlanStore<'_>,
    now: i64,
) -> Result<usize, AppError> {
    let mut removed = 0;
    for (raw_key, raw) in keys_ks.prefix_iter_raw(HOLD_PREFIX).await? {
        let done = match serde_json::from_slice::<DecryptionHold>(&raw) {
            Ok(hold) => {
                !hold.stands_at(now)
                    || keys_ks
                        .get_raw(crate::keys::store_key(&hold.key_id))
                        .await?
                        .is_none()
            }
            // Unreadable: it releases nothing (`decryption_hold` errs), and
            // is left for an operator to read.
            Err(_) => false,
        };
        if done {
            let mut batch = Batch::new();
            batch.require_unchanged(raw_key.to_vec(), raw.to_vec());
            batch.remove(raw_key.to_vec());
            if keys_ks.apply_batch(batch).await?.is_applied() {
                removed += 1;
            }
        }
    }
    for (raw_key, raw) in keys_ks.prefix_iter_raw(HOLD_HOLDERS_PREFIX).await? {
        let preview_id =
            String::from_utf8_lossy(&raw_key[HOLD_HOLDERS_PREFIX.len()..]).into_owned();
        if plans.get(&preview_id).await?.is_none()
            && plans.get_quarantined(&preview_id).await?.is_none()
        {
            let mut batch = Batch::new();
            batch.require_unchanged(raw_key.to_vec(), raw.to_vec());
            batch.remove(raw_key.to_vec());
            if keys_ks.apply_batch(batch).await?.is_applied() {
                removed += 1;
            }
        }
    }
    Ok(removed)
}

impl RemovalHolds {
    /// The holders of record of `did` (any DID naming the same identity), as
    /// the ACL keyspace lists them now, `ttl`, the `ttl` in force at the head,
    /// and the delivery wait of `document`, the head's own. Read before the entry is held for publication; an unreadable
    /// holder row is an error, and nothing is published.
    pub async fn read(
        acl_ks: &KeyspaceHandle,
        did: &str,
        ttl: Option<u32>,
        document: &serde_json::Value,
    ) -> Result<Self, AppError> {
        let mut holders: Vec<String> = vti_common::acl::list_secrets_holders(acl_ks)
            .await?
            .into_iter()
            .filter(|h| {
                vta_sdk::notifications::identity(&h.did) == vta_sdk::notifications::identity(did)
            })
            .map(|h| h.entry)
            .collect();
        holders.sort();
        holders.dedup();
        Ok(Self {
            holders,
            ttl,
            delivery_wait: vta_key_roles::rotate::delivery_wait_secs([Some(document)]),
        })
    }

    /// The holders this was read with.
    pub fn holders(&self) -> &[String] {
        &self.holders
    }
}

/// The `ttl` a published log entry states in its `parameters`, if it states
/// one (a did:webvh entry carries only the parameters it changes).
pub fn entry_ttl(log_entry: &str) -> Option<u32> {
    serde_json::from_str::<serde_json::Value>(log_entry)
        .ok()?
        .pointer("/parameters/ttl")?
        .as_u64()
        .and_then(|t| u32::try_from(t).ok())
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

/// The prefix of a planned rotation's durable record in the `keys` keyspace:
/// `rotation_record:<did>|<rotationId>` ([`KeyRotationRecord`], key-roles
/// plan, step 10f). Written when the rotation's phase-1 entry is activated and
/// closed when the entry ending it is, both after the entry is durable where
/// it is published (R2.1). History, not a gate: no key's use reads it. In the
/// `keys` keyspace, so it is in the VTA's own backup with the keys and
/// schedules it describes (`vta_keyspaces::BACKED_UP`). `|` never occurs in a
/// DID, so one identity's prefix is never another's.
pub const ROTATION_RECORD_PREFIX: &str = "rotation_record:";

fn rotation_record_prefix(did: &str) -> String {
    format!("{ROTATION_RECORD_PREFIX}{did}|")
}

/// The row of `did`'s rotation `rotation_id`.
pub fn rotation_record_key(did: &str, rotation_id: &str) -> String {
    format!("{}{rotation_id}", rotation_record_prefix(did))
}

/// Every rotation record of `did`, each with its raw row (for a
/// compare-and-set). A row this build cannot read, or one naming another
/// identity, is skipped and logged: a record is history, and a rotation it
/// would have described is then read as before records were kept.
async fn rotation_records_raw(
    keys_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<(Vec<u8>, Vec<u8>, KeyRotationRecord)>, AppError> {
    let mut out = Vec::new();
    for (key, raw) in keys_ks.prefix_iter_raw(rotation_record_prefix(did)).await? {
        match serde_json::from_slice::<KeyRotationRecord>(&raw) {
            Ok(r) if r.did == did => out.push((key.to_vec(), raw.to_vec(), r)),
            _ => tracing::warn!(
                did,
                "a rotation record cannot be read or names another identity; it is skipped"
            ),
        }
    }
    Ok(out)
}

/// Every rotation record of `did` (see [`rotation_records_raw`]).
pub async fn rotation_records_for(
    keys_ks: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<KeyRotationRecord>, AppError> {
    Ok(rotation_records_raw(keys_ks, did)
        .await?
        .into_iter()
        .map(|(_, _, r)| r)
        .collect())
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
/// it was superseded, or its identity is gone — except, for the hand-back and
/// the sweep, a revocation for compromise's ([`is_compromise_plan`]), which
/// are never lifted automatically: they outlive the plan as orphans (#3283
/// review, S1; *Conformance* item 1). A plan whose fate is unknown
/// (stalled, quarantined) keeps them: its keys stay refused until it is
/// adopted or discarded — availability is given up, never the rule.
///
/// A mark whose plan no longer exists — the `keys` keyspace is backed up and
/// `dids_plans` is not, so a restore brings marks without their plans; or a
/// crash between two writes — is **resolved** by the reconciler, every pass
/// and shortly after boot (`key_role_reconcile::resolve_orphaned_marks`): if
/// the identity's document no longer lists the key, its record is retired;
/// otherwise the mark is kept, alerted — never lifted automatically. A
/// level-1 rotation that replaces the key under its id releases it
/// (`release_replaced_key_mark`). Offline, `vta key-roles marks list` shows
/// every mark and `vta key-roles marks lift <keyId>` lifts one whose plan is
/// gone, audited with `security_alert`.
pub const RETIRE_PENDING_PREFIX: &str = "retire_pending:";

/// The audit action of a revocation (CONVENTIONS §12): every outcome of
/// `vta/dids/keys/revoke`, and each record outside the identity a revocation
/// for compromise revoked with it ([`audit_compromised_revoked`]).
pub const DID_KEYS_REVOKE_ACTION: &str = "did.keys.revoke";

/// What a [`RETIRE_PENDING_PREFIX`] row holds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetirementMark {
    /// The plan whose entry removes the key.
    pub preview_id: String,
    /// The identity (its log DID) the entry removes it from.
    pub did: String,
    /// Unix seconds, read just before the mark was written: from then on the
    /// key is out of force. Absent on a mark an earlier build wrote, which is
    /// read as "not known", never as early (see [`end_schedules`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marked_at: Option<i64>,
    /// Other plans that hold the same key out of force, each by its own claim
    /// (#3279 re-review, R7). A mark is never overwritten by a plan that does
    /// not own it, and a plan releasing its claim leaves the others': the key
    /// is back in force only when no plan holds it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<MarkOwner>,
}

/// One plan's claim on a [`RetirementMark`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MarkOwner {
    /// The plan.
    pub preview_id: String,
    /// The identity (its log DID) the plan's entry removes the key from.
    pub did: String,
    /// Unix seconds, read just before the claim was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub marked_at: Option<i64>,
}

impl RetirementMark {
    /// Every plan holding the key, the first claim first.
    pub fn owners(&self) -> Vec<MarkOwner> {
        std::iter::once(MarkOwner {
            preview_id: self.preview_id.clone(),
            did: self.did.clone(),
            marked_at: self.marked_at,
        })
        .chain(self.also.iter().cloned())
        .collect()
    }

    /// The claim of `preview_id`, if it holds the key.
    pub fn owner(&self, preview_id: &str) -> Option<MarkOwner> {
        self.owners()
            .into_iter()
            .find(|o| o.preview_id == preview_id)
    }

    /// Whether `preview_id` holds the key.
    pub fn owned_by(&self, preview_id: &str) -> bool {
        self.owner(preview_id).is_some()
    }

    /// The mark with `preview_id`'s claim released: `None` when it was the
    /// last, and the key is in force again.
    pub fn without(&self, preview_id: &str) -> Option<RetirementMark> {
        let mut rest = self
            .owners()
            .into_iter()
            .filter(|o| o.preview_id != preview_id);
        let first = rest.next()?;
        Some(RetirementMark {
            preview_id: first.preview_id,
            did: first.did,
            marked_at: first.marked_at,
            also: rest.collect(),
        })
    }
}

/// Release `preview_id`'s claim on the mark at `raw_key` (read as `raw`) in
/// `batch`, compare-and-set: the row goes when no plan holds it any more.
fn release_in(
    batch: &mut Batch,
    raw_key: Vec<u8>,
    raw: Vec<u8>,
    mark: &RetirementMark,
    preview_id: &str,
) -> Result<(), AppError> {
    batch.require_unchanged(raw_key.clone(), raw);
    match mark.without(preview_id) {
        None => {
            batch.remove(raw_key);
        }
        Some(rest) => {
            batch.insert(raw_key, &rest)?;
        }
    }
    Ok(())
}

/// How long before a rotation's switch a successor must have gone out of
/// force for an abort to give the role back its predecessor
/// ([`end_schedules`]): the mark's time is read just before it is written,
/// and this covers the write.
pub const MARK_SLACK_SECS: i64 = 5;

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

/// Spend `preview_id`'s claim on the pending retirement of `key_id` only while
/// the mark still holds it — compare-and-set, any other plan's claim left
/// (#3279 re-review, R7), so a mark a later plan wrote in the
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
    let mark = match serde_json::from_slice::<RetirementMark>(&raw) {
        Ok(m) if m.owned_by(preview_id) => m,
        _ => return Ok(false),
    };
    let mut batch = Batch::new();
    release_in(
        &mut batch,
        mark_key.as_bytes().to_vec(),
        raw.to_vec(),
        &mark,
        preview_id,
    )?;
    if retire {
        let record_key = crate::keys::store_key(key_id);
        if let Some(raw) = keys_ks.get_raw(record_key.clone()).await?
            && let Ok(mut record) = serde_json::from_slice::<KeyRecord>(&raw)
            && record.status == KeyStatus::Active
        {
            batch.require_unchanged(record_key.clone(), raw.to_vec());
            record.status = KeyStatus::Revoked;
            record.updated_at = crate::clock::now();
            batch.insert(record_key, &record)?;
        }
    }
    Ok(keys_ks.apply_batch(batch).await?.is_applied())
}

/// Why [`orphaned_mark`] will not let a mark be lifted offline.
#[derive(Debug)]
#[non_exhaustive]
pub enum OfflineLiftRefusal {
    /// No pending retirement holds the key.
    Absent,
    /// A plan that holds the key still exists, and settles its own claim.
    PlanExists(String),
}

/// A pending retirement every claim of which is an orphan, as read: what
/// [`lift_orphaned_mark`] lifts, compare-and-set.
#[derive(Debug)]
pub struct OrphanedMark {
    raw: Vec<u8>,
    /// The mark, `None` if this build cannot read it.
    pub mark: Option<RetirementMark>,
}

/// The pending retirement of `key_id`, if no plan that holds it still exists
/// (the break-glass `vta key-roles marks lift`). Every owner is checked, not
/// only the first: a key a live plan also holds — a revocation for compromise
/// in flight, or kept by `settle` — stays out of force (#3279 third review,
/// S1). A mark this build cannot read names no plan, and may be lifted.
pub async fn orphaned_mark(
    keys_ks: &KeyspaceHandle,
    plans: &PlanStore<'_>,
    key_id: &str,
) -> Result<Result<OrphanedMark, OfflineLiftRefusal>, AppError> {
    let Some(raw) = keys_ks.get_raw(retire_pending_key(key_id)).await? else {
        return Ok(Err(OfflineLiftRefusal::Absent));
    };
    let mark = serde_json::from_slice::<RetirementMark>(&raw).ok();
    if let Some(m) = &mark {
        for owner in m.owners() {
            if plans.get(&owner.preview_id).await?.is_some()
                || plans.get_quarantined(&owner.preview_id).await?.is_some()
            {
                return Ok(Err(OfflineLiftRefusal::PlanExists(owner.preview_id)));
            }
        }
    }
    Ok(Ok(OrphanedMark {
        raw: raw.to_vec(),
        mark,
    }))
}

/// Lift `orphan` — every claim on it an orphan — only while the row is as
/// [`orphaned_mark`] read it: a claim a plan added meanwhile is never lifted
/// with it. `false` when it changed, and nothing is written.
pub async fn lift_orphaned_mark(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    orphan: &OrphanedMark,
) -> Result<bool, AppError> {
    let key = retire_pending_key(key_id);
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), orphan.raw.clone());
    batch.remove(key);
    Ok(keys_ks.apply_batch(batch).await?.is_applied())
}

/// Lift `plan`'s own claims on pending retirements, once its entry is known
/// never to be committed — unless its change revokes a key for compromise
/// ([`is_compromise_plan`]): from that revocation's approval the key is used
/// for nothing (*Conformance* item 1), so its claims are left to outlive the
/// plan as orphans, which `resolve_orphaned_marks` keeps while the identity
/// lists the key and revokes once it does not (#3283 review, S1; re-review,
/// L1). The one rule for every automatic path that drops a plan: the sweep's
/// reap and the reconciler's supersedes. `true` when the claims were lifted.
pub async fn lift_unless_compromise(
    keys_ks: &KeyspaceHandle,
    plan: &vta_key_roles::plan::Plan,
) -> Result<bool, AppError> {
    if is_compromise_plan(plan) {
        tracing::warn!(
            security_alert = true,
            preview_id = %plan.preview_id,
            "a revocation for compromise was dropped before its entry was committed; its keys \
             stay out of force (vta key-roles marks list)"
        );
        return Ok(false);
    }
    clear_pending_retirements(keys_ks, &plan.preview_id).await?;
    Ok(true)
}

/// Release the pending retirement of `key_id` once a level-1 rotation
/// (`webvh/dids/rotate-keys`) has replaced the key under that id: the
/// material it held out of force is now only in the revoked history copy the
/// rotation wrote (`<id>@<prior version>`), and the id names the successor,
/// which the mark must not hold out of force (#3283 review, S1). This is the
/// recovery the reconciler names for a set-aside raise. Compare-and-set
/// against the row as read. Unbounded (`None`), every claim goes: the
/// rotation runs (normally) under the identity's update lock and is refused
/// while any plan for it is in flight
/// (`refuse_in_flight`), and the material every claim held out of force is
/// revoked in the history copy, whatever becomes of the plans. The released mark, if any.
///
/// `written_no_later_than` bounds which claims go, for every release the boot
/// recovery makes (#3283 final review, V1; #3286 review, L1). The staging
/// record can survive into a serving VTA (a promotion that failed in-process,
/// or a boot whose recovery failed), and a claim written since it was staged
/// — a revocation for compromise of the successor, approved meanwhile — is a
/// new, legitimate one that must stay: on the successor's id once it is
/// installed, and on the method id (marks are by id) even while the replaced
/// record still holds it. So only claims whose `markedAt` is no later than
/// the bound (the staging record's time) are released. A claim of unknown
/// time, or a row that cannot be read, is kept, alerted: the key stays out of
/// force rather than risk returning an approved-compromised one to it.
///
/// The bound assumes this VTA's wall clock never runs backwards between the
/// staging and a later claim: an NTP step, a VM snapshot resume, or a `keys`
/// backup restored onto a node whose clock is behind could date a later
/// claim before the staging and release it (#3286 review, L2). Matching
/// claims by the material they hold out of force would not depend on the
/// clock; it needs that material recorded in each claim, and is a follow-up.
///
/// `None` releases every claim: only the release `promote` makes right after
/// installing the successor, normally under the identity's update lock,
/// before anything can mark it. (A request dropped while its write task runs
/// lets `promote` finish without the lock; marking the successor in that
/// window would need a whole preview, approval and apply; #3286 review, N1.)
#[cfg(feature = "webvh")] // the level-1 rotation, its one caller
pub async fn release_replaced_key_mark(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    written_no_later_than: Option<i64>,
) -> Result<Option<Vec<u8>>, AppError> {
    let key = retire_pending_key(key_id);
    let Some(raw) = keys_ks.get_raw(key.clone()).await? else {
        return Ok(None);
    };
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), raw.to_vec());
    let kept: Vec<MarkOwner> = match written_no_later_than {
        None => Vec::new(),
        Some(bound) => {
            let Ok(mark) = serde_json::from_slice::<RetirementMark>(&raw) else {
                tracing::error!(
                    security_alert = true,
                    key_id,
                    "a pending retirement on a rotated key cannot be read; it is kept, and the \
                     key stays out of force (vta key-roles marks list)"
                );
                return Ok(None);
            };
            let owners = mark.owners();
            let kept: Vec<MarkOwner> = owners
                .iter()
                .filter(|o| o.marked_at.is_none_or(|at| at > bound))
                .cloned()
                .collect();
            if !kept.is_empty() {
                tracing::error!(
                    security_alert = true,
                    key_id,
                    kept = ?kept.iter().map(|o| &o.preview_id).collect::<Vec<_>>(),
                    "claims on a rotated key written after its rotation staged, or at an unknown \
                     time, are kept: the key stays out of force (vta key-roles marks list)"
                );
            }
            if kept.len() == owners.len() {
                return Ok(None);
            }
            kept
        }
    };
    let mut rest = kept.into_iter();
    match rest.next() {
        None => {
            batch.remove(key);
        }
        Some(first) => {
            batch.insert(
                key,
                &RetirementMark {
                    preview_id: first.preview_id,
                    did: first.did,
                    marked_at: first.marked_at,
                    also: rest.collect(),
                },
            )?;
        }
    }
    if !keys_ks.apply_batch(batch).await?.is_applied() {
        return Err(AppError::Conflict(format!(
            "the pending retirement of {key_id} changed while its replaced key was released"
        )));
    }
    tracing::warn!(
        security_alert = true,
        key_id,
        "a pending retirement was released: a level-1 rotation replaced its key, whose \
         material is now only in the revoked history copy"
    );
    Ok(Some(raw.to_vec()))
}

/// Lift the pending retirement of `key_id`, whatever it names: a test's
/// stand-in for the operator's lift. Never for the running VTA, which gives up
/// only its own plan's claim on a mark ([`release_in`]), nor for the
/// break-glass `vta key-roles marks lift`, which lifts only a mark every
/// claim of which is an orphan ([`lift_orphaned_mark`]; #3279 final review).
#[cfg(test)]
pub(crate) async fn lift_pending_retirement(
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
///
/// `compromise` is the change's purpose: a revocation for compromise is never
/// refused by the timing guard of a routine abort ([`refuse_late_abort`];
/// VTI-KEY-182, #3275 review N3/L4). Its rotation is aborted outright, and a
/// role it would leave empty was given a replacement at preview.
pub async fn mark_pending_retirements(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    compromise: bool,
) -> Result<(), AppError> {
    #[cfg(test)]
    if crate::operations::key_custody::test_hooks::should_fail("mark-retirements", &plan.preview_id)
    {
        return Err(AppError::Conflict("injected: the mark is refused".into()));
    }
    let mut scope = plan_removal_scope(keys_ks, plan, did).await?;
    // A revocation for compromise takes every active record of the revoked
    // material with it, whoever holds it: refusing would hand the key's
    // holder a veto over its own revocation — import it anywhere and the
    // revocation stops — and leaving it would leave the key usable (#3279
    // review, M1; VTI-KEY-182, VTI-KEY-125).
    // Only `vta/dids/keys/revoke`: a key-role identity's key, which this VTA
    // minted. An upgrade's `previousKeys: revoke` names level-1 methods that
    // may have come from anywhere, and is still refused by a foreign record
    // (#3279 re-review, R3).
    let compromised = if compromise && takes_foreign_records(plan) {
        scope
            .take_compromised(keys_ks, did, &plan_revoked_keys(plan))
            .await?
    } else {
        Vec::new()
    };
    if let Some(refusal) = scope.refusal(did) {
        return Err(refusal);
    }
    if scope.retire.is_empty() && compromised.is_empty() {
        return Ok(());
    }
    let marked_at = crate::clock::now_secs();
    #[cfg(test)]
    let marked_at = marked_at.saturating_add(mark_clock_skew(&plan.preview_id));
    if !compromise {
        refuse_late_abort(keys_ks, plan, did, marked_at).await?;
    }
    for record in &compromised {
        alert_foreign(
            record,
            did,
            "out of force with the revocation for compromise of that material, and revoked with it",
        );
    }
    let ids: Vec<&str> = scope
        .retire
        .iter()
        .map(|(_, _, r)| r.key_id.as_str())
        .chain(compromised.iter().map(|r| r.key_id.as_str()))
        .collect();
    mark_keys_pending_retirement(keys_ks, &plan.preview_id, did, &ids, marked_at).await
}

/// The `previewId` prefix of the marks a `did:webs` role-key rotation writes
/// (`did_webs::lifecycle::rotate_did_webs_role_keys`): the rotation staged in
/// the identity's record owns them, and its commit or its discard resolves
/// them — never the orphaned-mark reconciler, which knows only `did:webvh`
/// plans (VTI-KEY-125).
pub const WEBS_ROLE_ROTATION_PREFIX: &str = "did:webs-role-rotation:";

/// Hold each of `ids` out of force for `preview_id`, an entry that removes it
/// from `did`, as of `marked_at` (see [`RETIRE_PENDING_PREFIX`]).
///
/// # Errors
/// A store failure, or the marks changing under three attempts in a row.
pub async fn mark_keys_pending_retirement(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
    did: &str,
    ids: &[&str],
    marked_at: i64,
) -> Result<(), AppError> {
    let ours = MarkOwner {
        preview_id: preview_id.to_string(),
        did: did.to_string(),
        marked_at: Some(marked_at),
    };
    // Each mark is written compare-and-set: absent, it is this plan's; held
    // by another plan, this plan's claim joins it, never replacing it (#3279
    // re-review, R7); already this plan's (a resumed apply), it stands, its
    // first time kept. A mark this build cannot read is left: it refuses the
    // key already.
    const ATTEMPTS: usize = 3;
    for _ in 0..ATTEMPTS {
        let mut batch = Batch::new();
        for id in ids {
            let key = retire_pending_key(id);
            match keys_ks.get_raw(key.clone()).await? {
                None => {
                    batch.require_absent(key.clone());
                    batch.insert(
                        key,
                        &RetirementMark {
                            preview_id: ours.preview_id.clone(),
                            did: ours.did.clone(),
                            marked_at: ours.marked_at,
                            also: Vec::new(),
                        },
                    )?;
                }
                Some(raw) => match serde_json::from_slice::<RetirementMark>(&raw) {
                    Ok(m) if m.owned_by(&ours.preview_id) => {}
                    Ok(mut m) => {
                        batch.require_unchanged(key.clone(), raw.to_vec());
                        m.also.push(ours.clone());
                        batch.insert(key, &m)?;
                    }
                    Err(_) => {}
                },
            }
        }
        if batch.is_empty() || keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
    }
    Err(AppError::Conflict(
        "the pending retirements of this change's keys changed meanwhile; send the request again"
            .into(),
    ))
}

/// Seconds added to the clock [`mark_pending_retirements`] reads for one
/// plan: a test's stand-in for an apply that stalled between its judgement
/// and its mark (#3275 review, T1, T3).
#[cfg(test)]
pub(crate) static MARK_CLOCK_SKEW: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, i64>>,
> = std::sync::LazyLock::new(Default::default);

#[cfg(test)]
fn mark_clock_skew(preview_id: &str) -> i64 {
    MARK_CLOCK_SKEW
        .lock()
        .ok()
        .and_then(|m| m.get(preview_id).copied())
        .unwrap_or(0)
}

/// How long before a rotation's switch an abort must be marked
/// ([`refuse_late_abort`]): the successor must go out of force while it is
/// still `staged`, so the predecessor is given back however late the entry is
/// published ([`end_schedules`], which needs the mark [`MARK_SLACK_SECS`]
/// before the switch). `vta/dids/keys/retire` applies the same margin when it
/// judges the request (`key_roles_retire::ABORT_BEFORE_SWITCH_SECS`).
pub const ABORT_BEFORE_SWITCH_SECS: i64 = 60;

/// Refuse to mark the retirement of a rotation's successor that is about to
/// switch in, or has switched in, while the role would be left with no key in
/// use — re-checked here, just before the mark is written at `marked_at`,
/// since the request judged it before its apply waited on the identity's
/// lock, signed and read what it needed (#3272 review).
///
/// - Before the switch, at least [`ABORT_BEFORE_SWITCH_SECS`] must remain:
///   nearer, the mark could land within [`MARK_SLACK_SECS`] of the switch
///   (or past it) and the abort would keep the predecessor out of use.
/// - At or past the switch, the predecessor is `retiring` and stays so
///   (VTI-KEY-122), so another key of the role must still be in use
///   (`vta/dids:wouldEmptyRole`, which the request checks too): one bound to
///   the identity's role, in force, and not taken out by this plan.
///
/// A plan that takes out no successor is not affected. Nothing is written.
///
/// Never for a revocation for compromise (`ChangePurpose::CompromiseRevocation`):
/// it is never blocked (VTI-KEY-182), so [`mark_pending_retirements`] skips
/// this for one (#3275 review, L4): `vta/dids/keys/revoke` of a staged or
/// overlapping successor aborts its rotation however near or past the switch,
/// and mints a replacement where the role would be left with no key in use.
async fn refuse_late_abort(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    marked_at: i64,
) -> Result<(), AppError> {
    let removed: std::collections::HashSet<String> =
        plan_removals(plan).into_iter().map(|(id, _)| id).collect();
    for key_id in &removed {
        let Some(s) = schedule(keys_ks, key_id).await? else {
            continue;
        };
        if s.did != did || s.side != ScheduleSide::Successor {
            continue;
        }
        if marked_at < s.switch_at {
            if s.switch_at - marked_at < ABORT_BEFORE_SWITCH_SECS {
                return Err(AppError::Conflict(format!(
                    "the rotation {} switches to {key_id} in {} seconds, too soon to abort it \
                     before the switch; nothing was published. Send the request again after the \
                     switch, when the role must keep another key in use",
                    s.rotation_id,
                    s.switch_at - marked_at
                )));
            }
            continue;
        }
        let mut in_use = false;
        for (bound, _) in bindings_for(keys_ks, did).await? {
            if removed.contains(&bound.key_id) || bound.role != s.role {
                continue;
            }
            if key_custody::key_out_of_force(keys_ks, &bound.key_id)
                .await
                .is_none()
            {
                in_use = true;
                break;
            }
        }
        if !in_use {
            return Err(AppError::Conflict(format!(
                "the rotation {} has switched to {key_id}, so its predecessor is retiring and \
                 never used again (VTI-KEY-122); retiring {key_id} now would leave {did}'s `{}` \
                 role with no key in use. Nothing was published",
                s.rotation_id, s.role
            )));
        }
    }
    Ok(())
}

/// The pending retirements `preview_id` holds a claim on: each row's key,
/// value and mark, for a batch to release ([`release_in`]).
async fn marks_of(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
) -> Result<Vec<(Vec<u8>, Vec<u8>, RetirementMark)>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(RETIRE_PENDING_PREFIX)
        .await?
        .into_iter()
        .filter_map(|(raw_key, value)| {
            serde_json::from_slice::<RetirementMark>(&value)
                .ok()
                .filter(|m| m.owned_by(preview_id))
                .map(|m| (raw_key.to_vec(), value.to_vec(), m))
        })
        .collect())
}

/// Lift the pending retirements of the plan `preview_id`, whose entry is
/// known never to be committed (see [`RETIRE_PENDING_PREFIX`]): the keys it
/// would have removed are still the identity's, and in force again.
pub async fn clear_pending_retirements(
    keys_ks: &KeyspaceHandle,
    preview_id: &str,
) -> Result<(), AppError> {
    #[cfg(test)]
    if crate::operations::key_custody::test_hooks::should_fail("clear-retirements", preview_id) {
        return Err(AppError::Internal(
            "injected: the marks cannot be cleared".into(),
        ));
    }
    // Only this plan's claims: a key another plan also holds stays out of
    // force (#3279 re-review, R7).
    for _ in 0..3 {
        let mut batch = Batch::new();
        for (raw_key, raw, mark) in marks_of(keys_ks, preview_id).await? {
            release_in(&mut batch, raw_key, raw, &mark, preview_id)?;
        }
        // Its holder snapshot goes too: the plan publishes nothing.
        let snapshot = hold_holders_key(preview_id);
        if let Some(raw) = keys_ks.get_raw(snapshot.clone()).await? {
            batch.require_unchanged(snapshot.clone(), raw.to_vec());
            batch.remove(snapshot);
        }
        if batch.is_empty() || keys_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
    }
    Err(AppError::Conflict(
        "the pending retirements changed while they were being lifted; the next pass lifts them"
            .into(),
    ))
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

/// Whether every key bound by the plan `preview_id` was only ever staged for a
/// holder ([`stage_for_holder`]): published by no version, or destroyed since.
/// `false` where one of its keys is anything else, or cannot be read: the plan
/// was applied. The keys are not the plan's to destroy; the pass over the
/// delivered rotations does (`did_webvh::key_roles_held`).
pub async fn only_staged_by(keys_ks: &KeyspaceHandle, preview_id: &str) -> Result<bool, AppError> {
    for (_, raw) in keys_ks.prefix_iter_raw(BINDING_PREFIX).await? {
        let Ok(b) = serde_json::from_slice::<RoleBinding>(&raw) else {
            return Ok(false);
        };
        if b.preview_id != preview_id {
            continue;
        }
        let unpublished = match schedule(keys_ks, &b.key_id).await? {
            Some(s) => s.is_unpublished(),
            None => keys_ks
                .get::<KeyRecord>(crate::keys::store_key(&b.key_id))
                .await?
                .is_some_and(|r| r.status == KeyStatus::Revoked),
        };
        if !unpublished {
            return Ok(false);
        }
    }
    Ok(true)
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
    activate_and_complete_reporting(plans, keys_ks, claimed, did)
        .await
        .map(|a| a.key_ids)
}

/// What [`activate_and_complete_reporting`] did.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Activated {
    /// The plan's keys, now recorded as the identity's.
    pub key_ids: Vec<String>,
    /// Records outside the identity of material a revocation for compromise
    /// revoked, as revoked in the batch — for the caller to audit, whoever
    /// completed the plan (#3279 re-review, R5;
    /// [`audit_compromised_revoked`]).
    pub revoked_foreign: Vec<KeyRecord>,
}

/// [`activate_and_complete`], reporting the records outside the identity a
/// revocation for compromise revoked with it, and recording, in the same
/// batch, the decryption hold of each `messaging` key the change retires from
/// an identity that had a holder of record before it was published (the
/// plan's [`HolderSnapshot`]; [`HOLD_PREFIX`], VTI-KEY-236 item 1).
pub async fn activate_and_complete_reporting(
    plans: &PlanStore<'_>,
    keys_ks: &KeyspaceHandle,
    claimed: ClaimedPlan,
    did: &str,
) -> Result<Activated, ActivateError> {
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
        let (batch, key_ids, revoked_foreign) =
            activation_batch(keys_ks, &plan, did, level).await?;
        if batch.is_empty() || keys_ks.apply_batch(batch).await?.is_applied() {
            plans.complete(claimed).await?;
            return Ok(Activated {
                key_ids,
                revoked_foreign,
            });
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
) -> Result<(Batch, Vec<String>, Vec<KeyRecord>), ActivateError> {
    let plan = plan.clone();
    let now = crate::clock::now();
    let mut batch = Batch::new();
    let mut key_ids = Vec::with_capacity(plan.pending_keys.len());
    let mut scheduled = Vec::new();
    for key in &plan.pending_keys {
        let (record, bound) = records_for(&plan.preview_id, key, did, level, now)?;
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
                    let rows = schedule_switch(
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
                    scheduled.extend(rows);
                }
            }
            // This plan's own, from an attempt that wrote them and then failed
            // to complete the plan.
            (Some(existing), Some(b))
                if existing.derivation_path == record.derivation_path
                    && existing.public_key == record.public_key
                    && b.preview_id == plan.preview_id => {}
            // A successor staged when its rotation was approved and delivered
            // to its holder ([`stage_for_holder`]): published by this plan.
            (Some(existing), Some(b))
                if existing.derivation_path == record.derivation_path
                    && existing.public_key == record.public_key
                    && existing.status == KeyStatus::Active
                    && b.did == did
                    && b.role == key.role
                    && key.switch.is_some() =>
            {
                let rows = publish_staged(
                    keys_ks,
                    &plan,
                    key,
                    &record.key_id,
                    &b.preview_id,
                    did,
                    now,
                    &mut batch,
                )
                .await?;
                scheduled.extend(rows);
            }
            _ => return Err(ActivateError::AlreadyRecorded(record.key_id)),
        }
        key_ids.push(record.key_id);
    }
    // The rotation this activation starts gets its durable record (step
    // 10f), in the batch that writes its schedules.
    if !scheduled.is_empty() {
        record_rotation_start(&plan, did, &scheduled, &mut batch)?;
    }
    // Every record of the material the change took out, or binds, goes with
    // it. A foreign holder was refused before the entry was published; one
    // met now (it appeared since) is alerted and left: the change is durable.
    let mut scope = plan_removal_scope(keys_ks, &plan, did).await?;
    // A revocation for compromise revokes every active record of the revoked
    // material in this batch, whoever holds it (#3279 review, M1): marked out
    // of force before the entry was held, revoked with it.
    let compromised = if takes_foreign_records(&plan) {
        scope
            .take_compromised(keys_ks, did, &plan_revoked_keys(&plan))
            .await?
    } else {
        Vec::new()
    };
    let mut revoked_foreign = Vec::new();
    for record in &scope.foreign {
        alert_foreign(record, did, "met after the change was published");
    }
    // Another role key of the identity itself holding the same secret is no
    // breach of custody: logged, not alerted, as at the refusal
    // ([`refuse_shared_secret`]; #3275 review).
    for record in &scope.shared_secret {
        tracing::warn!(
            did,
            key_id = %record.key_id,
            "another role key of the identity holds the secret of a key a published change \
             took out; it was met after the change was published and stays in use"
        );
    }
    let mut retired_ids = std::collections::HashSet::new();
    for record in compromised {
        let record_key = crate::keys::store_key(&record.key_id);
        let Some(raw) = keys_ks.get_raw(record_key.clone()).await? else {
            continue;
        };
        let Ok(mut stored) = serde_json::from_slice::<KeyRecord>(&raw) else {
            continue;
        };
        if stored.status != KeyStatus::Active || stored.public_key != record.public_key {
            continue;
        }
        alert_foreign(
            &stored,
            did,
            "revoked with the revocation for compromise of that material",
        );
        stored.status = KeyStatus::Revoked;
        stored.updated_at = now;
        batch.require_unchanged(record_key.clone(), raw.to_vec());
        batch.insert(record_key, &stored)?;
        revoked_foreign.push(stored);
    }
    // The holders as they stood before the entry was published, and the
    // entry's own publication time, its `versionTime` (VTI-KEY-236 item 1):
    // never the activation's, which the reconciler may reach hours later.
    let snapshot_row = hold_holders_key(&plan.preview_id);
    let snapshot_raw = keys_ks.get_raw(snapshot_row.clone()).await?;
    let snapshot = snapshot_raw
        .as_ref()
        .and_then(|raw| serde_json::from_slice::<HolderSnapshot>(raw).ok())
        .filter(|s| s.did == did);
    // Never later than now: a `versionTime` ahead of this VTA's clock (an
    // imported chain, a clock stepped back) must not stretch `holdUntil`.
    let published_at = prepared_version_time(&plan).map(|t| t.min(crate::clock::unix_secs(now)));
    let held = match (&snapshot, published_at) {
        (Some(snapshot), Some(_)) => held_removals(keys_ks, &plan, did, &snapshot.holders).await?,
        (Some(_), None) => {
            tracing::warn!(
                security_alert = true,
                preview_id = %plan.preview_id,
                did,
                "a published change has no readable versionTime; no decryption hold is recorded \
                 for the messaging keys it removes, which are released to no one"
            );
            std::collections::HashSet::new()
        }
        (None, _) => std::collections::HashSet::new(),
    };
    if let Some(raw) = &snapshot_raw {
        batch.require_unchanged(snapshot_row.clone(), raw.to_vec());
        batch.remove(snapshot_row);
    }
    for (raw_key, value, record) in scope.retire {
        let mut retired = record;
        // A `messaging` key a holder of record holds is not retired by the
        // entry that removes it: it is `retiring` until that entry's cache
        // horizon and the delivery wait after it, released to the holders alone, for decryption only
        // (VTI-KEY-236, CONVENTIONS §8). Its record goes out of force here as
        // every removed key's does; the hold row, in this batch, is what the
        // one door that honours it reads.
        if let (true, Some(snapshot), Some(published_at)) =
            (held.contains(&retired.key_id), &snapshot, published_at)
        {
            let ttl = plan
                .prepared
                .as_ref()
                .and_then(|p| p.get("logEntry"))
                .and_then(serde_json::Value::as_str)
                .and_then(entry_ttl)
                .or(snapshot.ttl);
            let hold = DecryptionHold {
                key_id: retired.key_id.clone(),
                did: did.to_string(),
                public_key: retired.public_key.clone(),
                preview_id: plan.preview_id.clone(),
                published_at,
                hold_until: published_at
                    .saturating_add(vta_key_roles::rotate::horizon_secs(ttl))
                    .saturating_add(snapshot.delivery_wait_secs.max(0)),
                holders: snapshot.holders.clone(),
            };
            let row = hold_key(&retired.key_id);
            match keys_ks.get_raw(row.clone()).await? {
                Some(raw) => batch.require_unchanged(row.clone(), raw.to_vec()),
                None => batch.require_absent(row.clone()),
            };
            batch.insert(row, &hold)?;
            tracing::info!(
                key_id = %retired.key_id,
                did,
                hold_until = hold.hold_until,
                holders = hold.holders.len(),
                "a removed messaging key is held for its holders of record, for decryption only, \
                 until no message sent to it can still arrive"
            );
        }
        retired.status = KeyStatus::Revoked;
        retired.updated_at = now;
        retired_ids.insert(retired.key_id.clone());
        batch.require_unchanged(raw_key.clone(), value);
        batch.insert(raw_key, &retired)?;
    }
    // A key the change takes out of a planned rotation ends its place in it
    // (CONVENTIONS §10.2): completed, or aborted.
    end_schedules(
        keys_ks,
        &plan,
        did,
        &retired_ids,
        crate::clock::unix_secs(now),
        &mut batch,
    )
    .await?;
    // And closes the record of each rotation it ends (step 10f).
    end_rotation_records(keys_ks, &plan, did, &retired_ids, &mut batch).await?;
    // The plan's claims on its pending retirements are spent with it: the
    // records they held are retired in this batch (or were, by an earlier
    // attempt). Another plan's claim on the same row stays.
    for (raw_key, raw, mark) in marks_of(keys_ks, &plan.preview_id).await? {
        release_in(&mut batch, raw_key, raw, &mark, &plan.preview_id)?;
    }
    // The services that hold a key revoked for compromise are told next: owed
    // from the moment the revocation is committed (VTI-VTA-063).
    if let Some(owed) = owed_revocation(&plan, did, crate::clock::unix_secs(now)) {
        batch.insert(format!("{REVOKED_PREFIX}{}", owed.preview_id), &owed)?;
    }
    Ok((batch, key_ids, revoked_foreign))
}

/// Record the successors of the claimed `plan`, unpublished, so the service
/// that holds the role can be given them (CONVENTIONS §22.3 item 1): their key
/// records, custodian records and an unpublished schedule row, in one batch.
/// They are used for nothing here, in no document, and released to a holder of
/// record alone. The update successor is not one of them: the entry that
/// publishes the keys commits a fresh one.
///
/// Doing it again finds the rows it wrote.
pub async fn stage_for_holder(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
) -> Result<Vec<KeyRecord>, ActivateError> {
    let level = KeyAssuranceLevel::from_number(u64::from(plan.assurance_level))
        .ok_or_else(|| ActivateError::Unrecordable("an unknown assurance level".into()))?;
    let now = crate::clock::now();
    let mut batch = Batch::new();
    let mut out = Vec::new();
    for key in &plan.pending_keys {
        let Some(switch) = &key.switch else { continue };
        let (record, bound) = records_for(&plan.preview_id, key, did, level, now)?;
        let record_key = crate::keys::store_key(&record.key_id);
        let binding_row = binding_key(&record.key_id);
        let schedule_row = schedule_key(&record.key_id);
        match (
            keys_ks.get::<KeyRecord>(record_key.clone()).await?,
            binding(keys_ks, &record.key_id).await?,
        ) {
            (None, None) => {
                let row = KeySchedule::unpublished(
                    &record.key_id,
                    did,
                    &key.role,
                    &plan.preview_id,
                    switch,
                    &plan.caller,
                );
                batch.require_absent(record_key.clone());
                batch.require_absent(binding_row.clone());
                batch.require_absent(schedule_row.clone());
                batch.insert(record_key, &record)?;
                batch.insert(binding_row, &bound)?;
                batch.insert(schedule_row, &row)?;
            }
            (Some(existing), Some(b))
                if existing.derivation_path == record.derivation_path
                    && existing.public_key == record.public_key
                    && existing.status == KeyStatus::Active
                    && b.preview_id == plan.preview_id => {}
            _ => return Err(ActivateError::AlreadyRecorded(record.key_id)),
        }
        out.push(record);
    }
    if out.is_empty() {
        return Err(ActivateError::Unrecordable(
            "a rotation with no successor to deliver".into(),
        ));
    }
    if !batch.is_empty() && !keys_ks.apply_batch(batch).await?.is_applied() {
        return Err(ActivateError::AlreadyRecorded(
            "a key of this plan was recorded concurrently".into(),
        ));
    }
    Ok(out)
}

/// Every successor that is staged and published by no version.
pub async fn unpublished_successors(
    keys_ks: &KeyspaceHandle,
) -> Result<Vec<KeySchedule>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(SCHEDULE_PREFIX)
        .await?
        .into_iter()
        // One that cannot be read keeps refusing its key; `auto_retire_due`
        // warns of it.
        .filter_map(|(_, raw)| serde_json::from_slice::<KeySchedule>(&raw).ok())
        .filter(KeySchedule::is_unpublished)
        .collect())
}

/// Put the unpublished successor `staged` out of force for good: its record is
/// revoked and its place in the rotation goes, in one batch, so it is used for
/// nothing and released to nobody again (CONVENTIONS §22.8, *Ending* item 2).
/// Its record is kept, which refuses its path to every later key. Refused
/// where a version published it meanwhile.
pub async fn destroy_unpublished(
    keys_ks: &KeyspaceHandle,
    staged: &KeySchedule,
) -> Result<(), AppError> {
    let row = schedule_key(&staged.key_id);
    let record_key = crate::keys::store_key(&staged.key_id);
    let changed = || {
        AppError::Conflict(format!(
            "the unpublished key {} changed while it was being destroyed",
            staged.key_id
        ))
    };
    let Some(raw) = keys_ks.get_raw(row.clone()).await? else {
        return Ok(());
    };
    if serde_json::from_slice::<KeySchedule>(&raw).ok().as_ref() != Some(staged)
        || !staged.is_unpublished()
    {
        return Err(changed());
    }
    let mut batch = Batch::new();
    batch.require_unchanged(row.clone(), raw);
    batch.remove(row);
    if let Some(raw) = keys_ks.get_raw(record_key.clone()).await? {
        let mut record: KeyRecord = serde_json::from_slice(&raw).map_err(AppError::from)?;
        record.status = KeyStatus::Revoked;
        record.updated_at = crate::clock::now();
        batch.require_unchanged(record_key.clone(), raw);
        batch.insert(record_key, &record)?;
    }
    if keys_ks.apply_batch(batch).await?.is_applied() {
        Ok(())
    } else {
        Err(changed())
    }
}

/// Give the `staged` successors of one rotation, whose keys the version
/// `version` of their identity's log published, the rows an activation would
/// have written: the record of it was lost (`key_roles_held::settle_listed`).
/// Each comes with whether the key it replaces is still in force; such a key
/// retires from the switch. The times are `switch`'s, counted from `now`. Where
/// no replaced key is left, the new ones are in use at once.
pub async fn settle_staged(
    keys_ks: &KeyspaceHandle,
    staged: &[(KeySchedule, bool)],
    version: &str,
    started_at: Option<i64>,
    switch: &vta_key_roles::rotate::Switch,
    now: i64,
) -> Result<(), AppError> {
    let changed =
        || AppError::Conflict("a staged key's schedule changed while it was being settled".into());
    let (horizon, switch_at, overlap_until) = if staged.iter().any(|(_, in_force)| *in_force) {
        let switch_at = switch.effective_activation(now);
        (
            now.saturating_add(switch.horizon_secs),
            switch_at,
            switch.moved_overlap_until(switch_at),
        )
    } else {
        (now, now, now)
    };
    let mut rows = Vec::new();
    let mut batch = Batch::new();
    for (row, replaced_in_force) in staged {
        let key = schedule_key(&row.key_id);
        let raw = keys_ks.get_raw(key.clone()).await?.ok_or_else(changed)?;
        if serde_json::from_slice::<KeySchedule>(&raw).ok().as_ref() != Some(row) {
            return Err(changed());
        }
        let successor = KeySchedule {
            started_in_version_id: version.to_string(),
            cache_horizon_at: horizon,
            switch_at,
            overlap_until,
            ..row.clone()
        };
        batch.require_unchanged(key.clone(), raw);
        batch.insert(key, &successor)?;
        if *replaced_in_force {
            let key = schedule_key(&row.counterpart);
            match keys_ks.get_raw(key.clone()).await? {
                Some(raw) => batch.require_unchanged(key.clone(), raw),
                None => batch.require_absent(key.clone()),
            };
            let predecessor = KeySchedule {
                key_id: row.counterpart.clone(),
                side: ScheduleSide::Predecessor,
                counterpart: row.key_id.clone(),
                ..successor.clone()
            };
            batch.insert(key, &predecessor)?;
            rows.push(predecessor);
        }
        rows.push(successor);
    }
    if let Some(record) = KeyRotationRecord::from_rows(&rows, started_at) {
        let key = rotation_record_key(&record.did, &record.rotation_id);
        if keys_ks.get_raw(key.clone()).await?.is_none() {
            batch.require_absent(key.clone());
            batch.insert(key, &record)?;
        }
    }
    if keys_ks.apply_batch(batch).await?.is_applied() {
        Ok(())
    } else {
        Err(changed())
    }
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
    now: SystemTime,
    batch: &mut Batch,
) -> Result<[KeySchedule; 2], ActivateError> {
    let successor_row = schedule_key(successor_id);
    batch.require_absent(successor_row);
    let published_at = crate::clock::unix_secs(now);
    let switch_at = switch.effective_activation(published_at);
    write_switch(
        keys_ks,
        plan,
        key,
        successor_id,
        &plan.preview_id,
        switch,
        did,
        (
            published_at,
            switch_at,
            switch.effective_overlap_until(switch_at),
        ),
        batch,
    )
    .await
}

/// [`schedule_switch`] for a successor whose rotation `rotation_id` staged it
/// before: its unpublished row gets the times this publication gives it. A row
/// already published by this plan, by an attempt that failed to complete it,
/// is left. Anything else is refused: the key is not one waiting to be
/// published.
#[allow(clippy::too_many_arguments)]
async fn publish_staged(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    key: &PendingKey,
    successor_id: &str,
    rotation_id: &str,
    did: &str,
    now: SystemTime,
    batch: &mut Batch,
) -> Result<Vec<KeySchedule>, ActivateError> {
    let not_staged = || ActivateError::AlreadyRecorded(successor_id.to_string());
    let switch = key.switch.as_ref().ok_or_else(not_staged)?;
    let row = schedule_key(successor_id);
    let raw = keys_ks.get_raw(row.clone()).await?.ok_or_else(not_staged)?;
    let staged: KeySchedule = serde_json::from_slice(&raw).map_err(AppError::from)?;
    if staged.did != did || staged.rotation_id != rotation_id {
        return Err(not_staged());
    }
    if !staged.is_unpublished() {
        let same = prepared_version_id(plan).as_deref() == Some(&staged.started_in_version_id);
        return if same {
            Ok(Vec::new())
        } else {
            Err(not_staged())
        };
    }
    batch.require_unchanged(row, raw);
    let published_at = crate::clock::unix_secs(now);
    let switch_at = switch.effective_activation(published_at);
    Ok(write_switch(
        keys_ks,
        plan,
        key,
        successor_id,
        rotation_id,
        switch,
        did,
        (
            published_at,
            switch_at,
            switch.moved_overlap_until(switch_at),
        ),
        batch,
    )
    .await?
    .into())
}

/// Write both rows of a switch; the caller has put its condition on the
/// successor's in `batch`.
#[allow(clippy::too_many_arguments)]
async fn write_switch(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    key: &PendingKey,
    successor_id: &str,
    rotation_id: &str,
    switch: &vta_key_roles::rotate::Switch,
    did: &str,
    (published_at, switch_at, overlap_until): (i64, i64, i64),
    batch: &mut Batch,
) -> Result<[KeySchedule; 2], ActivateError> {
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
    let side = |key_id: &str, side: ScheduleSide, counterpart: &str| KeySchedule {
        key_id: key_id.to_string(),
        did: did.to_string(),
        role: role.clone(),
        rotation_id: rotation_id.to_string(),
        side,
        counterpart: counterpart.to_string(),
        started_in_version_id: version.to_string(),
        cache_horizon_at: published_at.saturating_add(switch.horizon_secs),
        switch_at,
        overlap_until,
        auto_retire: switch.auto_retire,
        // The authority the VTA retires the predecessor on at `overlapUntil`
        // (CONVENTIONS §7, §12; `key_roles_auto_retire`).
        initiated_by: Some(plan.caller.clone()),
    };
    let successor_row = schedule_key(successor_id);
    let successor = side(successor_id, ScheduleSide::Successor, &switch.replaces);
    batch.insert(successor_row, &successor)?;
    let predecessor_row = schedule_key(&switch.replaces);
    match keys_ks.get_raw(predecessor_row.clone()).await? {
        Some(raw) => batch.require_unchanged(predecessor_row.clone(), raw),
        None => batch.require_absent(predecessor_row.clone()),
    };
    let predecessor = side(&switch.replaces, ScheduleSide::Predecessor, successor_id);
    batch.insert(predecessor_row, &predecessor)?;
    Ok([successor, predecessor])
}

/// End, in `batch`, the planned rotation each key `plan` takes out of `did`
/// (its `retireKey` / `revokeKey` changes) is on either side of, as of `now`,
/// the activation time — after the change is published (R2.1).
///
/// - The key's own row goes, once its record is out of force: retired in this
///   batch (`retired`), or already not `active`. A row whose record would stay
///   active is kept, and alerted: the row may be all that holds the key out of
///   use.
/// - **Completion** (the key is the predecessor): the successor's row goes
///   too, once the switch has passed — it is the key in use from then — so the
///   role is no longer held by the rotation (`rotationInProgress`). Before the
///   switch it is kept, and the successor stays `staged` until it.
/// - **Abort** (the key is the successor): the predecessor's row goes only if
///   the successor can never have been used — it went out of force (its
///   pending retirement for this plan, [`RetirementMark::marked_at`]) at least
///   [`MARK_SLACK_SECS`] before the switch, so it was still `staged` — and
///   the overlap has not ended. The predecessor is then the key in use again,
///   however late the entry is published or resumed (#3271 review).
///   Otherwise it is kept: from the successor's first use the predecessor may
///   never sign again (VTI-KEY-122), and one past its overlap is retired
///   (VTI-KEY-125), so it stays `retiring`, then `retired` — availability
///   given up, never the rule. A mark of unknown time reads as late.
///   `vta/dids/keys/retire` refuses an abort it cannot mark well before the
///   switch, and one after it that would leave the role with no key in use.
///
/// Each row is removed compare-and-set against what was read.
async fn end_schedules(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    retired: &std::collections::HashSet<String>,
    now: i64,
    batch: &mut Batch,
) -> Result<(), ActivateError> {
    let mut ended = std::collections::HashSet::new();
    for (key_id, _) in plan_removals(plan) {
        if key_id.is_empty() {
            continue;
        }
        let row = schedule_key(&key_id);
        if ended.contains(&row) {
            continue;
        }
        let Some(raw) = keys_ks.get_raw(row.clone()).await? else {
            continue;
        };
        let Ok(s) = serde_json::from_slice::<KeySchedule>(&raw) else {
            // Unreadable: it keeps refusing the key (VTI-KEY-074); left.
            tracing::warn!(
                security_alert = true,
                key_id = %key_id,
                "a retired key's rotation schedule cannot be read; it is left in place"
            );
            continue;
        };
        if s.did != did {
            continue;
        }
        let out_of_force = retired.contains(&key_id)
            || !matches!(
                keys_ks.get::<KeyRecord>(crate::keys::store_key(&key_id)).await,
                Ok(Some(ref r)) if r.status == KeyStatus::Active
            );
        if out_of_force {
            batch.require_unchanged(row.clone(), raw.to_vec());
            batch.remove(row.clone());
            ended.insert(row);
        } else {
            tracing::error!(
                security_alert = true,
                key_id = %key_id,
                did,
                "a key taken out of an identity is still active; its rotation schedule is kept"
            );
        }
        let end_counterpart = match s.side {
            ScheduleSide::Predecessor => now >= s.switch_at,
            ScheduleSide::Successor => {
                let never_used = marked_at(keys_ks, &key_id, &plan.preview_id)
                    .await?
                    .is_some_and(|t| t.saturating_add(MARK_SLACK_SECS) <= s.switch_at);
                let restore = never_used && now < s.overlap_until;
                if !restore {
                    tracing::warn!(
                        security_alert = true,
                        key_id = %key_id,
                        predecessor = %s.counterpart,
                        did,
                        never_used,
                        "a rotation was aborted after its successor may have been used, or \
                         past its overlap: the predecessor is kept out of use"
                    );
                }
                restore
            }
            #[allow(unreachable_patterns)]
            _ => false,
        };
        if !end_counterpart {
            continue;
        }
        let other = schedule_key(&s.counterpart);
        if ended.contains(&other) {
            continue;
        }
        if let Some(other_raw) = keys_ks.get_raw(other.clone()).await?
            && serde_json::from_slice::<KeySchedule>(&other_raw)
                .is_ok_and(|o| o.rotation_id == s.rotation_id && o.did == did)
        {
            batch.require_unchanged(other.clone(), other_raw.to_vec());
            batch.remove(other.clone());
            ended.insert(other);
        }
    }
    Ok(())
}

/// When `key_id` went out of force for the plan `preview_id`: its pending
/// retirement's time, if the mark is this plan's and records one.
async fn marked_at(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
    preview_id: &str,
) -> Result<Option<i64>, AppError> {
    let Some(raw) = keys_ks.get_raw(retire_pending_key(key_id)).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<RetirementMark>(&raw)
        .ok()
        .and_then(|m| m.owner(preview_id))
        .and_then(|o| o.marked_at))
}

/// The `versionTime` of the entry `plan` publishes (Unix seconds), read from
/// the signed entry it holds; `None` if it holds none this can read.
fn prepared_version_time(plan: &Plan) -> Option<i64> {
    let line = plan.prepared.as_ref()?.get("logEntry")?.as_str()?;
    let entry: serde_json::Value = serde_json::from_str(line).ok()?;
    let time = entry.get("versionTime")?.as_str()?;
    affinidi_time::parse_rfc3339(time)
        .ok()
        .map(crate::clock::unix_secs)
}

/// The `versionId` of the entry `plan` publishes.
fn prepared_version_id(plan: &Plan) -> Option<String> {
    plan.prepared
        .as_ref()?
        .get("versionId")?
        .as_str()
        .map(str::to_string)
}

/// Write, in `batch`, the durable record of the rotation `plan` starts
/// (step 10f) from the schedule rows the same batch writes for it: its
/// pairing, times and initiator, started at the phase-1 entry's `versionTime`.
/// Where that cannot be read the start is recorded unknown, never guessed
/// (#3323 review, L1): the activation time is always later. Compare-and-set: a
/// record already there fails the batch, which is never this plan's own — an
/// attempt that applied its batch wrote its schedules too, and the activation
/// writes neither again.
///
/// `keys/rotate` rotates one role, so one activation writes one rotation's
/// rows; rows of more than one role are recorded as nothing, logged, and
/// that rotation is read from its schedules and history as before records
/// were kept.
fn record_rotation_start(
    plan: &Plan,
    did: &str,
    rows: &[KeySchedule],
    batch: &mut Batch,
) -> Result<(), ActivateError> {
    let started_at = prepared_version_time(plan);
    if started_at.is_none() {
        tracing::warn!(
            preview_id = %plan.preview_id,
            did,
            "a rotation's phase-1 entry has no readable versionTime; its start is recorded unknown"
        );
    }
    let Some(record) = KeyRotationRecord::from_rows(rows, started_at) else {
        tracing::warn!(
            preview_id = %plan.preview_id,
            did,
            "a rotation's schedules span more than one role; no rotation record is kept for it"
        );
        return Ok(());
    };
    let row = rotation_record_key(did, &record.rotation_id);
    batch.require_absent(row.clone());
    batch.insert(row, &record)?;
    Ok(())
}

/// Whether `plan` is the VTA's own retirement of `key_id` at `overlapUntil`
/// for `record` (`key_roles_auto_retire`): its request is fixed by the
/// schedule row alone, so its digest says so.
#[cfg(feature = "webvh")]
fn is_auto_retire(plan: &Plan, record: &KeyRotationRecord, key_id: &str) -> bool {
    let request = crate::operations::did_webvh::key_roles_auto_retire::request_for_parts(
        &record.did,
        key_id,
        &record.role,
        &record.rotation_id,
    );
    vta_key_roles::plan::request_digest(&plan.type_uri, &request)
        .is_ok_and(|d| d == plan.request_digest)
}

/// Without `webvh` no auto-retire runs (`key_roles_auto_retire` is a
/// did:webvh operation, and so is every planned rotation this VTA makes), so
/// no plan is one.
#[cfg(not(feature = "webvh"))]
fn is_auto_retire(_: &Plan, _: &KeyRotationRecord, _: &str) -> bool {
    false
}

/// Close, in `batch`, the record of each rotation of `did` that `plan`'s
/// published change ends (step 10f), with the entry's `versionTime`, its
/// `versionId`, the plan and the cause ([`KeyRotationRecord::ending`]).
/// Called at activation, after the change is durable where it is published
/// (R2.1), so nothing is recorded ended that is not.
///
/// - **No time, no end** (#3323 review, L1): an entry whose `versionTime`
///   cannot be read closes nothing. The activation time is always later, and
///   would read a revocation published inside the overlap as one after it
///   (`completed`, not `aborted`). The record stays open, and an open record
///   is read from the history and the clock, as before records were kept.
/// - A predecessor the change does not name counts as out once its key record
///   is absent or not `active`, or is retired in this batch (`retired`). A key
///   record that cannot be read is read as still in force, never "out"
///   (#3323 review, L2; VTI-KEY-074), alerted: the rotation's record stays
///   open and the history decides. Failing the batch instead would stall the
///   activation for as long as the row stays unreadable, while enforcement
///   (which refuses the key at every door) holds either way.
/// - A predecessor revoked after `overlapUntil` that does not end the
///   rotation is noted on the record (`revoked_predecessors`), so the
///   retirement that later ends it records the revocation as the cause
///   (#3323 review, L3).
///
/// Each row is rewritten compare-and-set against what was read. A record
/// already closed — by an earlier attempt of this activation whose batch
/// applied — is left.
async fn end_rotation_records(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    retired: &std::collections::HashSet<String>,
    batch: &mut Batch,
) -> Result<(), ActivateError> {
    let removed: Vec<String> = plan_removals(plan)
        .into_iter()
        .map(|(key_id, _)| key_id)
        .filter(|k| !k.is_empty())
        .collect();
    if removed.is_empty() {
        return Ok(());
    }
    let revoked: Vec<String> = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["op"] == "revokeKey")
        .filter_map(|c| c["verificationMethod"].as_str().map(str::to_string))
        .collect();
    let Some(at) = prepared_version_time(plan) else {
        tracing::warn!(
            preview_id = %plan.preview_id,
            did,
            "a published change has no readable versionTime; no rotation record is closed by it"
        );
        return Ok(());
    };
    let version = prepared_version_id(plan);
    for (row, raw, mut record) in rotation_records_raw(keys_ks, did).await? {
        if record.ended.is_some()
            || !record
                .predecessors
                .iter()
                .chain(&record.successors)
                .any(|k| removed.contains(k))
        {
            continue;
        }
        let mut out_of_force = std::collections::HashSet::new();
        for p in &record.predecessors {
            if retired.contains(p) || removed.contains(p) {
                out_of_force.insert(p.clone());
                continue;
            }
            let active = match keys_ks.get::<KeyRecord>(crate::keys::store_key(p)).await {
                Ok(r) => r.is_some_and(|r| r.status == KeyStatus::Active),
                Err(e) => {
                    tracing::warn!(
                        security_alert = true,
                        did,
                        key_id = %p,
                        rotation_id = %record.rotation_id,
                        error = %e,
                        "a rotation predecessor's key record cannot be read; it is read as still \
                         in force and the rotation's record is left open"
                    );
                    true
                }
            };
            if !active {
                out_of_force.insert(p.clone());
            }
        }
        let auto = removed
            .iter()
            .filter(|k| record.predecessors.contains(k))
            .any(|k| is_auto_retire(plan, &record, k));
        let Some(cause) = record.ending(&removed, &revoked, |k| out_of_force.contains(k), at, auto)
        else {
            if record.note_revocations(&revoked) {
                batch.require_unchanged(row.clone(), raw);
                batch.insert(row, &record)?;
            }
            continue;
        };
        record.close(vta_key_roles::rotation_record::RotationEnd::new(
            at,
            version.clone(),
            plan.preview_id.clone(),
            cause,
        ));
        batch.require_unchanged(row.clone(), raw);
        batch.insert(row, &record)?;
    }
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
    /// change with any is refused before it is published, alerted.
    pub foreign: Vec<KeyRecord>,
    /// Another role key of this same identity at the derivation path of a key
    /// the change takes out — the same secret, which the change leaves in the
    /// document. Refused before it is published, like `foreign`, but it
    /// reaches no key the identity does not hold, so it is not alerted
    /// (#3272 review).
    pub shared_secret: Vec<KeyRecord>,
}

impl RemovalScope {
    /// Take out of the refusal the records of the `revoked` keys' material
    /// (each a `publicKeyMultibase`) that the identity `did` does not hold, and
    /// return them: a revocation for compromise revokes them with it rather
    /// than being refused by them (#3279 review, M1). The material is read as
    /// one secret whichever way it is spelled: an Ed25519 key and the X25519
    /// key converted from it are one (`key_custody::materials_of`; #3279
    /// re-review, R4), so a converted copy is found even where the change
    /// does not name it. Records of material the change only retires or binds
    /// stay, and still refuse it; so do the identity's own role keys holding
    /// the same secret ([`Self::shared_secret`]).
    pub async fn take_compromised(
        &mut self,
        keys_ks: &KeyspaceHandle,
        did: &str,
        revoked: &[String],
    ) -> Result<Vec<KeyRecord>, AppError> {
        use crate::operations::key_custody::{materials_of, share_material};
        let targets: Vec<Vec<u8>> = revoked
            .iter()
            .flat_map(|pk| materials_of(pk, None))
            .collect();
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let shares = |r: &KeyRecord| {
            share_material(&materials_of(&r.public_key, Some(&r.key_type)), &targets)
        };
        let (mut taken, kept): (Vec<KeyRecord>, Vec<KeyRecord>) = std::mem::take(&mut self.foreign)
            .into_iter()
            .partition(shares);
        self.foreign = kept;
        let mut skip: std::collections::HashSet<String> = self
            .retire
            .iter()
            .map(|(_, _, r)| r.key_id.clone())
            .chain(self.shared_secret.iter().map(|r| r.key_id.clone()))
            .chain(self.foreign.iter().map(|r| r.key_id.clone()))
            .chain(taken.iter().map(|r| r.key_id.clone()))
            .collect();
        for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
            let Ok(record) = serde_json::from_slice::<KeyRecord>(&value) else {
                continue;
            };
            if record.status != KeyStatus::Active
                || skip.contains(&record.key_id)
                || !shares(&record)
            {
                continue;
            }
            // The identity's own role keys are its own: retired with the
            // change, or refusing it as a shared secret, never taken here.
            if binding(keys_ks, &record.key_id)
                .await?
                .is_some_and(|b| b.did == did)
            {
                continue;
            }
            skip.insert(record.key_id.clone());
            taken.push(record);
        }
        Ok(taken)
    }

    /// The refusal of a change this scope cannot be applied under, if any:
    /// [`refuse_foreign`] (alerted) for a foreign record, otherwise
    /// [`refuse_shared_secret`] for another role key of the identity holding
    /// the secret of a key the change takes out.
    pub fn refusal(&self, did: &str) -> Option<AppError> {
        if !self.foreign.is_empty() {
            Some(refuse_foreign(did, &self.foreign))
        } else if !self.shared_secret.is_empty() {
            Some(refuse_shared_secret(did, &self.shared_secret))
        } else {
            None
        }
    }
}

/// The key material a `publicKeyMultibase` names: its decoded bytes (the
/// multicodec prefix and the key), whatever multibase base spells it. Two
/// spellings of one key — `z6Mk…` and a `u7QH…` re-encoding — are one
/// material (#3244 fourth review).
pub(crate) fn material(multibase_key: &str) -> Option<Vec<u8>> {
    vta_sdk::bounded_multibase::decode(multibase_key)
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
/// - Records bound to this identity's roles that the change only binds (the
///   key `keep` binds, a re-attempt's own records: the change's `pending`
///   keys) are neither; but another role key of this identity at the path of
///   a key the change takes out — the same secret, left in the document — is
///   `foreign`, and the change refused. A record bound to this identity that
///   the change takes
///   **out** — named by id in `removed`, or holding the material of a key
///   `removed` names — is the identity's own and is retired with the change
///   (`vta/dids/keys/retire`; VTI-KEY-125), and its secret's other records
///   with it.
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
    // The material the change takes out, as against what it only binds.
    let mut removed_materials: HashSet<Vec<u8>> =
        removed.iter().filter_map(|(_, pk)| material(pk)).collect();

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
            removed_materials.insert(m.clone());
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
            let taken_out = by_id || mat.as_ref().is_some_and(|m| removed_materials.contains(m));
            if b.did != did {
                scope.foreign.push(record);
            } else if taken_out {
                // One of the identity's own role keys, which the change takes
                // out of its role: retired with it, never left usable
                // (VTI-KEY-125).
                own.push(OwnKey {
                    path: record.derivation_path.clone(),
                    seed_id: record.seed_id.unwrap_or(0),
                    material: mat,
                });
                scope.retire.push((raw_key, value, record));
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
                // A role key — this identity's too — holding the secret of a
                // key the change takes out, which the change does not take
                // out itself: retiring it would leave a document naming a key
                // the VTA refuses, and leaving it would leave the secret
                // usable (VTI-KEY-125). Refused, on its own: the VTA never
                // derives two role keys at one path (#3271 review), and it is
                // the identity's own key, not another's (#3272 review).
                Some(_) => scope.shared_secret.push(record),
                None => scope.retire.push((raw_key, value, record)),
            }
        } else if named {
            scope.foreign.push(record);
        }
    }
    Ok(scope)
}

/// The keys of `plan`'s change that get a decryption hold (VTI-KEY-236,
/// CONVENTIONS §8): each key it retires (`retireKey`) that is bound to the
/// `messaging` role of `did`, when the identity had a holder of record at
/// publication. None for a change that revokes anything for compromise: a
/// revoked key has no hold, and a change revoking one is held to the stricter
/// rule whole. None for a signing key, which has nothing to decrypt, nor for
/// a key no holder held, which only the VTA decrypted with (§10.3).
async fn held_removals(
    keys_ks: &KeyspaceHandle,
    plan: &Plan,
    did: &str,
    holders: &[String],
) -> Result<std::collections::HashSet<String>, AppError> {
    let mut out = std::collections::HashSet::new();
    if holders.is_empty() || is_compromise_plan(plan) {
        return Ok(out);
    }
    let retired: Vec<&str> = plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["op"] == "retireKey")
        .filter_map(|c| c["verificationMethod"].as_str())
        .collect();
    for key_id in retired {
        if let Some(b) = binding(keys_ks, key_id).await?
            && b.did == did
            && b.role == "messaging"
        {
            out.insert(key_id.to_string());
        }
    }
    Ok(out)
}

/// The `(verificationMethod, publicKeyMultibase)` of each `retireKey` and
/// `revokeKey` of `plan`'s previewed changes. An `update` key, which the
/// document does not list, has an empty verification method: its records are
/// found by their material (`vta/dids/keys/revoke` with `scope: key`).
fn plan_removals(plan: &Plan) -> Vec<(String, String)> {
    plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| matches!(c["op"].as_str(), Some("retireKey" | "revokeKey")))
        .filter_map(|c| {
            match (
                c["verificationMethod"].as_str(),
                c["publicKeyMultibase"].as_str(),
            ) {
                (Some(vm), pk) => Some((vm.to_string(), pk.unwrap_or_default().to_string())),
                (None, Some(pk)) if c["role"] == "update" => Some((String::new(), pk.to_string())),
                _ => None,
            }
        })
        .collect()
}

/// Whether `plan` raises a level-1 identity (`vta/dids/upgrade`), whose entry
/// is signed by the level-1 update key's one admission. Every served
/// version: 1.3 was left out when it was added, so a stopped 1.3 raise was
/// released rather than set aside, and a held own raise went unrecognised.
#[cfg(feature = "webvh")] // the reconciler's `settle` and `own_raise`
pub(crate) fn is_raise_plan(plan: &Plan) -> bool {
    let task = vta_key_roles::plan::bare(&plan.type_uri);
    task == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_1
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_2
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5
}

/// Whether `plan` is a revocation for compromise: its change revokes a key
/// (`revokeKey`) — `vta/dids/keys/revoke`, or `vta/dids/upgrade`'s
/// `previousKeys: revoke`. Its marks are kept when it stops before its entry
/// is held, and a routine preview never supersedes it: from its approval the
/// key is used for nothing (*Conformance* item 1; #3279 third review, L1).
/// The plan is the VTA's own, bound by its digest.
pub(crate) fn is_compromise_plan(plan: &Plan) -> bool {
    plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["op"] == "revokeKey")
}

/// Whether `plan` is a `vta/dids/keys/revoke` plan, whose revocation takes
/// every record of the revoked material, whoever holds it
/// ([`RemovalScope::take_compromised`]). Only it: it revokes a key-role
/// identity's key, which this VTA minted, where `vta/dids/upgrade`'s
/// `previousKeys: revoke` names level-1 methods that may have come from
/// anywhere, and keeps the routine refusal of a foreign record (#3279
/// re-review, R3).
pub(crate) fn takes_foreign_records(plan: &Plan) -> bool {
    let task = vta_key_roles::plan::bare(&plan.type_uri);
    task == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_1
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_2
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_3
        || task == vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5
}

/// The `publicKeyMultibase` of each `revokeKey` of `plan`.
fn plan_revoked_keys(plan: &Plan) -> Vec<String> {
    plan.preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["op"] == "revokeKey")
        .filter_map(|c| c["publicKeyMultibase"].as_str().map(str::to_string))
        .collect()
}

/// Audit, `did.keys.revoke`, each record outside the identity `did` that a
/// revocation for compromise revoked with it (#3279 re-review, R5, R3):
/// whoever completed the plan — the request, or the reconciler — names the
/// record, its context, and the identity whose role key it is, if any, so
/// that identity's operator knows to revoke it there too.
pub async fn audit_compromised_revoked(
    keys_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    actor: &str,
    channel: Option<&str>,
    did: &str,
    preview_id: &str,
    records: &[KeyRecord],
) {
    for record in records {
        let bound_did = binding(keys_ks, &record.key_id)
            .await
            .ok()
            .flatten()
            .map(|b| b.did);
        let detail = format!(
            "foreignRecord={} context={} boundDid={} revokedWith={did} previewId={preview_id}",
            record.key_id,
            record.context_id.as_deref().unwrap_or("-"),
            bound_did.as_deref().unwrap_or("-"),
        );
        tracing::error!(
            security_alert = true,
            actor,
            detail = %detail,
            "a record of key material revoked for compromise, held outside the identity, was \
             revoked with it"
        );
        vta_audit::record_with_detail_best_effort(
            audit,
            DID_KEYS_REVOKE_ACTION,
            actor,
            Some(&record.key_id),
            "success",
            channel,
            record.context_id.as_deref(),
            Some(&detail),
        )
        .await;
    }
}

/// The active records of the `revoked` keys' material (each
/// `(verificationMethod, publicKeyMultibase)`) that `did` does not hold —
/// another context's, an imported one, another identity's — which a
/// revocation for compromise revokes with it (#3279 review, M1).
pub async fn compromised_foreign(
    keys_ks: &KeyspaceHandle,
    did: &str,
    context: Option<&str>,
    revoked: &[(String, String)],
) -> Result<Vec<KeyRecord>, AppError> {
    let keys: Vec<String> = revoked.iter().map(|(_, pk)| pk.clone()).collect();
    removal_scope(keys_ks, did, context, revoked, &[])
        .await?
        .take_compromised(keys_ks, did, &keys)
        .await
}

/// An active record bound to a key-role identity's role that holds the
/// material `public_key` names, if any: a key serves one role of one identity,
/// and its material is reused by no other record (VTI-KEY-071). A custodian
/// record this build cannot read refuses, as it does everywhere
/// ([`binding_for_public_key`]).
pub async fn bound_record_of_material(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
    key_type: &vta_sdk::keys::KeyType,
) -> Result<Option<KeyRecord>, AppError> {
    use crate::operations::key_custody::{materials_of, share_material};
    // One secret however it is spelled: an Ed25519 key and the X25519 key
    // converted from it (#3279 re-review, R4).
    let wanted = materials_of(public_key, Some(key_type));
    if wanted.is_empty() {
        return Ok(None);
    }
    for (_, raw) in keys_ks.prefix_iter_raw(BINDING_PREFIX).await? {
        let Ok(b) = serde_json::from_slice::<RoleBinding>(&raw) else {
            return Err(AppError::Internal(
                "a custodian record cannot be read; no key material is admitted while it stands"
                    .into(),
            ));
        };
        let Some(record) = keys_ks
            .get::<KeyRecord>(crate::keys::store_key(&b.key_id))
            .await?
        else {
            continue;
        };
        if record.status == KeyStatus::Active
            && share_material(
                &materials_of(&record.public_key, Some(&record.key_type)),
                &wanted,
            )
        {
            return Ok(Some(record));
        }
    }
    Ok(None)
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

/// The refusal of a change taking out a key whose secret another role key of
/// the same identity holds ([`RemovalScope::shared_secret`]): the VTA never
/// derives two role keys at one path, so this is an inconsistency of the
/// identity's own records, not a reach into another's — refused, logged, not
/// alerted. Names the records: they are the identity's own.
pub fn refuse_shared_secret(did: &str, shared: &[KeyRecord]) -> AppError {
    let ids: Vec<&str> = shared.iter().map(|r| r.key_id.as_str()).collect();
    tracing::warn!(
        did,
        records = ?ids,
        "a change to an identity takes out a key whose secret another of its own role keys holds; refused"
    );
    AppError::Conflict(format!(
        "{did}'s change takes out a key whose secret another of {did}'s own role keys also holds \
         ({}), at the same derivation path. Retiring that key with the change would leave a \
         document naming a key this VTA refuses, and leaving it would leave the secret usable \
         (VTI-KEY-125), so the change is refused and nothing is published. Take both keys out \
         in one change, or the other key first, and preview again",
        ids.join(", ")
    ))
}

/// Write the key record and custodian record of `key`, a role key of `did` found
/// again from the seed (`did_webvh::key_recovery`), where it has neither: the
/// change that made it is lost, and its plan with it.
pub async fn record_recovered(
    keys_ks: &KeyspaceHandle,
    key: &PendingKey,
    did: &str,
    level: KeyAssuranceLevel,
) -> Result<(), AppError> {
    let (record, bound) = records_for("recovered", key, did, level, crate::clock::now())
        .map_err(|e| AppError::Validation(e.to_string()))?;
    let record_key = crate::keys::store_key(&record.key_id);
    let binding_row = binding_key(&record.key_id);
    let mut batch = Batch::new();
    batch.require_absent(record_key.clone());
    batch.require_absent(binding_row.clone());
    batch.insert(record_key, &record)?;
    batch.insert(binding_row, &bound)?;
    if keys_ks.apply_batch(batch).await?.is_applied() {
        Ok(())
    } else {
        Err(AppError::Conflict(format!(
            "{} has a record already",
            record.key_id
        )))
    }
}

/// The key record and custodian record of one pending key, as `did`'s, minted
/// by the plan `preview_id`.
fn records_for(
    preview_id: &str,
    key: &PendingKey,
    did: &str,
    level: KeyAssuranceLevel,
    now: SystemTime,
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
        preview_id: preview_id.to_string(),
        bound_at: crate::clock::unix_secs(now),
    };
    Ok((record, bound))
}

#[cfg(test)]
#[path = "role_keys_tests.rs"]
mod tests;
