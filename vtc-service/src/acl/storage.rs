//! CRUD helpers for [`super::VtcAclEntry`].
//!
//! Mirrors the shape of `vti_common::acl`'s helper set but speaks
//! the VTC's role taxonomy. The on-disk key prefix (`acl:`) is
//! unchanged, so a vtc-service binary built against this module
//! can read rows that Phase 0 wrote via `vti_common::acl::*`
//! without an explicit migration.
//!
//! ## What's intentionally missing
//!
//! - `check_acl` / `check_acl_full` — those return a
//!   `vti_common::acl::Role`. Auth-time role checks still flow
//!   through those helpers; vtc-service's PR-1 keeps consuming
//!   them as-is and only the storage path reshapes. Phase-2
//!   tightens the auth helpers to use `VtcRole` once the
//!   downstream session / passkey code is ready for the shift.
//! - `validate_role_assignment` — same reason. Phase-2.
//!
//! ## Pagination
//!
//! [`list_acl_entries_paginated`] returns a
//! [`vti_common::pagination::Paginated`] for the GET-list
//! endpoints under §M1.4. The unpaginated
//! [`list_acl_entries`] keeps the call sites that walked the
//! full keyspace (audit, emergency-bootstrap cleanup) working
//! without rewriting them.

use vtc_audit::AuditKey;
use vti_common::acl::Role;
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;
use vti_common::pagination::{Cursor, Paginated, paginate};
use vti_common::store::{Batch, KeyspaceHandle};

use super::entry::{Suspension, VtcAclEntry, decode, iter};

pub(crate) fn acl_key(did: &str) -> String {
    format!("acl:{did}")
}

/// `entry` as a write of it stores it (`super::lineage`): with the id of the
/// row it replaces (`prior`), or a fresh one, and a version above `prior`'s.
///
/// The writer record and a suspension are `prior`'s, whatever the write
/// carries (VTI-ACL-074: "An amendment by another writer MUST NOT change that
/// record"). Only a transfer or a re-establishment changes them, and both
/// write the row in their own batch, not through here. `delegated_by` may
/// follow the latest writer; the record does not.
///
/// The writer is recorded when the entry is first written with
/// administrative authority — a new entry, or one that held none (it then
/// had nothing anybody wrote) — as the entry `delegated_by` names.
///
/// Refused when `prior` lapsed at its expiry with something it wrote still
/// standing on it and this write would renew it: the lapse is a departure
/// (VTI-ACL-074), carried out first ([`super::departure::lapse_if_due`]).
pub(crate) async fn stamp(
    ks: &KeyspaceHandle,
    entry: &VtcAclEntry,
    prior: Option<&VtcAclEntry>,
) -> Result<VtcAclEntry, AppError> {
    let mut out = entry.clone();
    if out.lineage.entry_id.is_none() {
        out.lineage.entry_id = Some(
            prior
                .and_then(|p| p.lineage.entry_id.clone())
                .unwrap_or_else(super::lineage::new_entry_id),
        );
    }
    let floor = prior.map_or(0, |p| p.lineage.version);
    if out.lineage.version <= floor {
        out.lineage.version = floor + 1;
    }
    let now = vti_common::auth::session::now_epoch();
    if let Some(p) = prior
        && p.is_expired(now)
        && !out.is_expired(now)
        && !super::departure::dependants_of(ks, p, &[])
            .await?
            .is_empty()
    {
        return Err(AppError::Conflict(format!(
            "{}'s entry lapsed at its expiry with entries, appointments or bindings it wrote \
             still standing on it; the lapse is a departure (VTI-ACL-074) and is carried out \
             before the entry is renewed — nothing was written, retry",
            p.did
        )));
    }
    match prior {
        Some(p) if p.admin.is_administrator() => {
            out.lineage.writer_entry = p.lineage.writer_entry.clone();
            out.lineage.suspension = p.lineage.suspension.clone();
        }
        _ => {
            if let Some(p) = prior {
                out.lineage.suspension = p.lineage.suspension.clone();
            }
            out.lineage.writer_entry = match out.delegated_by.as_deref() {
                Some(d) if d != out.did && out.admin.is_administrator() => {
                    super::departure::entry_id_of(ks, d).await?
                }
                _ => None,
            };
        }
    }
    Ok(out)
}

/// The entry stored in `bytes`, if they decode.
fn decoded(bytes: &[u8]) -> Option<VtcAclEntry> {
    decode(bytes).ok()
}

/// Map a stored entry to the `vti_common::acl::Role` the JWT/session layer
/// understands.
///
/// **Any administrative role** signs in (`vtc-admin-roles.md` §6): a
/// moderator, an auditor or an approver reaches the console as well as a
/// community administrator. What each may then *do* is never read from the
/// session — every gate asks the entry's capabilities at execution time
/// ([`super::VtcAclEntry::can`], [`require_capability`]). So the session role
/// is only "an administrator of some kind", and is `Admin` for all of them.
///
/// An entry with no administrative role is refused with a clean `Forbidden`,
/// whatever its community role — `member`, `issuer` and the community role
/// `admin` with no administrative authority alike. Fails closed, and the
/// message carries neither serde internals nor the role name (this is consumed
/// on the unauthenticated `/auth/challenge` path).
pub fn auth_role_for(entry: &VtcAclEntry) -> Result<Role, AppError> {
    // A suspended dependant of a departed writer — or one standing on a writer
    // that has departed — confers nothing, sign-in included (VTI-ACL-075).
    if let Some(refusal) = entry.departure_refusal() {
        return Err(refusal);
    }
    if entry.admin.is_administrator() {
        Ok(Role::Admin)
    } else {
        Err(AppError::Forbidden(
            "DID is not permitted to authenticate on this VTC".into(),
        ))
    }
}

/// VTC analogue of `vti_common::acl::check_acl_full`: resolve a DID's auth
/// role from the VTC ACL.
///
/// **Use this — not `vti_common::acl::check_acl[_full]` — for every
/// auth-time ACL gate on the VTC store.** This decoder never 500s on a VTC
/// role; it returns a clean `Forbidden` for absent / expired / non-administrator
/// rows. P0.16.
///
/// The context list it returns is always empty: a VTC entry holds no contexts
/// (**VTI-VTC-010**). That makes every administrator's session claims read as
/// unscoped to the shared `vti_common` helpers — which is why **no gate in this
/// service may be a claims check**. Each operation asks the capability it needs
/// of the signer's live entry ([`require_capability`]). A signed administrative
/// document is authorized as a [`super::AdminActor`], not as claims: it carries
/// the entry and answers `can`, and nothing role-shaped (#2580). This function
/// remains for the console and portal session doors (`routes::auth`).
pub async fn resolve_auth_role(
    acl_ks: &KeyspaceHandle,
    did: &str,
) -> Result<(Role, Vec<String>), AppError> {
    let entry = get_acl_entry(acl_ks, did)
        .await?
        .ok_or_else(|| AppError::Forbidden(format!("DID not in ACL: {did}")))?;
    if entry.is_expired(now_epoch()) {
        return Err(AppError::Forbidden(format!("ACL entry expired: {did}")));
    }
    let role = auth_role_for(&entry)?;
    Ok((role, Vec::new()))
}

/// Read `did`'s live entry and require it to hold `cap` at `resource`
/// (`None` = community-wide). **The** gate every administrative operation
/// goes through (**VTI-ACL-030**, **-034**, **-036**): read now, never from a
/// session or credential summarising it.
///
/// A missing, expired or insufficient entry is `Forbidden`, naming the
/// capability so the operator knows which grant is missing.
pub async fn require_capability(
    acl_ks: &KeyspaceHandle,
    did: &str,
    cap: super::Capability,
    resource: Option<&super::ResourceQualifier>,
) -> Result<VtcAclEntry, AppError> {
    let entry = get_acl_entry(acl_ks, did).await?;
    if let Some(refusal) = entry.as_ref().and_then(VtcAclEntry::departure_refusal) {
        return Err(refusal);
    }
    match entry {
        Some(e) if e.can(cap, resource) => Ok(e),
        Some(VtcAclEntry {
            suspension: Some(s),
            ..
        }) => Err(s.refusal(did)),
        _ => Err(capability_refusal(did, cap, resource)),
    }
}

/// [`require_capability`] at any qualifier.
pub async fn require_any_capability(
    acl_ks: &KeyspaceHandle,
    did: &str,
    cap: super::Capability,
) -> Result<VtcAclEntry, AppError> {
    let entry = get_acl_entry(acl_ks, did).await?;
    if let Some(refusal) = entry.as_ref().and_then(VtcAclEntry::departure_refusal) {
        return Err(refusal);
    }
    match entry {
        Some(e) if e.can_any(cap) => Ok(e),
        Some(VtcAclEntry {
            suspension: Some(s),
            ..
        }) => Err(s.refusal(did)),
        _ => Err(capability_refusal(did, cap, None)),
    }
}

/// The refusal for a missing capability.
pub fn capability_refusal(
    did: &str,
    cap: super::Capability,
    resource: Option<&super::ResourceQualifier>,
) -> AppError {
    let at = resource.map(|r| format!(" at {r}")).unwrap_or_default();
    AppError::Forbidden(format!(
        "{did} does not hold {cap}{at} — this operation needs it (VTI-ACL-030). An \
         administrator holding vtc.roles.assign can grant it with acl/update"
    ))
}

/// Retrieve an ACL entry by DID. `Ok(None)` if absent.
///
/// A suspension pending a cooling-off reduction is read beside the row
/// ([`get_suspension`]) and set on the entry, so every authorization question
/// asked of it answers as the suspension requires (`vtc-action-list.md` §8.2).
pub async fn get_acl_entry(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<VtcAclEntry>, AppError> {
    let key = acl_key(did);
    let raw = ks.get_raw(key.as_bytes()).await?;
    match raw {
        Some(bytes) => {
            let mut entry = decode(&bytes)?;
            // A custom role's ceiling is its definition as stored now
            // (VTI-ACL-011: none stored, nothing conferred).
            super::roles::resolve(ks, &mut entry).await?;
            entry.suspension = get_suspension(ks, did).await?;
            super::departure::resolve_writers(ks, std::slice::from_mut(&mut entry)).await;
            Ok(Some(entry))
        }
        None => Ok(None),
    }
}

// ---------- suspension markers ----------

/// `suspended:<did>` → the [`Suspension`] an open cooling-off reduction holds
/// on that subject (`vtc-action-list.md` §8.2). Kept in the ACL keyspace so
/// that every read of an entry finds it beside the row.
///
/// The action list is the source of truth and writes these
/// ([`crate::admin_actions`]): a marker is written **before** the action
/// record that holds it and removed **after** the record closes, so a crash
/// between the two leaves a marker with no open action — the entry
/// over-restricted, never an open reduction whose subject still acts — and
/// [`crate::admin_actions::reconcile_suspensions`] settles it at the next
/// start and every sweep.
pub(crate) const SUSPENSION_PREFIX: &str = "suspended:";

fn suspension_key(did: &str) -> String {
    format!("{SUSPENSION_PREFIX}{did}")
}

/// The suspension held on `did`, if any.
pub async fn get_suspension(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<Suspension>, AppError> {
    ks.get(suspension_key(did)).await
}

/// Record that `did` is suspended by `s`.
pub async fn put_suspension(
    ks: &KeyspaceHandle,
    did: &str,
    s: &Suspension,
) -> Result<(), AppError> {
    ks.insert(suspension_key(did), s).await?;
    // Authority moved: open console streams re-check their callers.
    crate::admin_events::notify_authority();
    Ok(())
}

/// Lift the suspension on `did`.
pub async fn remove_suspension(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    ks.remove(suspension_key(did)).await?;
    crate::admin_events::notify_authority();
    Ok(())
}

/// Every suspension marker, by subject DID.
pub async fn list_suspensions(
    ks: &KeyspaceHandle,
) -> Result<std::collections::HashMap<String, Suspension>, AppError> {
    let mut out = std::collections::HashMap::new();
    for (k, v) in ks
        .prefix_iter_raw(SUSPENSION_PREFIX.as_bytes().to_vec())
        .await?
    {
        let did = String::from_utf8_lossy(&k[SUSPENSION_PREFIX.len()..]).into_owned();
        match serde_json::from_slice::<Suspension>(&v) {
            Ok(s) => {
                out.insert(did, s);
            }
            Err(e) => tracing::warn!(%did, error = %e, "unreadable suspension marker"),
        }
    }
    Ok(out)
}

/// Resolve entries read raw from the keyspace as [`get_acl_entry`] resolves
/// one: each custom role's stored definition, and any suspension held on it.
pub(crate) async fn resolve_entries(
    ks: &KeyspaceHandle,
    entries: &mut [VtcAclEntry],
) -> Result<(), AppError> {
    super::roles::resolve_all(ks, entries).await?;
    apply_suspensions(ks, entries).await?;
    super::departure::resolve_writers(ks, entries).await;
    Ok(())
}

async fn apply_suspensions(
    ks: &KeyspaceHandle,
    entries: &mut [VtcAclEntry],
) -> Result<(), AppError> {
    let mut marks = list_suspensions(ks).await?;
    if marks.is_empty() {
        return Ok(());
    }
    for e in entries.iter_mut() {
        e.suspension = marks.remove(&e.did);
    }
    Ok(())
}

// ---------- the authority index ----------

/// `acladmin:<did>` — the entries that hold any authority beyond membership:
/// an administrative role or any act / approve scope
/// ([`super::AdminAuthority`]), a resource grant or a group grant. Every
/// question of the form "who may decide / approve / acknowledge / manage …"
/// is answered from these entries alone, so it reads them through this index
/// instead of decoding the whole ACL, which holds one row per member (#2602).
///
/// The rule is on the **stored** fields only ([`holds_authority`]), never on
/// anything resolved at read time (a custom role's definition, a suspension),
/// so a write of the entry alone decides its row. Every writer of an entry
/// writes the row in the same store batch as the entry ([`store_acl_entry`],
/// [`delete_acl_entry`], [`move_acl_entry`]), and boot and a restore rebuild
/// it ([`rebuild_authority_index`]) for rows written before it existed.
///
/// A superset is harmless — a reader re-checks [`holds_authority`] on the
/// entry it reads, and a DID with no entry contributes nothing. A subset is
/// not: an administrator missing here would be left out of an approver count
/// (VTI-APV-009), so nothing may write an entry without its row.
const AUTHORITY_PREFIX: &str = "acladmin:";

pub(crate) fn authority_key(did: &str) -> String {
    format!("{AUTHORITY_PREFIX}{did}")
}

/// Whether `entry`, as stored, holds any authority beyond membership — the
/// rule for its `acladmin:` row. Deliberately wide: an administrative role of
/// any kind, any act or approve scope written beside none, any resource
/// grant, any group grant. What each confers is the reader's to decide.
pub fn holds_authority(entry: &VtcAclEntry) -> bool {
    use super::capability::{CapabilityScope, VtcActScope};
    let a = &entry.admin;
    a.admin_role.is_some()
        || a.act != VtcActScope::None
        || a.capabilities != CapabilityScope::None
        || a.approve != VtcActScope::None
        || a.approve_capabilities != CapabilityScope::None
        || !entry.resource_grants.is_empty()
        || !entry.group_grants.is_empty()
}

/// Put `entry`'s index rows (authority and git grant holder) into `batch`
/// beside the entry itself.
pub(crate) fn index_rows(batch: &mut Batch, entry: &VtcAclEntry) {
    if holds_authority(entry) {
        batch.insert_raw(authority_key(&entry.did), b"1".to_vec());
    } else {
        batch.remove(authority_key(&entry.did));
    }
    if !entry.resource_grants.is_empty() {
        batch.insert_raw(super::resource_grant::holder_key(&entry.did), b"1".to_vec());
    }
}

/// Every entry that holds authority beyond membership ([`holds_authority`]),
/// read through the `acladmin:` index and resolved as [`list_acl_entries`]
/// resolves them (custom role ceilings, suspensions).
///
/// The answer for every caller that keeps only administrators, approvers or
/// grant holders out of [`list_acl_entries`]: the same entries, at a cost in
/// the number of authority holders rather than the number of members.
pub async fn list_authority_entries(ks: &KeyspaceHandle) -> Result<Vec<VtcAclEntry>, AppError> {
    let mut entries = Vec::new();
    for key in ks.prefix_keys(AUTHORITY_PREFIX.as_bytes().to_vec()).await? {
        let did = String::from_utf8_lossy(&key[AUTHORITY_PREFIX.len()..]).into_owned();
        let Some(raw) = ks.get_raw(acl_key(&did).into_bytes()).await? else {
            continue;
        };
        match decode(&raw) {
            Ok(entry) if holds_authority(&entry) => entries.push(entry),
            Ok(_) => {}
            Err(err) => tracing::warn!(%did, error = %err, "skipping unparseable acl entry"),
        }
    }
    super::roles::resolve_all(ks, &mut entries).await?;
    apply_suspensions(ks, &mut entries).await?;
    super::departure::resolve_writers(ks, &mut entries).await;
    Ok(entries)
}

/// Rebuild the `acladmin:` index from every entry — at boot and after a
/// restore, so rows written before the index existed, or restored without it,
/// are indexed before anything is authorized from it. Removes rows naming a
/// DID that no longer holds authority. Returns how many entries are indexed.
pub async fn rebuild_authority_index(ks: &KeyspaceHandle) -> Result<usize, AppError> {
    let holders: std::collections::BTreeSet<String> = iter(ks)
        .await?
        .into_iter()
        .filter(holds_authority)
        .map(|e| e.did)
        .collect();
    let mut batch = Batch::new();
    for key in ks.prefix_keys(AUTHORITY_PREFIX.as_bytes().to_vec()).await? {
        let did = String::from_utf8_lossy(&key[AUTHORITY_PREFIX.len()..]).into_owned();
        if !holders.contains(&did) {
            batch.remove(key);
        }
    }
    for did in &holders {
        batch.insert_raw(authority_key(did), b"1".to_vec());
    }
    if !batch.is_empty() {
        ks.apply_batch(batch).await?;
    }
    Ok(holders.len())
}

/// Move `old_did`'s entry to `successor.did` (a key rotation) with its index
/// rows, as one conditional store batch. The authority and grant-holder rows
/// move with the entry, so a rotated administrator is never missing from
/// either index.
///
/// A move renames an entry and does nothing else (VTI-CLT-029), and it is this
/// function that holds every caller to that:
///
/// - `successor` must be the entry **as stored now**, apart from its DID and
///   its `updated_*` stamps, and with `expected` the row must also still be
///   those bytes. Anything else is `SourceChanged`: a change made since the
///   caller read the entry is never undone.
/// - An entry whose reduction is cooling off does not move
///   (`vtc-action-list.md` §8.2): the suspension and the action name its DID.
///   Refused with the suspension's own refusal, and a condition of the batch,
///   so one raised meanwhile refuses the move too.
/// - Nor does a dependant suspended by its writer's departure (VTI-ACL-075).
/// - `successor.did` has no entry, and no suspension is held on it.
///
/// A reduction still waiting for others' consent sets no suspension; the
/// callers hold it off with `crate::acl::ops::hold_for_move`.
pub async fn move_acl_entry(
    ks: &KeyspaceHandle,
    old_did: &str,
    expected: Option<Vec<u8>>,
    successor: &VtcAclEntry,
) -> Result<vti_common::store::MoveOutcome, AppError> {
    use vti_common::store::{BatchOutcome, MoveOutcome};
    let old_key = acl_key(old_did);
    let new_key = acl_key(&successor.did);
    let Some(stored) = ks.get_raw(old_key.as_bytes()).await? else {
        return Ok(MoveOutcome::SourceMissing);
    };
    if expected.is_some_and(|e| e != stored) {
        return Ok(MoveOutcome::SourceChanged);
    }
    let current = decode(&stored)?;
    if renamed_form(&current)? != renamed_form(successor)? {
        return Ok(MoveOutcome::SourceChanged);
    }
    if let Some(s) = get_suspension(ks, old_did).await? {
        return Err(s.refusal(old_did));
    }
    if let Some(s) = &current.lineage.suspension {
        return Err(AppError::Forbidden(s.message(old_did)));
    }
    // The entry keeps its id across a rotation: what it wrote names that id.
    let mut successor = successor.clone();
    successor.lineage = current.lineage.clone();
    let successor = &stamp(ks, &successor, Some(&current)).await?;
    let mut batch = Batch::new();
    // Checks 0 and 1: the source is there, exactly as read.
    batch.require_present(old_key.clone());
    batch.require_unchanged(old_key.clone(), stored);
    // Checks 2 and 3: the target is free.
    batch.require_absent(new_key.clone());
    batch.require_absent(suspension_key(&successor.did));
    // Check 4: no reduction of the entry is cooling off.
    batch.require_absent(suspension_key(old_did));
    // The entry's last moves are still those checked against the interval.
    super::moves::move_into_batch(ks, &mut batch, old_did, &successor.did).await?;
    batch.insert(new_key, successor)?;
    batch.remove(old_key);
    batch.remove(authority_key(old_did));
    batch.remove(super::resource_grant::holder_key(old_did));
    index_rows(&mut batch, successor);
    let outcome = match ks.apply_batch(batch).await? {
        BatchOutcome::Applied => MoveOutcome::Moved,
        BatchOutcome::Refused { check: 0 } => MoveOutcome::SourceMissing,
        BatchOutcome::Refused { check: 2 | 3 } => MoveOutcome::TargetExists,
        BatchOutcome::Refused { check: 4 } => {
            return Err(match get_suspension(ks, old_did).await? {
                Some(s) => s.refusal(old_did),
                None => AppError::Conflict(format!(
                    "{old_did} was suspended while its entry was being moved; nothing was \
                     moved — send it again"
                )),
            });
        }
        BatchOutcome::Refused { .. } => MoveOutcome::SourceChanged,
    };
    if outcome == MoveOutcome::Moved {
        crate::admin_events::notify_authority();
    }
    Ok(outcome)
}

/// `entry` as stored, without what a move may change — its DID and who last
/// updated it — and without its lineage, which the move takes from the row
/// itself.
fn renamed_form(entry: &VtcAclEntry) -> Result<serde_json::Value, AppError> {
    let mut entry = entry.clone();
    entry.lineage = Default::default();
    let mut v = serde_json::to_value(&entry)?;
    if let Some(o) = v.as_object_mut() {
        for k in ["did", "updated_at", "updated_by"] {
            o.remove(k);
        }
    }
    Ok(v)
}

/// Store (create or overwrite) an ACL entry.
///
/// The entry and its index rows — the git grant-holder index and the
/// authority index ([`list_authority_entries`]) — are one store batch, so a
/// crash can never leave an entry its index rows disagree with.
///
/// Unconditional: no check of what is stored. Never use it to write back an
/// entry that was read and changed — that is [`modify_acl_entry`] (or
/// [`replace_acl_entry_if_unchanged`]), so a change made meanwhile is not
/// overwritten — nor to create an entry for a DID that should not have one
/// yet — that is [`create_acl_entry_if_absent`], so an entry written between
/// the absence check and the write is refused rather than replaced. This raw
/// store is for a writer that owns the row outright (a restore, test
/// fixtures).
pub async fn store_acl_entry(ks: &KeyspaceHandle, entry: &VtcAclEntry) -> Result<(), AppError> {
    let prior = ks.get_raw(acl_key(&entry.did).as_bytes()).await?;
    let exists = prior.is_some();
    let prior = prior.as_deref().and_then(decoded);
    let entry = &stamp(ks, entry, prior.as_ref()).await?;
    let mut batch = Batch::new();
    super::moves::entry_into_batch(ks, &mut batch, &entry.did, exists).await?;
    batch.insert(acl_key(&entry.did), entry)?;
    index_rows(&mut batch, entry);
    if !ks.apply_batch(batch).await?.is_applied() {
        return Err(AppError::Conflict(format!(
            "{}'s entry moved to a new key meanwhile; nothing was written",
            entry.did
        )));
    }
    // Authority moved: open console streams re-check their callers' readable
    // topics before their next byte (`crate::admin_events`).
    crate::admin_events::notify_authority();
    Ok(())
}

// ---------- conditional writes ----------
//
// Every write that depends on what an entry held — a creation that must not
// replace an entry, a change made to an entry as read, a removal of the entry
// that was checked — is one conditional store batch: applied only while the
// row is still absent, or still exactly the bytes that were read. A plain
// read, change and store let a concurrent creation be replaced (losing the
// roles it held) and let a writer holding an older read put back what an
// administrator had just narrowed.

pub use vti_common::acl::{ACL_ENTRY_WRITE_ATTEMPTS, AclWriteRetry, CreateRefused, lock_acl_entry};

/// Another row a conditional write is bound to, as `(did, bytes)` from
/// [`get_acl_entry_with_bytes`]: typically the writer's own entry, as read
/// when its authority was checked. The write applies only while that row is
/// still exactly those bytes, so a writer demoted or revoked meanwhile does not
/// act on authority it no longer holds.
pub type BoundRow<'a> = Option<(&'a str, Vec<u8>)>;

/// [`get_acl_entry`], with the row's stored bytes for a later conditional
/// write ([`replace_acl_entry_if_unchanged`], [`delete_acl_entry_if_unchanged`],
/// or a [`BoundRow`]).
pub async fn get_acl_entry_with_bytes(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<(VtcAclEntry, Vec<u8>)>, AppError> {
    let Some(bytes) = ks.get_raw(acl_key(did).as_bytes()).await? else {
        return Ok(None);
    };
    let mut entry = decode(&bytes)?;
    super::roles::resolve(ks, &mut entry).await?;
    entry.suspension = get_suspension(ks, did).await?;
    super::departure::resolve_writers(ks, std::slice::from_mut(&mut entry)).await;
    Ok(Some((entry, bytes)))
}

/// The stored form of `entry`: what a write of it puts on the row. Fields
/// resolved at read time (a custom role's definition, a suspension) are not
/// part of it.
fn stored_form(entry: &VtcAclEntry) -> Result<serde_json::Value, AppError> {
    Ok(serde_json::to_value(entry)?)
}

/// The bytes `did`'s row holds now, when it still stores what `as_read` held
/// — an entry a caller read earlier through [`get_acl_entry`] and checked —
/// for a conditional write bound to it. `None` when the row is gone or holds
/// anything else: the caller's checks no longer describe it.
pub async fn bytes_if_still(
    ks: &KeyspaceHandle,
    as_read: &VtcAclEntry,
) -> Result<Option<Vec<u8>>, AppError> {
    let Some(bytes) = ks.get_raw(acl_key(&as_read.did).as_bytes()).await? else {
        return Ok(None);
    };
    let Ok(stored) = decode(&bytes) else {
        return Ok(None);
    };
    Ok((stored_form(&stored)? == stored_form(as_read)?).then_some(bytes))
}

/// Create `entry` in one conditional write: only while `entry.did` has no
/// entry, and — with `granter` — only while the granter's row is still exactly
/// the bytes its authority was checked against. Two creations of one DID
/// cannot both pass an absence check and both write: the later one is
/// refused with [`CreateRefused::Exists`] and writes nothing.
pub async fn create_acl_entry_if_absent(
    ks: &KeyspaceHandle,
    entry: &VtcAclEntry,
    granter: BoundRow<'_>,
) -> Result<Result<(), CreateRefused>, AppError> {
    use vti_common::store::BatchOutcome;
    let entry = &stamp(ks, entry, None).await?;
    let mut batch = Batch::new();
    batch.require_absent(acl_key(&entry.did));
    if let Some((did, bytes)) = granter {
        batch.require_unchanged(acl_key(did), bytes);
    }
    super::moves::entry_into_batch(ks, &mut batch, &entry.did, false).await?;
    batch.insert(acl_key(&entry.did), entry)?;
    index_rows(&mut batch, entry);
    match ks.apply_batch(batch).await? {
        BatchOutcome::Applied => {}
        BatchOutcome::Refused { check: 0 } => return Ok(Err(CreateRefused::Exists)),
        BatchOutcome::Refused { .. } => return Ok(Err(CreateRefused::GranterChanged)),
    }
    crate::admin_events::notify_authority();
    Ok(Ok(()))
}

/// The refusal for a creation that lost to another writer: nothing was
/// written.
pub fn create_refusal(did: &str, refused: CreateRefused) -> AppError {
    match refused {
        CreateRefused::Exists => AppError::Conflict(format!(
            "an ACL entry for {did} was written while this one was being created; nothing was \
             written — re-read it and retry"
        )),
        CreateRefused::GranterChanged => AppError::Conflict(format!(
            "the granting entry changed while the ACL entry for {did} was being created; \
             nothing was written — retry"
        )),
    }
}

/// Replace `entry.did`'s row with `entry`, only while the row still holds
/// exactly `expected` — the bytes [`get_acl_entry_with_bytes`] (or
/// [`bytes_if_still`]) returned — and, with `bound`, while that row is
/// unchanged too. `Ok(false)` when either changed or went meanwhile: nothing
/// is written, and the caller re-reads and re-applies its change.
pub async fn replace_acl_entry_if_unchanged(
    ks: &KeyspaceHandle,
    expected: Vec<u8>,
    entry: &VtcAclEntry,
    bound: BoundRow<'_>,
) -> Result<bool, AppError> {
    let key = acl_key(&entry.did);
    let entry = &stamp(ks, entry, decoded(&expected).as_ref()).await?;
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), expected);
    if let Some((did, bytes)) = bound {
        batch.require_unchanged(acl_key(did), bytes);
    }
    batch.insert(key, entry)?;
    index_rows(&mut batch, entry);
    if !ks.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    crate::admin_events::notify_authority();
    Ok(true)
}

/// Read-modify-write of `did`'s entry as one compare-and-set, with
/// [`AclWriteRetry::attempts`]. See [`modify_acl_entry_with`].
pub async fn modify_acl_entry<T, F>(
    ks: &KeyspaceHandle,
    did: &str,
    apply: F,
) -> Result<Option<(VtcAclEntry, T)>, AppError>
where
    F: FnMut(&mut VtcAclEntry) -> Result<T, AppError>,
{
    modify_acl_entry_with(ks, did, AclWriteRetry::attempts(), apply).await
}

/// Read-modify-write of `did`'s entry as one compare-and-set.
///
/// Runs under this process's lock on `did` ([`lock_acl_entry`]). `apply`
/// changes the entry as read; the result is written only while the row still
/// holds exactly the bytes that were read. When another writer got there
/// first, the entry is read again and `apply` runs again on the fresh one, for
/// as long as `retry` allows. So `apply` sets only the fields its caller owns
/// and re-checks, on the entry it is given, whatever its change depends on —
/// it never writes back a field as an earlier read had it.
///
/// - `Ok(None)`: `did` has no entry (or it went meanwhile); nothing is written.
/// - `Ok(Some((entry, t)))`: `entry` is what is stored now and `t` is what the
///   last `apply` returned. When `apply` left the entry as it was, nothing is
///   written.
/// - An error from `apply` is returned as is, with nothing written.
/// - [`AppError::Conflict`] when every attempt lost the race; nothing was
///   written. It never falls back to an unconditional write.
pub async fn modify_acl_entry_with<T, F>(
    ks: &KeyspaceHandle,
    did: &str,
    mut retry: AclWriteRetry,
    mut apply: F,
) -> Result<Option<(VtcAclEntry, T)>, AppError>
where
    F: FnMut(&mut VtcAclEntry) -> Result<T, AppError>,
{
    let _lock = lock_acl_entry(did).await;
    loop {
        let Some((mut entry, expected)) = get_acl_entry_with_bytes(ks, did).await? else {
            return Ok(None);
        };
        let before = stored_form(&entry)?;
        let out = apply(&mut entry)?;
        if entry.did != did {
            return Err(AppError::Internal(format!(
                "an ACL entry update may not change the entry's DID ({did})"
            )));
        }
        if stored_form(&entry)? == before {
            return Ok(Some((entry, out)));
        }
        let entry = stamp(ks, &entry, decoded(&expected).as_ref()).await?;
        if replace_acl_entry_if_unchanged(ks, expected, &entry, None).await? {
            return Ok(Some((entry, out)));
        }
        if !retry.another() {
            return Err(retry.exhausted(did));
        }
    }
}

/// Write `did`'s entry from what is stored now, creating it when there is
/// none: `apply` is given the entry as read (`None` when absent) and returns
/// the entry to store, or `None` to write nothing. Written only while the row
/// is still what was read — absent for a creation — and, when another writer
/// got there first, read again and `apply` run again, for as long as `retry`
/// allows. Under this process's lock on `did`.
///
/// Returns what is stored now (`None`: absent and nothing written), with what
/// the last `apply` returned. [`AppError::Conflict`] when every attempt lost
/// the race; nothing was written.
pub async fn upsert_acl_entry<T, F>(
    ks: &KeyspaceHandle,
    did: &str,
    mut retry: AclWriteRetry,
    mut apply: F,
) -> Result<(Option<VtcAclEntry>, T), AppError>
where
    F: FnMut(Option<VtcAclEntry>) -> Result<(Option<VtcAclEntry>, T), AppError>,
{
    let _lock = lock_acl_entry(did).await;
    loop {
        let read = get_acl_entry_with_bytes(ks, did).await?;
        let (prior, expected) = match read {
            Some((e, bytes)) => (Some(e), Some(bytes)),
            None => (None, None),
        };
        let before = prior.as_ref().map(stored_form).transpose()?;
        let (next, out) = apply(prior.clone())?;
        let Some(next) = next else {
            return Ok((prior, out));
        };
        if next.did != did {
            return Err(AppError::Internal(format!(
                "an ACL entry write may not change the entry's DID ({did})"
            )));
        }
        let written = match expected {
            Some(_) if before.as_ref() == Some(&stored_form(&next)?) => {
                return Ok((Some(next), out));
            }
            Some(bytes) => {
                let stamped = stamp(ks, &next, decoded(&bytes).as_ref()).await?;
                let ok = replace_acl_entry_if_unchanged(ks, bytes, &stamped, None).await?;
                if ok {
                    return Ok((Some(stamped), out));
                }
                false
            }
            None => {
                let stamped = stamp(ks, &next, None).await?;
                if create_acl_entry_if_absent(ks, &stamped, None)
                    .await?
                    .is_ok()
                {
                    return Ok((Some(stamped), out));
                }
                false
            }
        };
        if written {
            return Ok((Some(next), out));
        }
        if !retry.another() {
            return Err(retry.exhausted(did));
        }
    }
}

/// How many times [`delete_acl_entry`] re-reads the rows it changes after
/// another writer changed one between its read and its conditional write.
const DELETE_ATTEMPTS: usize = 64;

/// Which row a [`try_delete`] removes.
enum DeleteWhen<'a> {
    /// Whatever is stored.
    Any,
    /// Only the row holding exactly these bytes.
    Unchanged(&'a [u8]),
}

/// One attempt at removing `did`'s entry with its index rows, as one
/// conditional store batch. `keep_grants`: the resource grants the entry held
/// are kept aside for the git-namespace lifecycle (see [`delete_acl_entry`]).
/// `Ok(false)` when the row (or `bound`, or the kept grants) changed between
/// the read and the write, or — with [`DeleteWhen::Unchanged`] — is no longer
/// the expected one: nothing was written.
async fn try_delete(
    ks: &KeyspaceHandle,
    did: &str,
    when: DeleteWhen<'_>,
    bound: BoundRow<'_>,
    keep_grants: bool,
) -> Result<bool, AppError> {
    let key = acl_key(did);
    let departed_key = super::resource_grant::departed_key(did);
    let mut batch = Batch::new();
    match ks.get_raw(key.as_bytes()).await? {
        Some(bytes) => {
            if let DeleteWhen::Unchanged(expected) = when
                && bytes.as_slice() != expected
            {
                return Ok(false);
            }
            let grants = if keep_grants {
                decode(&bytes)
                    .map(|e| e.resource_grants)
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            batch.require_unchanged(key.clone(), bytes);
            if !grants.is_empty() {
                let kept_raw = ks.get_raw(departed_key.as_bytes()).await?;
                let mut kept: Vec<super::resource_grant::ResourceGrant> = match &kept_raw {
                    Some(raw) => serde_json::from_slice(raw)?,
                    None => Vec::new(),
                };
                match kept_raw {
                    Some(raw) => batch.require_unchanged(departed_key.clone(), raw),
                    None => batch.require_absent(departed_key.clone()),
                };
                kept.extend(grants);
                batch.insert(departed_key.clone(), &kept)?;
            }
            super::moves::removal_into_batch(ks, &mut batch, did).await?;
            batch.remove(key.clone());
        }
        // The expected row went meanwhile: nothing of it is left to remove.
        None if matches!(when, DeleteWhen::Unchanged(_)) => return Ok(false),
        // Nothing to remove but a stale index row — and only while no entry
        // has appeared, or this would strip a fresh entry's index.
        None => {
            batch.require_absent(key.clone());
        }
    }
    if let Some((other, bytes)) = bound {
        batch.require_unchanged(acl_key(other), bytes);
    }
    batch.remove(super::resource_grant::holder_key(did));
    batch.remove(authority_key(did));
    if ks.apply_batch(batch).await?.is_applied() {
        crate::admin_events::notify_authority();
        return Ok(true);
    }
    Ok(false)
}

/// Put the removal of `did`'s row, stored as `bytes`, into `batch` exactly as
/// [`delete_acl_entry`] removes it: its resource grants kept aside for the
/// git-namespace lifecycle, and its index rows removed. The caller adds the
/// row's own precondition. For a departure ([`super::departure`]), which removes
/// the entry in the batch that transfers or suspends what it wrote.
pub(crate) async fn removal_into_batch(
    ks: &KeyspaceHandle,
    batch: &mut Batch,
    did: &str,
    bytes: &[u8],
) -> Result<(), AppError> {
    let departed_key = super::resource_grant::departed_key(did);
    let grants = decode(bytes).map(|e| e.resource_grants).unwrap_or_default();
    if !grants.is_empty() {
        let kept_raw = ks.get_raw(departed_key.as_bytes()).await?;
        let mut kept: Vec<super::resource_grant::ResourceGrant> = match &kept_raw {
            Some(raw) => serde_json::from_slice(raw)?,
            None => Vec::new(),
        };
        match kept_raw {
            Some(raw) => batch.require_unchanged(departed_key.clone(), raw),
            None => batch.require_absent(departed_key.clone()),
        };
        kept.extend(grants);
        batch.insert(departed_key, &kept)?;
    }
    super::moves::removal_into_batch(ks, batch, did).await?;
    batch.remove(acl_key(did));
    batch.remove(super::resource_grant::holder_key(did));
    batch.remove(authority_key(did));
    Ok(())
}

/// Delete an ACL entry by DID. Idempotent — `Ok(())` whether the
/// row existed or not.
///
/// The resource grants the entry held go with it — they confer nothing
/// without a live entry (**VTI-ACL-037**) — and are kept aside for the
/// git-namespace lifecycle, which records each revocation and orphans what the
/// subject owned alone ([`super::resource_grant::keep_departed`]).
///
/// The removal, the kept grants and the holder index are one conditional store
/// batch, applied only while the entry (and any grants already kept) are still
/// what was read. Written separately, a crash between them lost the departed
/// grants or left them kept for an entry still in place, and a concurrent
/// rewrite of the entry could have its grants dropped unrecorded.
///
/// Removes whatever entry is stored. A removal decided on the entry as it was
/// read (its holder's coverage, an invitation's provisional entry) is
/// [`delete_acl_entry_if_unchanged`].
pub async fn delete_acl_entry(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    for _ in 0..DELETE_ATTEMPTS {
        if try_delete(ks, did, DeleteWhen::Any, None, true).await? {
            return Ok(());
        }
    }
    Err(AppError::Conflict(format!(
        "ACL entry for {did} kept changing while it was being deleted"
    )))
}

/// [`delete_acl_entry`], only while `did`'s row still holds exactly
/// `expected` (and `bound`, when given, is unchanged too). `Ok(false)` when
/// either changed or went meanwhile; nothing is deleted.
pub async fn delete_acl_entry_if_unchanged(
    ks: &KeyspaceHandle,
    did: &str,
    expected: &[u8],
    bound: BoundRow<'_>,
) -> Result<bool, AppError> {
    try_delete(ks, did, DeleteWhen::Unchanged(expected), bound, true).await
}

/// Remove `did`'s row and its index rows only while it still holds exactly
/// `expected`, keeping none of its resource grants aside: for the git
/// namespace's own writer ([`crate::git_ns::store::put_rights`]), removing an
/// `application` entry whose grants it has itself withdrawn.
pub(crate) async fn drop_acl_entry_if_unchanged(
    ks: &KeyspaceHandle,
    did: &str,
    expected: &[u8],
) -> Result<bool, AppError> {
    try_delete(ks, did, DeleteWhen::Unchanged(expected), None, false).await
}

/// Return every ACL entry in the keyspace. Unbounded — intended
/// for whole-keyspace operations like audit emission +
/// emergency-bootstrap cleanup, not for user-facing list
/// endpoints. Use [`list_acl_entries_paginated`] for those.
pub async fn list_acl_entries(ks: &KeyspaceHandle) -> Result<Vec<VtcAclEntry>, AppError> {
    let mut entries = iter(ks).await?;
    super::roles::resolve_all(ks, &mut entries).await?;
    apply_suspensions(ks, &mut entries).await?;
    super::departure::resolve_writers(ks, &mut entries).await;
    Ok(entries)
}

/// Paginated list. Signs the cursor under `audit_key` so it can't
/// be forged across communities.
///
/// Seeks to the cursor and reads one row past the page (to know whether
/// another follows), so a page costs its own size whatever the ACL holds —
/// not a scan and sort of every entry, which made walking the whole list
/// quadratic in the member count (#2601). The cursor is the same one
/// `paginate` issues (the last key returned), so a cursor from before this
/// change resumes where it left off.
pub async fn list_acl_entries_paginated(
    ks: &KeyspaceHandle,
    audit_key: &AuditKey,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Paginated<VtcAclEntry>, AppError> {
    let limit = limit.clamp(1, vti_common::pagination::MAX_LIMIT);
    let mut opts = vti_common::store::ScanOpts::new(b"acl:".to_vec(), limit + 1);
    if let Some(c) = cursor {
        opts = opts.after(c.last_key.clone());
    }
    let pairs = ks.scan_raw(opts).await?;
    // The page as `paginate` cuts it from the rows read; with no cursor of its
    // own (the seek already applied it) it ends where the rows run out.
    let mut page = paginate(pairs, None, limit, &audit_key.key, 0, decode)?;
    super::roles::resolve_all(ks, &mut page.items).await?;
    apply_suspensions(ks, &mut page.items).await?;
    Ok(page)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{AdminAuthority, VtcRole};
    use std::time::SystemTime;
    use vtc_audit::AuditKeyStore;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn temp_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store");
        let ks = store.keyspace("acl").expect("ks");
        (ks, dir)
    }

    fn entry(did: &str, role: VtcRole) -> VtcAclEntry {
        VtcAclEntry {
            did: did.into(),
            role,
            label: None,
            admin: AdminAuthority::none(),
            delegated_by: None,
            created_at: 1,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        }
    }

    #[tokio::test]
    async fn store_then_get_round_trip() {
        let (ks, _dir) = temp_ks().await;
        let e = entry("did:key:zMember1", VtcRole::Member);
        store_acl_entry(&ks, &e).await.unwrap();
        let got = get_acl_entry(&ks, "did:key:zMember1")
            .await
            .unwrap()
            .expect("entry present");
        // The store stamps an id and a version (VTI-ACL-074); the rest is as written.
        assert!(got.lineage.entry_id.is_some());
        assert_eq!(got.lineage.version, 1);
        let mut e = e;
        e.lineage = got.lineage.clone();
        assert_eq!(got, e);
    }

    #[tokio::test]
    async fn get_returns_none_for_unknown_did() {
        let (ks, _dir) = temp_ks().await;
        assert!(
            get_acl_entry(&ks, "did:key:zNobody")
                .await
                .unwrap()
                .is_none()
        );
    }

    fn entry_with_grant(did: &str) -> VtcAclEntry {
        let (capability, grade) =
            crate::acl::resource_grant::capability_for(crate::git_ns::model::Right::NsAdmin);
        let mut e = entry(did, VtcRole::Member);
        e.resource_grants = vec![crate::acl::resource_grant::ResourceGrant {
            capability,
            resource: "git-ns:github.com/acme".parse().unwrap(),
            grade,
            delegated_by: "did:key:zG".into(),
            granted_at: SystemTime::now(),
            expires_at: None,
            reason: None,
            subject_was_member: true,
            granter_was_member: true,
            break_glass: None,
            review: None,
            single_admin: None,
            delegator_entry: None,
            suspension: None,
            delegator_departed: false,
        }];
        e
    }

    /// Run `fut` to completion from inside a synchronous `apply`: another
    /// writer landing between a read-modify-write's read and its write.
    fn interleave<F: std::future::Future>(fut: F) -> F::Output {
        tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(fut))
    }

    fn admin_entry(did: &str) -> VtcAclEntry {
        let mut e = entry(did, VtcRole::Admin);
        e.admin = AdminAuthority::community_admin();
        e
    }

    /// Concurrent creations of one DID: exactly one lands, and the entry is
    /// that writer's — never replaced by a later one that also found the DID
    /// absent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_creates_keep_the_first_writer() {
        let (ks, _dir) = temp_ks().await;
        for round in 0..40 {
            let did = format!("did:key:zCreated{round}");
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
            let mut tasks = Vec::new();
            for i in 0..8 {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tasks.push(tokio::spawn(async move {
                    let mut e = if i == 0 {
                        admin_entry(&did)
                    } else {
                        entry(&did, VtcRole::Member)
                    };
                    e.label = Some(format!("writer {i}"));
                    barrier.wait().await;
                    let created = create_acl_entry_if_absent(&ks, &e, None).await.unwrap();
                    (i, created)
                }));
            }
            let mut winners = Vec::new();
            for t in tasks {
                let (i, created) = t.await.unwrap();
                match created {
                    Ok(()) => winners.push(i),
                    Err(refused) => assert_eq!(refused, CreateRefused::Exists),
                }
            }
            assert_eq!(winners.len(), 1, "exactly one creation lands: {winners:?}");
            let stored = get_acl_entry(&ks, &did).await.unwrap().unwrap();
            assert_eq!(
                stored.label,
                Some(format!("writer {}", winners[0])),
                "the entry is the first writer's"
            );
            assert_eq!(
                list_authority_entries(&ks)
                    .await
                    .unwrap()
                    .iter()
                    .any(|e| e.did == did),
                winners[0] == 0,
                "the authority index follows the entry that landed"
            );
        }
    }

    /// A creation racing an update of an existing entry never replaces it: the
    /// creation is refused, and the update lands on the entry as it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_create_racing_an_update_never_replaces_the_entry() {
        let (ks, _dir) = temp_ks().await;
        for round in 0..40 {
            let did = format!("did:key:zRaced{round}");
            store_acl_entry(&ks, &admin_entry(&did)).await.unwrap();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
            let create = {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tokio::spawn(async move {
                    let e = entry(&did, VtcRole::Member);
                    barrier.wait().await;
                    create_acl_entry_if_absent(&ks, &e, None).await.unwrap()
                })
            };
            let update = {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tokio::spawn(async move {
                    barrier.wait().await;
                    modify_acl_entry(&ks, &did, |e| {
                        e.label = Some("updated".into());
                        Ok(())
                    })
                    .await
                    .unwrap()
                })
            };
            assert_eq!(create.await.unwrap(), Err(CreateRefused::Exists));
            assert!(update.await.unwrap().is_some());
            let stored = get_acl_entry(&ks, &did).await.unwrap().unwrap();
            assert_eq!(stored.role, VtcRole::Admin, "the entry was not replaced");
            assert_eq!(stored.admin, AdminAuthority::community_admin());
            assert_eq!(stored.label.as_deref(), Some("updated"));
        }
    }

    /// An administrator's narrowing that lands between a writer's read and its
    /// write survives: the writer re-reads and re-applies only its own change.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_narrowing_landing_mid_read_modify_write_survives() {
        let (ks, _dir) = temp_ks().await;
        let did = "did:key:zNarrowed";
        store_acl_entry(&ks, &admin_entry(did)).await.unwrap();

        let mut calls = 0;
        let (written, ()) = modify_acl_entry(&ks, did, |e| {
            calls += 1;
            if calls == 1 {
                // The narrowing lands after this writer's read.
                interleave(async {
                    let (mut narrowed, bytes) =
                        get_acl_entry_with_bytes(&ks, did).await.unwrap().unwrap();
                    narrowed.admin = AdminAuthority::none();
                    assert!(
                        replace_acl_entry_if_unchanged(&ks, bytes, &narrowed, None)
                            .await
                            .unwrap()
                    );
                });
            }
            e.label = Some("relabelled".into());
            Ok(())
        })
        .await
        .unwrap()
        .unwrap();

        assert_eq!(calls, 2, "the change was re-applied to the narrowed entry");
        let stored = get_acl_entry(&ks, did).await.unwrap().unwrap();
        assert_eq!(stored, written);
        assert_eq!(
            stored.admin,
            AdminAuthority::none(),
            "the narrowing is kept"
        );
        assert_eq!(stored.label.as_deref(), Some("relabelled"));
        assert!(
            !list_authority_entries(&ks)
                .await
                .unwrap()
                .iter()
                .any(|e| e.did == did),
            "the authority index follows the narrowed entry"
        );

        // A write made from a read taken before the narrowing is refused, not
        // applied over it.
        let stale = admin_entry(did);
        let stale_bytes = serde_json::to_vec(&stale).unwrap();
        assert!(
            !replace_acl_entry_if_unchanged(&ks, stale_bytes.clone(), &stale, None)
                .await
                .unwrap()
        );
        assert!(
            !delete_acl_entry_if_unchanged(&ks, did, &stale_bytes, None)
                .await
                .unwrap()
        );
        assert_eq!(get_acl_entry(&ks, did).await.unwrap().unwrap(), stored);
    }

    /// When every attempt loses the race, the write fails closed with a
    /// conflict and writes nothing — never a blind overwrite.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exhausted_retries_are_a_conflict_and_write_nothing() {
        let (ks, _dir) = temp_ks().await;
        let did = "did:key:zContended";
        store_acl_entry(&ks, &admin_entry(did)).await.unwrap();

        let mut calls = 0;
        let result = modify_acl_entry(&ks, did, |e| {
            calls += 1;
            let n = calls;
            interleave(async {
                let mut other = get_acl_entry(&ks, did).await.unwrap().unwrap();
                other.label = Some(format!("other writer {n}"));
                store_acl_entry(&ks, &other).await.unwrap();
            });
            e.admin = AdminAuthority::none();
            Ok(())
        })
        .await;
        assert!(matches!(result, Err(AppError::Conflict(_))), "{result:?}");
        assert_eq!(calls, ACL_ENTRY_WRITE_ATTEMPTS);
        let stored = get_acl_entry(&ks, did).await.unwrap().unwrap();
        assert_eq!(
            stored.admin,
            AdminAuthority::community_admin(),
            "nothing of the failed write is written"
        );
        assert_eq!(
            stored.label,
            Some(format!("other writer {ACL_ENTRY_WRITE_ATTEMPTS}"))
        );

        // The same for a create-or-update that keeps losing.
        let mut calls = 0;
        let result = upsert_acl_entry(&ks, did, AclWriteRetry::attempts(), |read| {
            calls += 1;
            let n = calls;
            interleave(async {
                let mut other = get_acl_entry(&ks, did).await.unwrap().unwrap();
                other.label = Some(format!("upsert rival {n}"));
                store_acl_entry(&ks, &other).await.unwrap();
            });
            let mut next = read.expect("present");
            next.role = VtcRole::Member;
            Ok((Some(next), ()))
        })
        .await;
        assert!(matches!(result, Err(AppError::Conflict(_))), "{result:?}");
        let stored = get_acl_entry(&ks, did).await.unwrap().unwrap();
        assert_eq!(stored.role, VtcRole::Admin, "nothing of the failed write");
    }

    /// Concurrent read-modify-writes of one entry, each changing something of
    /// its own, all land.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_modifications_keep_every_change() {
        let (ks, _dir) = temp_ks().await;
        let did = "did:key:zEveryChange";
        store_acl_entry(&ks, &entry(did, VtcRole::Member))
            .await
            .unwrap();
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(6));
        let mut tasks = Vec::new();
        for i in 0..6 {
            let (ks, barrier) = (ks.clone(), barrier.clone());
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                modify_acl_entry(&ks, did, |e| {
                    let mut label = e.label.clone().unwrap_or_default();
                    label.push_str(&format!("[{i}]"));
                    e.label = Some(label);
                    Ok(())
                })
                .await
                .unwrap()
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let label = get_acl_entry(&ks, did)
            .await
            .unwrap()
            .unwrap()
            .label
            .unwrap();
        for i in 0..6 {
            assert!(label.contains(&format!("[{i}]")), "{label}");
        }
    }

    /// An entry and its holder index (and, on removal, its kept grants) are
    /// one journal record, so a crash cannot split them.
    #[tokio::test]
    async fn an_entry_and_its_index_commit_as_one_journal_record() {
        let (ks, _dir) = temp_ks().await;
        let seq = || ks.journal_seqno().unwrap();
        let before = seq();
        store_acl_entry(&ks, &entry_with_grant("did:key:zJ"))
            .await
            .unwrap();
        assert_eq!(seq() - before, 1, "store_acl_entry");
        let before = seq();
        delete_acl_entry(&ks, "did:key:zJ").await.unwrap();
        assert_eq!(seq() - before, 1, "delete_acl_entry");
    }

    /// Deletes racing on one entry keep its resource grants for the git
    /// lifecycle exactly once. Read-then-append let each delete that read the
    /// entry append its grants again (or overwrite another's append).
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn racing_deletes_keep_departed_grants_exactly_once() {
        let (ks, _dir) = temp_ks().await;
        for round in 0..40 {
            let did = format!("did:key:zDeparting{round}");
            store_acl_entry(&ks, &entry_with_grant(&did)).await.unwrap();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
            let mut tasks = Vec::new();
            for _ in 0..8 {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    delete_acl_entry(&ks, &did).await.unwrap();
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            let kept: usize = crate::acl::resource_grant::departed(&ks)
                .await
                .unwrap()
                .into_iter()
                .filter(|(d, _)| *d == did)
                .map(|(_, g)| g.len())
                .sum();
            assert_eq!(kept, 1, "one deleted entry's grant kept {kept} times");
        }
    }

    /// Stores and deletes racing on one entry leave the holder index naming
    /// it exactly when it holds resource grants.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn the_holder_index_tracks_the_entry_under_races() {
        let (ks, _dir) = temp_ks().await;
        for round in 0..40 {
            let did = format!("did:key:zIndexed{round}");
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(8));
            let mut tasks = Vec::new();
            for i in 0..8 {
                let (ks, barrier, did) = (ks.clone(), barrier.clone(), did.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    if i % 2 == 0 {
                        store_acl_entry(&ks, &entry_with_grant(&did)).await.unwrap();
                    } else {
                        delete_acl_entry(&ks, &did).await.unwrap();
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            let held = get_acl_entry(&ks, &did)
                .await
                .unwrap()
                .is_some_and(|e| !e.resource_grants.is_empty());
            let indexed = crate::acl::resource_grant::indexed_holders(&ks)
                .await
                .unwrap()
                .contains(&did);
            assert_eq!(
                held, indexed,
                "entry holds grants: {held}, indexed: {indexed}"
            );
        }
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let (ks, _dir) = temp_ks().await;
        let e = entry("did:key:zDelete", VtcRole::Member);
        store_acl_entry(&ks, &e).await.unwrap();
        delete_acl_entry(&ks, "did:key:zDelete").await.unwrap();
        // Second delete on an absent row.
        delete_acl_entry(&ks, "did:key:zDelete").await.unwrap();
        assert!(
            get_acl_entry(&ks, "did:key:zDelete")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn list_acl_entries_returns_every_row() {
        let (ks, _dir) = temp_ks().await;
        for did in ["did:key:zA", "did:key:zB", "did:key:zC"] {
            store_acl_entry(&ks, &entry(did, VtcRole::Member))
                .await
                .unwrap();
        }
        let listed = list_acl_entries(&ks).await.unwrap();
        assert_eq!(listed.len(), 3);
    }

    #[tokio::test]
    async fn paginated_walks_the_keyspace() {
        let (ks, _dir) = temp_ks().await;
        let dir = tempfile::tempdir().unwrap();
        let store2 = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let audit_key_ks = store2.keyspace("audit_key").unwrap();
        let key_store = AuditKeyStore::new(audit_key_ks);
        let audit_key = key_store.ensure_initial(&[0xAB; 32]).await.unwrap();

        // Seed 5 members.
        for did in [
            "did:key:zA",
            "did:key:zB",
            "did:key:zC",
            "did:key:zD",
            "did:key:zE",
        ] {
            store_acl_entry(&ks, &entry(did, VtcRole::Member))
                .await
                .unwrap();
        }

        // First page (limit 2).
        let page1 = list_acl_entries_paginated(&ks, &audit_key, None, 2)
            .await
            .unwrap();
        assert_eq!(page1.items.len(), 2);
        assert!(page1.next_cursor.is_some());
        assert_eq!(page1.items[0].did, "did:key:zA");
        assert_eq!(page1.items[1].did, "did:key:zB");

        // Decode the wire cursor + walk the next page.
        let cursor1 =
            Cursor::decode(page1.next_cursor.as_deref().unwrap(), &audit_key.key).unwrap();
        let page2 = list_acl_entries_paginated(&ks, &audit_key, Some(&cursor1), 2)
            .await
            .unwrap();
        assert_eq!(page2.items.len(), 2);
        assert_eq!(page2.items[0].did, "did:key:zC");
        assert_eq!(page2.items[1].did, "did:key:zD");

        // Last page (no further cursor).
        let cursor2 =
            Cursor::decode(page2.next_cursor.as_deref().unwrap(), &audit_key.key).unwrap();
        let page3 = list_acl_entries_paginated(&ks, &audit_key, Some(&cursor2), 2)
            .await
            .unwrap();
        assert_eq!(page3.items.len(), 1);
        assert_eq!(page3.items[0].did, "did:key:zE");
        assert!(page3.next_cursor.is_none());
    }

    // ---- P0.16: entry → auth Role resolution ----

    /// Console sign-in admits any administrative role, not only a community
    /// administrator (`vtc-admin-roles.md` §6).
    #[test]
    fn any_administrative_role_maps_to_the_admin_session_role() {
        use crate::acl::capability::AdminRole;
        for role in AdminRole::BUILT_IN {
            let mut e = entry("did:key:zA", VtcRole::Member);
            e.admin = AdminAuthority::for_role(role.clone());
            assert_eq!(auth_role_for(&e).unwrap(), Role::Admin, "{role}");
        }
    }

    #[test]
    fn entries_without_an_administrative_role_are_cleanly_forbidden() {
        use axum::response::IntoResponse;
        for role in [
            VtcRole::Admin,
            VtcRole::Moderator,
            VtcRole::Issuer,
            VtcRole::Member,
            VtcRole::custom("editor").unwrap(),
        ] {
            let err = auth_role_for(&entry("did:key:zA", role.clone()))
                .expect_err("no administrative role must not map to an auth role");
            // 403, not 500 — the whole point of P0.16.
            assert_eq!(
                err.into_response().status(),
                axum::http::StatusCode::FORBIDDEN,
                "{role} must yield 403"
            );
        }
    }

    #[test]
    fn forbidden_message_carries_no_serde_internals_or_role_name() {
        let AppError::Forbidden(msg) =
            auth_role_for(&entry("did:key:zA", VtcRole::Moderator)).unwrap_err()
        else {
            panic!("expected Forbidden");
        };
        assert!(!msg.contains("variant"), "must not leak serde text: {msg}");
        assert!(
            !msg.contains("moderator"),
            "must not enumerate the role to an unauth caller: {msg}"
        );
    }

    #[tokio::test]
    async fn resolve_auth_role_admits_an_administrator_with_no_contexts() {
        let (ks, _dir) = temp_ks().await;
        let mut e = entry("did:key:zAdmin", VtcRole::Member);
        e.admin = AdminAuthority::for_role(crate::acl::capability::AdminRole::Auditor);
        store_acl_entry(&ks, &e).await.unwrap();

        let (role, contexts) = resolve_auth_role(&ks, "did:key:zAdmin").await.unwrap();
        assert_eq!(role, Role::Admin);
        assert_eq!(
            contexts,
            Vec::<String>::new(),
            "a VTC entry holds no contexts"
        );
    }

    #[tokio::test]
    async fn require_capability_reads_the_live_entry() {
        use crate::acl::Capability;
        let (ks, _dir) = temp_ks().await;
        let mut e = entry("did:key:zAud", VtcRole::Member);
        e.admin = AdminAuthority::for_role(crate::acl::capability::AdminRole::Auditor);
        store_acl_entry(&ks, &e).await.unwrap();
        assert!(
            require_capability(&ks, "did:key:zAud", Capability::AuditRead, None)
                .await
                .is_ok()
        );
        assert!(matches!(
            require_capability(&ks, "did:key:zAud", Capability::ConfigAdmin, None).await,
            Err(AppError::Forbidden(_))
        ));
        assert!(matches!(
            require_capability(&ks, "did:key:zNobody", Capability::AuditRead, None).await,
            Err(AppError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn resolve_auth_role_forbids_non_admin_absent_and_expired() {
        let (ks, _dir) = temp_ks().await;

        // No administrative role → clean Forbidden.
        store_acl_entry(&ks, &entry("did:key:zMod", VtcRole::Moderator))
            .await
            .unwrap();
        assert!(matches!(
            resolve_auth_role(&ks, "did:key:zMod").await,
            Err(AppError::Forbidden(_))
        ));

        // Absent DID → Forbidden.
        assert!(matches!(
            resolve_auth_role(&ks, "did:key:zNobody").await,
            Err(AppError::Forbidden(_))
        ));

        // Expired admin row → Forbidden (expiry honoured).
        let mut expired = entry("did:key:zStale", VtcRole::Admin);
        expired.admin = AdminAuthority::community_admin();
        expired.expires_at = Some(1); // long past
        store_acl_entry(&ks, &expired).await.unwrap();
        assert!(matches!(
            resolve_auth_role(&ks, "did:key:zStale").await,
            Err(AppError::Forbidden(_))
        ));
    }

    fn admin(did: &str) -> VtcAclEntry {
        VtcAclEntry {
            admin: AdminAuthority::community_admin(),
            ..entry(did, VtcRole::Admin)
        }
    }

    async fn indexed(ks: &KeyspaceHandle) -> Vec<String> {
        let mut dids: Vec<String> = list_authority_entries(ks)
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.did)
            .collect();
        dids.sort();
        dids
    }

    /// What the index answers is what filtering the whole ACL answers.
    async fn agrees_with_a_full_scan(ks: &KeyspaceHandle) {
        let mut full: Vec<String> = list_acl_entries(ks)
            .await
            .unwrap()
            .into_iter()
            .filter(holds_authority)
            .map(|e| e.did)
            .collect();
        full.sort();
        assert_eq!(indexed(ks).await, full);
    }

    /// #2602: the authority index is written in the entry's own batch, so it
    /// follows every write — a grant, a demotion, a removal.
    #[tokio::test]
    async fn the_authority_index_follows_every_write() {
        let (ks, _dir) = temp_ks().await;
        store_acl_entry(&ks, &admin("did:key:zAdmin"))
            .await
            .unwrap();
        store_acl_entry(&ks, &entry("did:key:zMember", VtcRole::Member))
            .await
            .unwrap();
        assert_eq!(indexed(&ks).await, vec!["did:key:zAdmin".to_string()]);
        agrees_with_a_full_scan(&ks).await;

        // Promoted, then demoted: in, then out.
        store_acl_entry(&ks, &admin("did:key:zMember"))
            .await
            .unwrap();
        agrees_with_a_full_scan(&ks).await;
        store_acl_entry(&ks, &entry("did:key:zMember", VtcRole::Member))
            .await
            .unwrap();
        assert_eq!(indexed(&ks).await, vec!["did:key:zAdmin".to_string()]);

        // A member holding a resource grant decides what it covers.
        store_acl_entry(&ks, &entry_with_grant("did:key:zHolder"))
            .await
            .unwrap();
        agrees_with_a_full_scan(&ks).await;

        delete_acl_entry(&ks, "did:key:zAdmin").await.unwrap();
        assert_eq!(indexed(&ks).await, vec!["did:key:zHolder".to_string()]);
        assert!(
            ks.get_raw(authority_key("did:key:zAdmin").into_bytes())
                .await
                .unwrap()
                .is_none(),
            "a removed entry's index row goes in the same batch"
        );
    }

    /// #2602: a rotation moves the index row with the entry, one journal
    /// record, and refuses as `move_if_unchanged` did.
    #[tokio::test]
    async fn a_moved_entry_keeps_its_index_row() {
        use vti_common::store::MoveOutcome;
        let (ks, _dir) = temp_ks().await;
        store_acl_entry(&ks, &admin("did:key:zOld")).await.unwrap();
        let expected = ks
            .get_raw(acl_key("did:key:zOld").into_bytes())
            .await
            .unwrap();
        let successor = admin("did:key:zNew");

        // A stale `expected` changes nothing.
        assert_eq!(
            move_acl_entry(&ks, "did:key:zOld", Some(b"{}".to_vec()), &successor)
                .await
                .unwrap(),
            MoveOutcome::SourceChanged
        );
        let before = ks.journal_seqno().unwrap();
        assert_eq!(
            move_acl_entry(&ks, "did:key:zOld", expected, &successor)
                .await
                .unwrap(),
            MoveOutcome::Moved
        );
        assert_eq!(ks.journal_seqno().unwrap(), before + 1, "one batch");
        assert_eq!(indexed(&ks).await, vec!["did:key:zNew".to_string()]);
        agrees_with_a_full_scan(&ks).await;

        assert_eq!(
            move_acl_entry(&ks, "did:key:zOld", None, &successor)
                .await
                .unwrap(),
            MoveOutcome::SourceMissing
        );
        store_acl_entry(&ks, &admin("did:key:zThird"))
            .await
            .unwrap();
        assert_eq!(
            move_acl_entry(&ks, "did:key:zNew", None, &admin("did:key:zThird"))
                .await
                .unwrap(),
            MoveOutcome::TargetExists
        );
    }

    /// VTI-CLT-029: a move renames the entry as stored now. A successor made
    /// from an earlier read is refused, whether or not the caller passed the
    /// bytes it read; and while a reduction is cooling off nothing moves.
    #[tokio::test]
    async fn only_the_entry_as_stored_moves_and_never_a_suspended_one() {
        use vti_common::store::MoveOutcome;
        let (ks, _dir) = temp_ks().await;
        let (old, new) = ("did:key:zOld", "did:key:zNew");
        let stale = admin(new);
        // Reduced since `stale` was read.
        store_acl_entry(&ks, &entry(old, VtcRole::Member))
            .await
            .unwrap();
        assert_eq!(
            move_acl_entry(&ks, old, None, &stale).await.unwrap(),
            MoveOutcome::SourceChanged
        );
        assert!(get_acl_entry(&ks, new).await.unwrap().is_none());

        let held = Suspension {
            action_id: "act-1".into(),
            lands_at: u64::MAX,
            requester: "did:key:zOther".into(),
        };
        let successor = entry(new, VtcRole::Member);
        put_suspension(&ks, old, &held).await.unwrap();
        assert!(matches!(
            move_acl_entry(&ks, old, None, &successor).await,
            Err(AppError::Forbidden(m)) if m.contains("act-1")
        ));
        assert!(get_acl_entry(&ks, old).await.unwrap().is_some());
        assert!(get_acl_entry(&ks, new).await.unwrap().is_none());

        remove_suspension(&ks, old).await.unwrap();
        assert_eq!(
            move_acl_entry(&ks, old, None, &successor).await.unwrap(),
            MoveOutcome::Moved
        );
    }

    /// A custom role's definition is resolved onto an entry when it is read and
    /// is no part of what is stored, so it never keeps an entry from moving.
    #[tokio::test]
    async fn an_entry_with_a_custom_role_moves_as_read() {
        use crate::acl::{AdminRole, CapRef, Capability, roles};
        let (ks, _dir) = temp_ks().await;
        let ceiling = vec![CapRef::new(Capability::SurfaceAdmin, None)];
        roles::put(
            &ks,
            &roles::RoleDefinition {
                name: "events-team".into(),
                description: None,
                ceiling: ceiling.clone(),
                approve_scope: ceiling,
                created_at: 0,
                created_by: "did:key:zA".into(),
                updated_at: None,
                updated_by: None,
            },
        )
        .await
        .unwrap();
        let (old, new) = ("did:key:zOld", "did:key:zNew");
        let mut held = entry(old, VtcRole::Member);
        held.admin = AdminAuthority::for_role(AdminRole::Custom("events-team".into()));
        store_acl_entry(&ks, &held).await.unwrap();

        let (mut successor, bytes) = get_acl_entry_with_bytes(&ks, old).await.unwrap().unwrap();
        successor.did = new.into();
        assert_eq!(
            move_acl_entry(&ks, old, Some(bytes), &successor)
                .await
                .unwrap(),
            vti_common::store::MoveOutcome::Moved
        );
        let moved = get_acl_entry(&ks, new).await.unwrap().unwrap();
        assert_eq!(moved.admin, successor.admin);
    }

    /// #2602: entries written before the index existed (raw rows, as an older
    /// version or a restore wrote them) are indexed by the boot rebuild, and a
    /// row naming a DID that holds nothing is dropped.
    #[tokio::test]
    async fn the_rebuild_backfills_rows_written_without_the_index() {
        let (ks, _dir) = temp_ks().await;
        for e in [
            admin("did:key:zA"),
            admin("did:key:zB"),
            entry("did:key:zM", VtcRole::Member),
        ] {
            ks.insert(acl_key(&e.did), &e).await.unwrap();
        }
        ks.insert_raw(authority_key("did:key:zM").into_bytes(), b"1".to_vec())
            .await
            .unwrap();
        assert_eq!(rebuild_authority_index(&ks).await.unwrap(), 2);
        assert_eq!(
            indexed(&ks).await,
            vec!["did:key:zA".to_string(), "did:key:zB".to_string()]
        );
        assert!(
            ks.get_raw(authority_key("did:key:zM").into_bytes())
                .await
                .unwrap()
                .is_none()
        );
        agrees_with_a_full_scan(&ks).await;
    }
}
