//! A change to keys a service holds (VTI-KEY-228, VTI-KEY-229;
//! `docs/05-design-notes/did-key-change-lifecycle.md`, *Notices and
//! answers*): what the VTA asked each holder of record to do, and what each
//! has answered.
//!
//! This module keeps the record and decides on answers. It mints, publishes
//! and removes no key: the operation that runs the change does, and it moves
//! the change to its next [`Phase`] ([`next_phase`]) only once every holder
//! has met the gate of the last one. `trust_tasks::held_changes` sends the
//! notices and receives the answers.
//!
//! **One row per DID** (`held-changes:<log DID>`, in the `webvh` keyspace and
//! so in a backup) holds its open changes and those that ended less than
//! [`KEEP_ENDED_SECS`] ago. Every write is compare-and-set on that row, so an
//! answer, a revocation and the next step of a change cannot pass each other.
//!
//! **An answer moves a change only when all of this holds** ([`answer`]):
//!
//! 1. it comes from an ACL entry that is a holder of record of the DID now,
//!    and is one of the change's;
//! 2. the change is open and waits for that answer from that holder;
//! 3. for `loaded`, it answers every challenge of one notice sent to that
//!    holder for that change, each with the kind of proof its key needs;
//! 4. it names a bundle this VTA released to that entry, holding the phase's
//!    keys in the states the phase needs
//!    ([`record_released`], written when a release is made).
//!
//! A repeated answer is told what was recorded and changes nothing. Of a
//! challenge the row keeps the nonce, or a digest of the sealed value, never
//! the value.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use vta_sdk::keys::KeyType;
use vta_sdk::sealed_transfer::possession;
use vti_common::acl::{Capability, ConfirmedKeys};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use super::holder_record;
use crate::operations::did_webvh::holder_guard::same_identity;

/// The key head of a DID's held changes, in the `webvh` keyspace.
pub const CHANGES_PREFIX: &str = "held-changes:";
/// The key head of the bundles released to one entry
/// (`held-bundles:<log DID>\0<entryId>`).
pub const BUNDLES_PREFIX: &str = "held-bundles:";

/// How long a change is kept after it ended (CONVENTIONS §22.8: at least 30
/// days).
pub const KEEP_ENDED_SECS: i64 = 31 * 86_400;
/// How long a holder is given to answer before an administrator should ask
/// why (`adoptBefore`). Passing it changes nothing.
const ADOPT_WITHIN_SECS: i64 = 86_400;
/// The same for a revocation, which the holder acts on at once.
const REVOKE_WITHIN_SECS: i64 = 3_600;
/// The least time between two queued notices of one phase to one holder. The
/// push engine repeats a notice it has queued by itself; this paces a notice
/// that could not be queued.
pub const NOTICE_GAP_SECS: i64 = 300;
/// How many notices' challenges are kept per holder and phase: an answer to
/// one of the last few is accepted, so a repeat sent while the holder was
/// answering does not refuse it.
const KEEP_CHALLENGES: usize = 8;
/// How many released bundles are kept per entry and DID.
const KEEP_BUNDLES: usize = 8;
/// The most keys a change lists (`vta/contexts/secrets/changed`).
const MAX_KEYS: usize = 64;
/// How often a row is read again when another writer changed it.
const WRITE_ATTEMPTS: u32 = 12;

/// What the VTA asked the holders to do, the `phase` of
/// `vta/contexts/secrets/changed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    /// Load the new keys, not yet published, and prove it.
    Deliver,
    /// Use the new keys.
    Switch,
    /// Keep the old keys to decrypt only, until `holdUntil`.
    Retire,
    /// Destroy keys revoked for compromise.
    Revoke,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deliver => "deliver",
            Self::Switch => "switch",
            Self::Retire => "retire",
            Self::Revoke => "revoke",
        }
    }

    /// The answer that ends it.
    pub fn gate(self) -> Gate {
        match self {
            Self::Deliver => Gate::Loaded,
            Self::Switch => Gate::Switched,
            Self::Retire => Gate::Retired,
            Self::Revoke => Gate::Revoked,
        }
    }
}

/// A holder's answer (`HolderGate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Gate {
    Loaded,
    Switched,
    Retired,
    Revoked,
}

impl Gate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Switched => "switched",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }
}

/// Where a change stands (`HeldChangeState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum State {
    /// It waits for the gate of its [`Phase`].
    WaitingForHolder,
    /// Every holder answered; the operation that runs it takes the next step
    /// at `next_step_after`.
    WaitingForTime,
    /// An entry of it has left the VTA, signed.
    Publishing,
    Completed,
    Aborted,
    Superseded,
}

impl State {
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Self::WaitingForHolder | Self::WaitingForTime | Self::Publishing
        )
    }
}

/// A key a change adds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddedKey {
    /// Its id, under the DID as the holder names it.
    pub key_id: String,
    pub key_type: KeyType,
    /// Its public half, as the key's record has it.
    pub public_key: String,
    /// Whether it is a `messaging` key; else `operational`.
    pub messaging: bool,
}

/// A key a change removes or revokes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemovedKey {
    pub key_id: String,
    pub messaging: bool,
}

/// Who said that a holder met a gate (`GateConfirmation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "confirmedBy")]
pub enum ConfirmedBy {
    #[serde(rename_all = "camelCase")]
    Holder {
        /// The bundle it named.
        bundle_digest: String,
    },
    Administrator {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        did: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Confirmation {
    pub gate: Gate,
    #[serde(flatten)]
    pub by: ConfirmedBy,
    /// Epoch seconds.
    pub at: i64,
}

/// What an answer to one challenge must be.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Expect {
    /// A signature over this nonce.
    Signature(String),
    /// The value with this SHA-256, lowercase hex.
    ValueDigest(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Challenge {
    key_id: String,
    expect: Expect,
}

/// The notices of one phase sent to one holder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub phase: Phase,
    /// Its `threadId`: the same for every attempt, and of no other notice.
    pub thread: String,
    /// Epoch seconds of the last attempt.
    pub last_at: i64,
    /// The `adoptBefore` it carried.
    pub adopt_before: i64,
    /// The challenges of the last few attempts, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    challenges: Vec<Vec<Challenge>>,
}

/// One holder of record of keys in the change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeHolder {
    /// Its ACL entry's `entryId`, which stays when it replaces its credential.
    pub entry: String,
    /// Whether it is given the `messaging` keys alone
    /// (`context-messaging-release`): it is told of no other key.
    #[serde(default)]
    pub messaging_only: bool,
    #[serde(default)]
    pub confirmations: Vec<Confirmation>,
    #[serde(default)]
    pub notices: Vec<Notice>,
}

impl ChangeHolder {
    /// Whether `gate` is met for it, on anyone's word.
    pub fn has_met(&self, gate: Gate) -> bool {
        self.confirmations.iter().any(|c| c.gate == gate)
    }

    /// Its own answer at `gate`.
    fn own(&self, gate: Gate) -> Option<&Confirmation> {
        self.confirmations
            .iter()
            .find(|c| c.gate == gate && matches!(c.by, ConfirmedBy::Holder { .. }))
    }

    fn is_told_of(&self, messaging: bool) -> bool {
        messaging || !self.messaging_only
    }

    fn notice(&self, phase: Phase) -> Option<&Notice> {
        self.notices.iter().find(|n| n.phase == phase)
    }
}

/// A change to keys a service holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldChange {
    pub change_id: String,
    /// The DID as its holders name it: its context's.
    pub did: String,
    pub context_id: String,
    pub phase: Phase,
    pub state: State,
    pub add: Vec<AddedKey>,
    /// The keys a planned change removes, or a revocation revoked.
    pub remove: Vec<RemovedKey>,
    pub holders: Vec<ChangeHolder>,
    /// Until when the removed keys decrypt, once the removal is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_until: Option<i64>,
    /// The earliest time of the next step, where it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step_after: Option<i64>,
    /// A revocation: the `bundleVersion` it raised. An older bundle proves
    /// nothing about what the holder still has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_floor: Option<u64>,
    pub started_by: String,
    pub started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HeldChange {
    pub fn is_revocation(&self) -> bool {
        self.phase == Phase::Revoke
    }

    /// Whether every holder has met the gate of the current phase.
    fn gate_met(&self) -> bool {
        self.holders.iter().all(|h| h.has_met(self.phase.gate()))
    }

    /// End it: nothing more is asked or accepted, so its challenges go.
    fn end(&mut self, state: State, reason: Option<String>, now: i64) {
        self.state = state;
        self.ended_at = Some(now);
        self.reason = reason;
        self.next_step_after = None;
        for n in self.holders.iter_mut().flat_map(|h| &mut h.notices) {
            n.challenges.clear();
        }
    }

    fn added_for<'a>(&'a self, h: &'a ChangeHolder) -> impl Iterator<Item = &'a AddedKey> {
        self.add.iter().filter(|k| h.is_told_of(k.messaging))
    }

    fn removed_for<'a>(&'a self, h: &'a ChangeHolder) -> impl Iterator<Item = &'a RemovedKey> {
        self.remove.iter().filter(|k| h.is_told_of(k.messaging))
    }
}

/// Every change kept for one DID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Row {
    #[serde(default)]
    changes: Vec<HeldChange>,
}

fn changes_key(log_did: &str) -> String {
    format!("{CHANGES_PREFIX}{log_did}")
}

/// Change `log_did`'s row, compare-and-set. `change` runs again on the row as
/// another writer left it, so it decides on what is stored; `Err` writes
/// nothing.
async fn edit<T, E, F>(webvh_ks: &KeyspaceHandle, log_did: &str, mut change: F) -> Result<T, E>
where
    E: From<AppError>,
    F: FnMut(&mut Row) -> Result<T, E>,
{
    let key = changes_key(log_did);
    for attempt in 0..WRITE_ATTEMPTS {
        let raw = webvh_ks.get_raw(key.clone()).await?;
        let mut row: Row = match &raw {
            Some(bytes) => serde_json::from_slice(bytes).map_err(AppError::from)?,
            None => Row::default(),
        };
        let out = change(&mut row)?;
        let mut batch = Batch::new();
        match raw {
            Some(bytes) => batch.require_unchanged(key.clone(), bytes),
            None => batch.require_absent(key.clone()),
        };
        if row.changes.is_empty() {
            batch.remove(key.clone());
        } else {
            batch.insert(key.clone(), &row)?;
        }
        if webvh_ks.apply_batch(batch).await?.is_applied() {
            return Ok(out);
        }
        holder_record::wait_before_retry(attempt).await;
    }
    Err(AppError::Conflict(format!(
        "the key changes of {log_did} kept changing; try again"
    ))
    .into())
}

/// Every change kept for `log_did`, oldest first. An unreadable row is an
/// error, never "no change".
pub async fn changes(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
) -> Result<Vec<HeldChange>, AppError> {
    Ok(webvh_ks
        .get::<Row>(changes_key(log_did))
        .await?
        .unwrap_or_default()
        .changes)
}

/// Every DID with a change kept, and its changes. A row that cannot be read is
/// left out and logged: the others still get their notices.
pub async fn all(webvh_ks: &KeyspaceHandle) -> Result<Vec<(String, Vec<HeldChange>)>, AppError> {
    let mut out = Vec::new();
    for (key, raw) in webvh_ks.prefix_iter_raw(CHANGES_PREFIX).await? {
        let did = String::from_utf8_lossy(&key[CHANGES_PREFIX.len()..]).into_owned();
        match serde_json::from_slice::<Row>(&raw) {
            Ok(row) => out.push((did, row.changes)),
            Err(e) => {
                tracing::error!(did, error = %e, "the key changes of a DID cannot be read");
            }
        }
    }
    Ok(out)
}

fn find<'a>(row: &'a mut Row, change_id: &str) -> Result<&'a mut HeldChange, AppError> {
    row.changes
        .iter_mut()
        .find(|c| c.change_id == change_id)
        .ok_or_else(|| AppError::NotFound(format!("no key change {change_id} is kept")))
}

// ── Starting and moving a change ────────────────────────────────────────────

/// The stores a change is decided on.
#[derive(Clone, Copy)]
pub struct Stores<'a> {
    pub webvh_ks: &'a KeyspaceHandle,
    pub acl_ks: &'a KeyspaceHandle,
    /// The mediator this VTA connects through.
    pub mediator_did: Option<&'a str>,
}

/// A change to start.
#[derive(Debug, Clone)]
pub struct NewChange {
    /// The DID as its context names it.
    pub did: String,
    pub context_id: String,
    pub add: Vec<AddedKey>,
    pub remove: Vec<RemovedKey>,
    /// The holders that must answer, by their entries' `entryId`.
    pub holders: Vec<String>,
    pub started_by: String,
    /// The `bundleVersion` a revocation raised; `None` for a planned change.
    pub revoked_at_version: Option<u64>,
}

/// Start a change: a planned one asks its holders to load the new keys, a
/// revocation, already published, asks them to destroy the revoked ones.
///
/// Refused for the mediator this VTA connects through (VTI-KEY-231), for a DID
/// another party changes (VTI-KEY-226), for a holder that is not one of
/// record, and while a planned change touches one of the same keys. A
/// revocation ends every planned change that adds a key it revoked.
pub async fn open(stores: Stores<'_>, new: NewChange) -> Result<HeldChange, AppError> {
    let refuse = |why: String| Err(AppError::Validation(why));
    let revocation = new.revoked_at_version.is_some();
    let names = holder_record::names(stores.webvh_ks, &new.did).await?;
    let log_did = holder_record::log_did(stores.webvh_ks, &new.did).await?;
    if let Some(m) = stores.mediator_did
        && names.iter().any(|n| same_identity(n, m))
    {
        return Err(AppError::Conflict(format!(
            "{} is the mediator this VTA connects through: its keys are not changed online",
            new.did
        )));
    }
    holder_record::refuse_other_owner(stores.webvh_ks, &log_did).await?;
    if new.holders.is_empty() {
        return refuse("a change to held keys needs a holder to ask".into());
    }
    if new.add.len() > MAX_KEYS || new.remove.len() > MAX_KEYS {
        return refuse(format!("a change lists at most {MAX_KEYS} keys of a kind"));
    }
    if (revocation && new.remove.is_empty()) || (!revocation && new.add.is_empty()) {
        return refuse("a change to held keys names no key it is about".into());
    }
    let ids: Vec<&str> = new
        .add
        .iter()
        .map(|k| k.key_id.as_str())
        .chain(new.remove.iter().map(|k| k.key_id.as_str()))
        .collect();
    for (i, id) in ids.iter().enumerate() {
        if id
            .split_once('#')
            .is_none_or(|(d, f)| d != new.did || f.is_empty())
        {
            return refuse(format!("{id} is not a key of {}", new.did));
        }
        if ids[..i].contains(id) {
            return refuse(format!("{id} is listed twice"));
        }
    }
    if let Some(k) = new
        .add
        .iter()
        .find(|k| !revocation && possession::is_signing(&k.key_type).is_none())
    {
        return refuse(format!(
            "possession of {} ({}) cannot be proved",
            k.key_id, k.key_type
        ));
    }

    let mut holders: Vec<ChangeHolder> = Vec::new();
    let entries = vti_common::acl::list_acl_entries(stores.acl_ks).await?;
    for id in &new.holders {
        if holders.iter().any(|h| h.entry == *id) {
            continue;
        }
        let kind = held_as(stores, &names, &log_did, id).await?;
        // Only a release capability is given a key before it is published.
        if kind.is_none() || (!revocation && kind == Some(HeldAs::Export)) {
            return refuse(format!(
                "the entry {id} is not a holder of record that can be given {}'s keys",
                new.did
            ));
        }
        let Some(entry) = entries
            .iter()
            .find(|e| e.entry_id.as_deref() == Some(id.as_str()))
        else {
            return refuse(format!("the entry {id} is gone"));
        };
        if names.iter().any(|n| same_identity(n, &entry.did)) {
            return refuse(format!(
                "{} cannot be told about its own keys: its credential must be another DID",
                new.did
            ));
        }
        let holder = ChangeHolder {
            entry: id.clone(),
            messaging_only: kind == Some(HeldAs::Released)
                && !entry
                    .capabilities
                    .contains(&Capability::ContextSecretsRelease),
            confirmations: Vec::new(),
            notices: Vec::new(),
        };
        let told = new
            .add
            .iter()
            .map(|k| k.messaging)
            .chain(new.remove.iter().map(|k| k.messaging))
            .any(|m| holder.is_told_of(m));
        if told {
            holders.push(holder);
        }
    }
    if holders.is_empty() {
        return refuse("no holder holds a key of this change".into());
    }

    let now = crate::clock::now_secs();
    let change = HeldChange {
        change_id: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        did: new.did,
        context_id: new.context_id,
        phase: if revocation {
            Phase::Revoke
        } else {
            Phase::Deliver
        },
        state: State::WaitingForHolder,
        add: new.add,
        remove: new.remove,
        holders,
        hold_until: None,
        next_step_after: None,
        bundle_floor: new.revoked_at_version,
        started_by: new.started_by,
        started_at: now,
        ended_at: None,
        reason: None,
    };
    edit(stores.webvh_ks, &log_did, |row| {
        for open in row.changes.iter_mut().filter(|c| c.state.is_open()) {
            let touches = |id: &str| {
                open.add.iter().any(|k| same_key(&k.key_id, id))
                    || open.remove.iter().any(|k| same_key(&k.key_id, id))
            };
            if !revocation {
                if change.add.iter().any(|k| touches(&k.key_id))
                    || change.remove.iter().any(|k| touches(&k.key_id))
                {
                    return Err(AppError::Conflict(format!(
                        "the key change {} of {} is still open",
                        open.change_id, change.did
                    )));
                }
                continue;
            }
            if open.is_revocation() {
                continue;
            }
            let revoked = |id: &str| change.remove.iter().any(|r| same_key(&r.key_id, id));
            if open.add.iter().any(|k| revoked(&k.key_id)) {
                open.end(
                    State::Superseded,
                    Some(format!("a key it adds was revoked ({})", change.change_id)),
                    now,
                );
            } else {
                // A revoked key is destroyed, never kept to decrypt.
                open.remove.retain(|k| !revoked(&k.key_id));
            }
        }
        row.changes.push(change.clone());
        Ok(change.clone())
    })
    .await
}

/// Ask the holders for the next step of a planned change, after every one has
/// met the gate of `from`. The caller has done what comes between: published
/// the new keys and waited out the cache horizon before [`Phase::Switch`],
/// published their removal, with the hold it recorded, before
/// [`Phase::Retire`].
pub async fn next_phase(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    from: Phase,
    hold_until: Option<i64>,
) -> Result<HeldChange, AppError> {
    let to = match (from, hold_until) {
        (Phase::Deliver, None) => Phase::Switch,
        (Phase::Switch, Some(_)) => Phase::Retire,
        _ => {
            return Err(AppError::Internal(format!(
                "no phase follows {} this way",
                from.as_str()
            )));
        }
    };
    edit(webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        if !change.state.is_open() || change.phase != from || !change.gate_met() {
            return Err(AppError::Conflict(format!(
                "the key change {change_id} is not ready for {}",
                to.as_str()
            )));
        }
        change.phase = to;
        change.state = State::WaitingForHolder;
        change.hold_until = hold_until;
        change.next_step_after = None;
        Ok(change.clone())
    })
    .await
}

/// End an open change that will not be finished.
pub async fn end(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
    change_id: &str,
    state: State,
    reason: &str,
) -> Result<HeldChange, AppError> {
    if state.is_open() {
        return Err(AppError::Internal("a change ends in an ended state".into()));
    }
    edit(webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        if !change.state.is_open() {
            return Err(AppError::Conflict(format!(
                "the key change {change_id} has already ended"
            )));
        }
        change.end(state, Some(reason.to_string()), crate::clock::now_secs());
        Ok(change.clone())
    })
    .await
}

/// Drop what is kept no longer: changes that ended more than
/// [`KEEP_ENDED_SECS`] ago, everything of a DID this VTA no longer has, and
/// the bundles recorded for an entry that is gone.
pub async fn prune(webvh_ks: &KeyspaceHandle, acl_ks: &KeyspaceHandle) -> Result<(), AppError> {
    let oldest = crate::clock::now_secs() - KEEP_ENDED_SECS;
    for (did, changes) in all(webvh_ks).await? {
        let gone = crate::webvh_store::get_did(webvh_ks, &did).await?.is_none();
        let stale = |c: &HeldChange| gone || c.ended_at.is_some_and(|at| at < oldest);
        if changes.iter().any(stale) {
            edit::<_, AppError, _>(webvh_ks, &did, |row| {
                row.changes.retain(|c| !stale(c));
                Ok(())
            })
            .await?;
        }
    }
    let bundles = webvh_ks.prefix_keys(BUNDLES_PREFIX).await?;
    if bundles.is_empty() {
        return Ok(());
    }
    let mut entries = std::collections::BTreeSet::new();
    for (_, raw) in acl_ks.prefix_iter_raw("acl:").await? {
        // An unreadable entry could be the one a row is of: remove nothing.
        let entry: vti_common::acl::AclEntry = serde_json::from_slice(&raw)?;
        entries.extend(entry.entry_id);
    }
    for key in bundles {
        let entry = key.rsplit(|b| *b == 0).next().unwrap_or_default();
        if !entries.contains(&*String::from_utf8_lossy(entry)) {
            webvh_ks.remove(key).await?;
        }
    }
    Ok(())
}

// ── Holders ─────────────────────────────────────────────────────────────────

/// How an entry came to hold a DID's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldAs {
    /// Under a release capability: it is given staged and retiring keys too.
    Released,
    /// Any other way: it is given active keys alone.
    Export,
}

async fn held_as(
    stores: Stores<'_>,
    names: &[String],
    log_did: &str,
    entry: &str,
) -> Result<Option<HeldAs>, AppError> {
    for name in names {
        if vti_common::acl::is_secrets_holder(stores.acl_ks, name, entry).await? {
            return Ok(Some(HeldAs::Released));
        }
    }
    Ok(holder_record::row(stores.webvh_ks, log_did)
        .await?
        .taken
        .iter()
        .any(|t| t.entry.as_deref() == Some(entry))
        .then_some(HeldAs::Export))
}

/// The current credential of the entry `id`; `None` when it is gone.
pub async fn credential_of(acl_ks: &KeyspaceHandle, id: &str) -> Result<Option<String>, AppError> {
    Ok(vti_common::acl::list_acl_entries(acl_ks)
        .await?
        .into_iter()
        .find(|e| e.entry_id.as_deref() == Some(id))
        .map(|e| e.did))
}

// ── Released bundles ────────────────────────────────────────────────────────

/// A bundle released to an entry: what an answer's `bundleDigest` is checked
/// against. Key ids by fragment, since a DID has more than one name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReleasedBundle {
    digest: String,
    version: u64,
    /// The `state` of each key.
    keys: BTreeMap<String, String>,
}

fn bundles_key(log_did: &str, entry: &str) -> String {
    format!("{BUNDLES_PREFIX}{log_did}\0{entry}")
}

fn fragment(key_id: &str) -> &str {
    key_id.rsplit_once('#').map_or(key_id, |(_, f)| f)
}

fn same_key(a: &str, b: &str) -> bool {
    fragment(a) == fragment(b)
}

/// Record that the bundle `digest`, at `version`, holding `keys` in their
/// states, is released to `entry`. Written before the bundle leaves.
pub async fn record_released(
    webvh_ks: &KeyspaceHandle,
    did: &str,
    entry: &str,
    digest: &str,
    version: u64,
    keys: &[(String, &'static str)],
) -> Result<(), AppError> {
    let log_did = holder_record::log_did(webvh_ks, did).await?;
    let key = bundles_key(&log_did, entry);
    let bundle = ReleasedBundle {
        digest: digest.to_string(),
        version,
        keys: keys
            .iter()
            .map(|(id, state)| (fragment(id).to_string(), (*state).to_string()))
            .collect(),
    };
    for attempt in 0..WRITE_ATTEMPTS {
        let raw = webvh_ks.get_raw(key.clone()).await?;
        // An unreadable row holds nothing an answer could be checked against.
        let mut bundles: Vec<ReleasedBundle> = raw
            .as_deref()
            .and_then(|r| serde_json::from_slice(r).ok())
            .unwrap_or_default();
        if bundles.last() == Some(&bundle) {
            return Ok(());
        }
        bundles.retain(|b| b.digest != bundle.digest);
        bundles.push(bundle.clone());
        let excess = bundles.len().saturating_sub(KEEP_BUNDLES);
        bundles.drain(..excess);
        let mut batch = Batch::new();
        match raw {
            Some(bytes) => batch.require_unchanged(key.clone(), bytes),
            None => batch.require_absent(key.clone()),
        };
        batch.insert(key.clone(), &bundles)?;
        if webvh_ks.apply_batch(batch).await?.is_applied() {
            return Ok(());
        }
        holder_record::wait_before_retry(attempt).await;
    }
    Err(AppError::Conflict(format!(
        "the bundles released of {did} kept changing; try again"
    )))
}

/// Whether `bundle` holds the keys of `gate` in the states it needs.
fn bundle_fits(
    change: &HeldChange,
    holder: &ChangeHolder,
    gate: Gate,
    bundle: &ReleasedBundle,
) -> bool {
    let state = |id: &str| bundle.keys.get(fragment(id)).map(String::as_str);
    let added = |ok: &[&str]| {
        change
            .added_for(holder)
            .all(|k| state(&k.key_id).is_some_and(|s| ok.contains(&s)))
    };
    match gate {
        Gate::Loaded => added(&["staged", "active"]),
        Gate::Switched => added(&["active"]),
        Gate::Retired => {
            added(&["active"])
                && change
                    .removed_for(holder)
                    .all(|k| matches!(state(&k.key_id), None | Some("retiring")))
        }
        Gate::Revoked => {
            change.bundle_floor.is_none_or(|v| bundle.version >= v)
                && added(&["active"])
                && change.remove.iter().all(|k| state(&k.key_id).is_none())
        }
    }
}

// ── Notices ─────────────────────────────────────────────────────────────────

/// A notice to send: the payload of `vta/contexts/secrets/changed/0.2`, and
/// where it goes.
#[derive(Debug, Clone)]
pub struct Outgoing {
    pub recipient: String,
    pub thread: String,
    pub payload: serde_json::Value,
}

/// Whether `entry` still owes the answer the notice of `phase` asked for.
fn owes(change: &HeldChange, entry: &str, phase: Phase) -> bool {
    change.state == State::WaitingForHolder
        && change.phase == phase
        && change
            .holders
            .iter()
            .any(|h| h.entry == entry && !h.has_met(phase.gate()))
}

/// Whether the notice of `thread` is still to be sent to `recipient`: its
/// answer is still owed, and `recipient` is still the holder's credential.
/// `None` when no change kept has such a notice.
pub async fn still_owed(
    stores: Stores<'_>,
    did: &str,
    thread: &str,
    recipient: &str,
) -> Result<Option<bool>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    for change in changes(stores.webvh_ks, &log_did).await? {
        for h in &change.holders {
            if let Some(n) = h.notices.iter().find(|n| n.thread == thread) {
                return Ok(Some(
                    owes(&change, &h.entry, n.phase)
                        && credential_of(stores.acl_ks, &h.entry).await?.as_deref()
                            == Some(recipient),
                ));
            }
        }
    }
    Ok(None)
}

/// The notices due now and not in `in_flight`: `(log DID, change, entry)`.
pub fn due(
    log_did: &str,
    changes: &[HeldChange],
    in_flight: &std::collections::HashSet<String>,
    now: i64,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for c in changes {
        for h in &c.holders {
            if !owes(c, &h.entry, c.phase) {
                continue;
            }
            let wait = h.notice(c.phase).is_some_and(|n| {
                in_flight.contains(&n.thread) || now.saturating_sub(n.last_at) < NOTICE_GAP_SECS
            });
            if !wait {
                out.push((log_did.to_string(), c.change_id.clone(), h.entry.clone()));
            }
        }
    }
    out
}

/// Make the notice of `change_id`'s current phase for `entry`, with fresh
/// challenges, and record them before it is sent. `None` when the holder owes
/// no answer, or its entry is gone.
pub async fn make_notice(
    stores: Stores<'_>,
    log_did: &str,
    change_id: &str,
    entry: &str,
) -> Result<Option<Outgoing>, AppError> {
    let Some(recipient) = credential_of(stores.acl_ks, entry).await? else {
        return Ok(None);
    };
    let now = crate::clock::now_secs();
    edit(stores.webvh_ks, log_did, |row| {
        let change = find(row, change_id)?;
        if !owes(change, entry, change.phase) {
            return Ok(None);
        }
        let phase = change.phase;
        let holder = change
            .holders
            .iter()
            .find(|h| h.entry == entry)
            .expect("a holder that owes an answer is one of the change's");
        let (issued, wire) = if phase == Phase::Deliver {
            challenge(change, holder)?
        } else {
            (Vec::new(), Vec::new())
        };
        let adopt_before = now
            + if phase == Phase::Revoke {
                REVOKE_WITHIN_SECS
            } else {
                ADOPT_WITHIN_SECS
            };
        let mut payload = payload_of(change, holder, adopt_before);
        if phase == Phase::Deliver {
            payload["challenges"] = wire.into();
        }
        let holder = change
            .holders
            .iter_mut()
            .find(|h| h.entry == entry)
            .expect("found above");
        if holder.notice(phase).is_none() {
            holder.notices.push(Notice {
                phase,
                thread: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                last_at: now,
                adopt_before,
                challenges: Vec::new(),
            });
        }
        let notice = holder
            .notices
            .iter_mut()
            .find(|n| n.phase == phase)
            .expect("just added");
        notice.last_at = now;
        notice.adopt_before = adopt_before;
        if !issued.is_empty() {
            notice.challenges.push(issued);
            let excess = notice.challenges.len().saturating_sub(KEEP_CHALLENGES);
            notice.challenges.drain(..excess);
        }
        Ok(Some(Outgoing {
            recipient: recipient.clone(),
            thread: notice.thread.clone(),
            payload,
        }))
    })
    .await
}

/// [`make_notice`] again for the notice of `thread`: a new attempt at it.
pub async fn renew_notice(
    stores: Stores<'_>,
    did: &str,
    change_id: &str,
    thread: &str,
) -> Result<Option<Outgoing>, AppError> {
    let log_did = holder_record::log_did(stores.webvh_ks, did).await?;
    let entry = changes(stores.webvh_ks, &log_did)
        .await?
        .into_iter()
        .filter(|c| c.change_id == change_id)
        .find_map(|c| {
            let of = |h: &ChangeHolder| h.notice(c.phase).is_some_and(|n| n.thread == thread);
            c.holders.iter().find(|h| of(h)).map(|h| h.entry.clone())
        });
    match entry {
        Some(entry) => make_notice(stores, &log_did, change_id, &entry).await,
        None => Ok(None),
    }
}

fn payload_of(change: &HeldChange, holder: &ChangeHolder, adopt_before: i64) -> serde_json::Value {
    let added: Vec<&str> = change
        .added_for(holder)
        .map(|k| k.key_id.as_str())
        .collect();
    let removed: Vec<&str> = change
        .removed_for(holder)
        .map(|k| k.key_id.as_str())
        .collect();
    let mut p = serde_json::json!({
        "changeId": change.change_id,
        "did": change.did,
        "contextId": change.context_id,
        "phase": change.phase.as_str(),
        "adoptBefore": rfc3339(adopt_before),
    });
    match change.phase {
        Phase::Deliver => p["add"] = added.into(),
        Phase::Switch => {
            p["add"] = added.clone().into();
            p["switch"] = added.into();
        }
        Phase::Retire => {
            p["add"] = added.clone().into();
            p["switch"] = added.into();
            p["retire"] = removed.into();
            if let Some(until) = change.hold_until {
                p["holdUntil"] = rfc3339(until).into();
            }
        }
        Phase::Revoke => {
            p["revoke"] = removed.into();
            if !added.is_empty() {
                p["add"] = added.into();
            }
        }
    }
    p
}

/// Epoch seconds as a Trust Task writes an instant.
pub(crate) fn rfc3339(secs: i64) -> String {
    crate::clock::rfc3339_secs(
        crate::clock::from_unix_secs(secs).unwrap_or_else(crate::clock::latest),
    )
}

/// A fresh challenge for every key `holder` is told of: what is kept, and what
/// is sent.
fn challenge(
    change: &HeldChange,
    holder: &ChangeHolder,
) -> Result<(Vec<Challenge>, Vec<serde_json::Value>), AppError> {
    let mut kept = Vec::new();
    let mut sent = Vec::new();
    for k in change.added_for(holder) {
        let expect = if possession::is_signing(&k.key_type) == Some(true) {
            let nonce = possession::fresh_nonce();
            sent.push(serde_json::json!({ "keyId": k.key_id, "nonce": nonce }));
            Expect::Signature(nonce)
        } else {
            let value = possession::fresh_value();
            let sealed =
                possession::seal_value(&k.key_type, &k.public_key, &change.change_id, &value)
                    .map_err(|e| {
                        AppError::Internal(format!("no challenge for {}: {e}", k.key_id))
                    })?;
            sent.push(serde_json::json!({
                "keyId": k.key_id,
                "suite": sealed.suite,
                "enc": sealed.enc,
                "ciphertext": sealed.ciphertext,
            }));
            Expect::ValueDigest(value_digest(value.as_slice()))
        };
        kept.push(Challenge {
            key_id: k.key_id.clone(),
            expect,
        });
    }
    Ok((kept, sent))
}

fn value_digest(value: &[u8]) -> String {
    hex::encode(Sha256::digest(value))
}

// ── Answers ─────────────────────────────────────────────────────────────────

/// A proof of possession, as an answer carries it.
#[derive(Debug, Clone)]
pub enum Proof {
    /// `z` + base58btc.
    Signature(String),
    /// The opened value.
    Value(Vec<u8>),
}

/// An answer (`vta/contexts/secrets/adopted/0.2`).
#[derive(Debug, Clone)]
pub struct Answer {
    pub change_id: String,
    pub did: String,
    pub gate: Gate,
    pub bundle_digest: String,
    pub proofs: Vec<(String, Proof)>,
}

/// An answer recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub at: i64,
    pub next_notice_after: Option<i64>,
    /// `false` for a repeat of an answer already recorded.
    pub new: bool,
}

/// Why an answer is not accepted: the task's declared codes.
#[derive(Debug)]
#[non_exhaustive]
pub enum Refusal {
    NotHolderOfRecord,
    UnknownChange,
    PhaseOutOfOrder,
    ProofFailed,
    BundleMismatch,
    Failed(AppError),
}

impl From<AppError> for Refusal {
    fn from(e: AppError) -> Self {
        Self::Failed(e)
    }
}

impl Refusal {
    /// Its name in an audit row.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NotHolderOfRecord => "notHolderOfRecord",
            Self::UnknownChange => "unknownChange",
            Self::PhaseOutOfOrder => "phaseOutOfOrder",
            Self::ProofFailed => "proofFailed",
            Self::BundleMismatch => "bundleMismatch",
            Self::Failed(_) => "failed",
        }
    }
}

/// The recorded answer `a` repeats, or `None` when it is a new one that holds.
fn decide(
    change: &HeldChange,
    holder: &ChangeHolder,
    a: &Answer,
    bundles: &[ReleasedBundle],
) -> Result<Option<i64>, Refusal> {
    if let Some(c) = holder.own(a.gate) {
        // Repeating the last answer is how a holder that lost the reply, or
        // restarted, asks where the change stands. An earlier one is stale.
        let last = change.phase.gate() == a.gate;
        let same = matches!(&c.by, ConfirmedBy::Holder { bundle_digest }
            if *bundle_digest == a.bundle_digest);
        return if last && same {
            Ok(Some(c.at))
        } else {
            Err(Refusal::PhaseOutOfOrder)
        };
    }
    // The gate the change waits at, or one an administrator answered in the
    // holder's place, whose own answer is still wanted (CONVENTIONS §22.8).
    if change.phase.gate() != a.gate && !holder.has_met(a.gate) {
        return Err(Refusal::PhaseOutOfOrder);
    }
    if a.gate == Gate::Loaded {
        let sent = holder.notice(Phase::Deliver).map(|n| &n.challenges);
        if !sent
            .into_iter()
            .flatten()
            .any(|set| proves(change, set, &a.proofs))
        {
            return Err(Refusal::ProofFailed);
        }
    } else if !a.proofs.is_empty() {
        return Err(Refusal::ProofFailed);
    }
    bundles
        .iter()
        .any(|b| b.digest == a.bundle_digest && bundle_fits(change, holder, a.gate, b))
        .then_some(None)
        .ok_or(Refusal::BundleMismatch)
}

/// Whether `proofs` answers every challenge of one notice, and nothing else.
fn proves(change: &HeldChange, set: &[Challenge], proofs: &[(String, Proof)]) -> bool {
    !set.is_empty()
        && set.len() == proofs.len()
        && set.iter().all(|c| {
            let mut of_key = proofs.iter().filter(|(id, _)| *id == c.key_id);
            let (Some((_, proof)), None) = (of_key.next(), of_key.next()) else {
                return false;
            };
            let Some(key) = change.add.iter().find(|k| k.key_id == c.key_id) else {
                return false;
            };
            match (&c.expect, proof) {
                (Expect::Signature(nonce), Proof::Signature(signature)) => {
                    possession::signing_input(&change.change_id, &change.did, &c.key_id, nonce)
                        .is_ok_and(|m| {
                            possession::signature_verifies(
                                &key.key_type,
                                &key.public_key,
                                &m,
                                signature,
                            )
                        })
                }
                (Expect::ValueDigest(d), Proof::Value(v)) => {
                    v.len() == possession::VALUE_LEN && value_digest(v) == *d
                }
                // The kind of proof is the key's, never the holder's choice.
                _ => false,
            }
        })
}

/// Take a holder's answer. `credential` is the DID its document was proved to
/// come from. An accepted answer is audited, then recorded; only then may the
/// change take its next step.
pub async fn answer(
    stores: Stores<'_>,
    audit: &vta_audit::SharedAuditSink,
    credential: &str,
    channel: &str,
    a: &Answer,
) -> Result<Recorded, Refusal> {
    let entry = vti_common::acl::get_acl_entry(stores.acl_ks, credential)
        .await?
        .and_then(|e| e.entry_id)
        .ok_or(Refusal::NotHolderOfRecord)?;
    let names = holder_record::names(stores.webvh_ks, &a.did).await?;
    let log_did = holder_record::log_did(stores.webvh_ks, &a.did).await?;
    if held_as(stores, &names, &log_did, &entry).await?.is_none() {
        return Err(Refusal::NotHolderOfRecord);
    }
    let bundles: Vec<ReleasedBundle> = stores
        .webvh_ks
        .get(bundles_key(&log_did, &entry))
        .await?
        .unwrap_or_default();
    let judge = |changes: &[HeldChange]| {
        let change = changes
            .iter()
            .find(|c| c.change_id == a.change_id && c.did == a.did && c.state.is_open())
            .ok_or(Refusal::UnknownChange)?;
        let holder = change
            .holders
            .iter()
            .find(|h| h.entry == entry)
            .ok_or(Refusal::UnknownChange)?;
        decide(change, holder, a, &bundles).map(|repeat| (change.clone(), repeat))
    };

    let (change, repeat) = judge(&changes(stores.webvh_ks, &log_did).await?)?;
    if let Some(at) = repeat {
        return Ok(Recorded {
            at,
            next_notice_after: change.next_step_after,
            new: false,
        });
    }
    vta_audit::record_with_detail(
        audit,
        ANSWERED_ACTION,
        credential,
        Some(&a.did),
        "success",
        Some(channel),
        Some(&change.context_id),
        Some(&format!(
            "change={}; phase={}; entry={entry}; bundleDigest={}; provedKeys={}",
            a.change_id,
            a.gate.as_str(),
            a.bundle_digest,
            a.proofs
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        )),
    )
    .await?;

    let now = crate::clock::now_secs();
    if a.gate == Gate::Loaded {
        confirm_keys(stores, &names, &entry, a, now).await?;
    }
    edit(stores.webvh_ks, &log_did, |row| {
        // On the row as it is now: a revocation, or the holder's own repeat,
        // may have come between.
        let (_, repeat) = judge(&row.changes)?;
        let change = find(row, &a.change_id)?;
        if let Some(at) = repeat {
            return Ok(Recorded {
                at,
                next_notice_after: change.next_step_after,
                new: false,
            });
        }
        if let Some(h) = change.holders.iter_mut().find(|h| h.entry == entry) {
            h.confirmations.push(Confirmation {
                gate: a.gate,
                by: ConfirmedBy::Holder {
                    bundle_digest: a.bundle_digest.clone(),
                },
                at: now,
            });
        }
        if change.state == State::WaitingForHolder && change.gate_met() {
            match change.phase {
                Phase::Deliver | Phase::Switch => change.state = State::WaitingForTime,
                Phase::Retire | Phase::Revoke => change.end(State::Completed, None, now),
            }
        }
        Ok(Recorded {
            at: now,
            next_notice_after: change.next_step_after,
            new: true,
        })
    })
    .await
}

/// The audit action of an answer.
pub const ANSWERED_ACTION: &str = "did.held_change.answered";

/// Keep on the holder's own row what it proved it holds.
async fn confirm_keys(
    stores: Stores<'_>,
    names: &[String],
    entry: &str,
    a: &Answer,
    now: i64,
) -> Result<(), Refusal> {
    let confirmed = ConfirmedKeys {
        keys: a.proofs.iter().map(|(id, _)| id.clone()).collect(),
        bundle_digest: a.bundle_digest.clone(),
        at: u64::try_from(now).unwrap_or_default(),
    };
    for name in names {
        if vti_common::acl::confirm_secrets_holder(stores.acl_ks, name, entry, &confirmed).await? {
            return Ok(());
        }
    }
    // Its row went with its capability meanwhile (VTI-CTX-032).
    Err(Refusal::NotHolderOfRecord)
}
