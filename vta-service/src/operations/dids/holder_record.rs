//! The holder record of a DID (VTI-KEY-226, VTI-KEY-227;
//! `docs/05-design-notes/did-key-change-lifecycle.md`, *The holder record*):
//! who owns its key changes, and who outside this VTA holds its keys.
//!
//! One record per DID, put together when it is read ([`read`]) from what each
//! release already writes, so no copy of it can disagree with the evidence:
//!
//! - **holders under `context-secrets-release`**: their rows beside the ACL
//!   entries (`vti_common::acl::SecretsHolder`), which go with the entry
//!   (VTI-CTX-032) and carry what the holder last proved it loaded;
//! - **the `holder:<log DID>` row** ([`Row`], this module): the owner, the
//!   credentials that took the keys any other way, and the operator's
//!   corrections;
//! - **evidence that names nobody**: the `provisioned:` and
//!   `secrets_exported:` markers, the audited exports from before them, and
//!   the DID being this VTA's own mediator (`did_webvh::holder_guard`).
//!
//! **The owner** is the only party that publishes a change to the DID's keys.
//! It is this VTA unless an operator handed the DID over, and never inferred
//! from who last published. While another party owns it, every operation here
//! that would write the DID's log is refused ([`refuse_other_owner`]): two
//! authors would fork it.
//!
//! **Corrections** ([`clear`], [`set_owner`]) are offline only (`vta
//! holders`), audited before they are made, and logged `security_alert`:
//! a holder wrongly cleared is a service the next key change cuts off.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vti_common::acl::SecretsHolder;
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

use crate::operations::did_webvh::holder_guard::{Evidence, GuardStores, same_identity};

/// The key head of a holder record's row, in the `webvh` keyspace.
pub const HOLDER_PREFIX: &str = "holder:";
/// The audit action of clearing holders ([`clear`]).
pub const CLEARED_ACTION: &str = "did.holder.cleared";
/// The audit action of a hand-over ([`set_owner`]).
pub const OWNER_ACTION: &str = "did.holder.owner_set";

/// How often the row is read again when another writer changed it.
///
/// An attempt fails only where another write landed, so this many writers at
/// once are never refused. Instances of a service that share a credential
/// hardly count: they write the same row, which is no change.
pub(crate) const WRITE_ATTEMPTS: u32 = 12;
/// The longest wait before the first of those attempts to be repeated; it
/// doubles with each, up to [`MAX_RETRY_WAIT_MS`].
const RETRY_WAIT_MS: u64 = 2;
const MAX_RETRY_WAIT_MS: u64 = 100;

/// Wait a random moment before attempt `n + 1`, so writers that collided do
/// not all come back at once.
pub(super) async fn wait_before_retry(n: u32) {
    use rand::RngExt as _;
    let most = RETRY_WAIT_MS
        .saturating_mul(1 << n.min(16))
        .min(MAX_RETRY_WAIT_MS);
    let wait = rand::rng().random_range(0..=most * 1000);
    tokio::time::sleep(std::time::Duration::from_micros(wait)).await;
}

fn row_key(log_did: &str) -> String {
    format!("{HOLDER_PREFIX}{log_did}")
}

/// Who drives the DID's key changes (VTI-KEY-226).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "did")]
pub enum Owner {
    /// This VTA: every DID it minted or provisioned, unless handed over.
    #[default]
    ThisVta,
    /// Another VTA.
    Vta(String),
    /// A service that rotates its own keys.
    Service(String),
}

impl Owner {
    /// The other party's DID; `None` when this VTA is the owner.
    pub fn other(&self) -> Option<&str> {
        match self {
            Self::ThisVta => None,
            Self::Vta(did) | Self::Service(did) => Some(did),
        }
    }
}

impl std::fmt::Display for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ThisVta => f.write_str("this VTA"),
            Self::Vta(did) => write!(f, "the VTA {did}"),
            Self::Service(did) => write!(f, "the service {did}"),
        }
    }
}

/// A credential that took the DID's keys other than under
/// `context-secrets-release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Taken {
    /// The credential, when the release knew one (an offline export does not:
    /// it is sealed to a one-time key).
    ///
    /// As it was at the last release; [`read`] answers what the entry's
    /// credential is now, since a holder may replace it (VTI-ACL-052).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// The `entry_id` of the credential's ACL entry, which stays the same
    /// when the credential is replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// What the holder is (`mediator`, `did-host`, …), where provisioning
    /// said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// How it last took them.
    pub through: String,
    /// The first and the last release to it, in epoch seconds.
    pub first_at: u64,
    pub last_at: u64,
}

impl Taken {
    /// Whether this row is of the holder `entry` / `credential` names: by its
    /// ACL entry where both are known, else by the credential. A credential's
    /// name alone does not tell: it may be given to another entry later.
    fn is_of(&self, entry: Option<&str>, credential: Option<&str>) -> bool {
        match (self.entry.as_deref(), entry) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => self.credential.as_deref() == credential,
        }
    }
}

/// The stored part of a DID's holder record.
///
/// Fields a later build adds are ignored by this one, which then rewrites the
/// row without them: only add what may be lost that way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Row {
    pub owner: Owner,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub taken: Vec<Taken>,
    /// When an operator last said nobody holds the keys released until then,
    /// in epoch seconds: the `provisioned:` and `secrets_exported:` markers
    /// and the audited exports up to it no longer count. The markers stay, as
    /// history; a release after it is in [`Self::taken`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared_at: Option<u64>,
    /// When the DID's log was imported, signed elsewhere, in epoch seconds:
    /// that this VTA owns its key changes is then assumed, until an operator
    /// names the owner ([`set_owner`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imported_at: Option<u64>,
}

impl Row {
    /// Whether the `provisioned:` and `secrets_exported:` markers still say
    /// the keys are held: until an operator clears them. A release since then
    /// is in [`Self::taken`], which counts by itself.
    pub fn markers_count(&self) -> bool {
        self.cleared_at.is_none()
    }
}

/// The stored row of `log_did`; the default (this VTA owns it, nothing taken)
/// where there is none. An unreadable row is an error, never the default.
pub async fn row(webvh_ks: &KeyspaceHandle, log_did: &str) -> Result<Row, AppError> {
    Ok(webvh_ks.get(row_key(log_did)).await?.unwrap_or_default())
}

/// Change `log_did`'s row, compare-and-set. `change` answers what else its
/// batch writes, or `None` to write nothing.
async fn edit<F>(webvh_ks: &KeyspaceHandle, log_did: &str, mut change: F) -> Result<bool, AppError>
where
    F: FnMut(&mut Row) -> Option<Batch>,
{
    let key = row_key(log_did);
    for attempt in 0..WRITE_ATTEMPTS {
        let raw = webvh_ks.get_raw(key.clone()).await?;
        let mut row: Row = match &raw {
            Some(bytes) => serde_json::from_slice(bytes)?,
            None => Row::default(),
        };
        let Some(mut batch) = change(&mut row) else {
            return Ok(false);
        };
        match raw {
            Some(bytes) => batch.require_unchanged(key.clone(), bytes),
            None => batch.require_absent(key.clone()),
        };
        batch.insert(key.clone(), &row)?;
        if webvh_ks.apply_batch(batch).await?.is_applied() {
            return Ok(true);
        }
        wait_before_retry(attempt).await;
    }
    Err(AppError::Conflict(format!(
        "the holder record of {log_did} kept changing; try again"
    )))
}

/// Record that `credential` takes `did`'s keys through `through`. Called
/// before the keys leave, beside the marker of the same release; a failure
/// refuses the release. `did` may be a `did:scid`: the row is its log's.
pub async fn record_taken(
    webvh_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    did: &str,
    credential: Option<&str>,
    kind: Option<&str>,
    through: &str,
) -> Result<(), AppError> {
    let log_did = log_did(webvh_ks, did).await?;
    let now = crate::clock::now_secs_u64();
    let entry = match credential {
        Some(c) => vti_common::acl::get_acl_entry(acl_ks, c)
            .await?
            .and_then(|e| e.entry_id),
        None => None,
    };
    edit(webvh_ks, &log_did, |row| {
        match row
            .taken
            .iter_mut()
            .find(|t| t.is_of(entry.as_deref(), credential))
        {
            Some(t) => {
                t.credential = credential.map(str::to_owned);
                if entry.is_some() {
                    t.entry = entry.clone();
                }
                t.last_at = now;
                t.through = through.to_string();
                if kind.is_some() {
                    t.kind = kind.map(str::to_owned);
                }
            }
            None => row.taken.push(Taken {
                credential: credential.map(str::to_owned),
                entry: entry.clone(),
                kind: kind.map(str::to_owned),
                through: through.to_string(),
                first_at: now,
                last_at: now,
            }),
        }
        Some(Batch::new())
    })
    .await?;
    Ok(())
}

/// Record an export of `did`'s private keys to `credential`, over `channel`:
/// the DID's marker and the credential that took them, always together. The
/// marker alone stops counting once an operator cleared it.
pub async fn record_exported(
    webvh_ks: &KeyspaceHandle,
    acl_ks: &KeyspaceHandle,
    did: &str,
    credential: Option<&str>,
    channel: &str,
) -> Result<(), AppError> {
    crate::webvh_store::mark_secrets_exported(webvh_ks, did, channel).await?;
    record_taken(webvh_ks, acl_ks, did, credential, None, channel).await
}

/// Record that `log_did`'s log was imported, signed elsewhere: this VTA has no
/// way to know that it is the party that publishes the DID's changes, and says
/// so until an operator names the owner. An owner an operator has named stays.
pub async fn record_imported(webvh_ks: &KeyspaceHandle, log_did: &str) -> Result<(), AppError> {
    let now = crate::clock::now_secs_u64();
    let mut named = None;
    edit(webvh_ks, log_did, |row| {
        named = row.owner.other().is_some().then(|| row.owner.clone());
        if named.is_some() {
            return None;
        }
        row.imported_at = Some(now);
        Some(Batch::new())
    })
    .await?;
    if let Some(owner) = named {
        tracing::info!(
            did = log_did,
            %owner,
            "imported a log signed elsewhere; the owner an operator recorded for the DID's key \
             changes stays recorded"
        );
        return Ok(());
    }
    tracing::warn!(
        did = log_did,
        "imported a log signed elsewhere; this VTA counts as the owner of the DID's key changes \
         until an operator records who is (`vta holders set-owner`)"
    );
    Ok(())
}

/// Every name a release may have recorded `did`'s keys under: `did`, its log
/// DID, and the `did:scid` of that log, bare and with its `src` (a context
/// records it so).
pub(crate) async fn names(webvh_ks: &KeyspaceHandle, did: &str) -> Result<Vec<String>, AppError> {
    let log_did = log_did(webvh_ks, did).await?;
    let mut names = vec![did.to_string()];
    let mut add = |name: String| {
        if !names.contains(&name) {
            names.push(name);
        }
    };
    if let Some(identity) = crate::webvh_store::get_scid_identity(webvh_ks, &log_did).await? {
        add(identity.scid_did);
        if let Some((_, with_src)) = vta_sdk::did_scid::scid_forms(&log_did) {
            add(with_src);
        }
    }
    add(log_did);
    Ok(names)
}

/// What the markers, and the DID being this VTA's mediator, say of a DID known
/// by `names`.
pub(crate) async fn marker_evidence(
    stores: GuardStores<'_>,
    names: &[String],
    row: &Row,
) -> Result<Vec<Evidence>, AppError> {
    let mut evidence = Vec::new();
    if let Some(mediator) = stores.mediator_did
        && names.iter().any(|n| same_identity(n, mediator))
    {
        evidence.push(Evidence::Transport);
    }
    if !row.markers_count() {
        return Ok(evidence);
    }
    for n in names {
        if crate::operations::collection::is_provisioned(stores.collection_ks, n).await? {
            evidence.push(Evidence::Provisioned);
            break;
        }
    }
    for n in names {
        if let Some(channel) = crate::webvh_store::secrets_exported(stores.webvh_ks, n).await? {
            evidence.push(Evidence::SecretsExported(channel));
            break;
        }
    }
    Ok(evidence)
}

/// The log DID `did` names, or `did` itself where this VTA holds no log.
pub(crate) async fn log_did(webvh_ks: &KeyspaceHandle, did: &str) -> Result<String, AppError> {
    Ok(crate::webvh_store::log_did_for(webvh_ks, did)
        .await?
        .unwrap_or_else(|| did.to_string()))
}

/// The owner of `log_did` when it is not this VTA. For every path that writes
/// a log; a store error is an error, and the caller writes nothing.
pub async fn other_owner(
    webvh_ks: &KeyspaceHandle,
    log_did: &str,
) -> Result<Option<Owner>, AppError> {
    let owner = row(webvh_ks, log_did).await?.owner;
    Ok(owner.other().is_some().then_some(owner))
}

/// Every DID whose key changes another party owns, with that owner, whether or
/// not this VTA still holds its log. A row that cannot be read is an error: it
/// may name an owner.
pub async fn other_owners(webvh_ks: &KeyspaceHandle) -> Result<Vec<(String, Owner)>, AppError> {
    let mut out = Vec::new();
    for (key, raw) in webvh_ks.prefix_iter_raw(HOLDER_PREFIX).await? {
        let row: Row = serde_json::from_slice(&raw)?;
        if row.owner.other().is_some()
            && let Some(did) = key.strip_prefix(HOLDER_PREFIX.as_bytes())
        {
            out.push((String::from_utf8_lossy(did).into_owned(), row.owner));
        }
    }
    Ok(out)
}

/// Refuse to write `log_did`'s log while another party owns its key changes,
/// in words, for the paths whose tasks declare no code for it.
pub async fn refuse_other_owner(webvh_ks: &KeyspaceHandle, log_did: &str) -> Result<(), AppError> {
    match other_owner(webvh_ks, log_did).await? {
        Some(owner) => Err(AppError::Conflict(not_owner(log_did, &owner))),
        None => Ok(()),
    }
}

/// What a refusal for another owner says.
pub fn not_owner(did: &str, owner: &Owner) -> String {
    format!(
        "{did}'s keys are changed by {owner}, not by this VTA (VTI-KEY-226): make the change \
         there. If it was handed back, record that offline with `vta holders set-owner`"
    )
}

/// A DID's holder record, as [`read`] put it together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderRecord {
    /// The log DID.
    pub did: String,
    /// The holders of record under `context-secrets-release`, by ACL entry.
    pub entries: Vec<SecretsHolder>,
    /// The stored row, each credential as it is now ([`Taken::credential`]).
    pub row: Row,
    /// Why the DID counts as held, naming nobody.
    pub evidence: Vec<Evidence>,
}

impl HolderRecord {
    pub fn is_held(&self) -> bool {
        !self.entries.is_empty() || !self.row.taken.is_empty() || !self.evidence.is_empty()
    }
}

/// The holder record of `did`.
pub async fn read(stores: GuardStores<'_>, did: &str) -> Result<HolderRecord, AppError> {
    let exports = Exports::load(stores.audit_ks).await?;
    let entries = vti_common::acl::list_secrets_holders(stores.acl_ks).await?;
    let credentials = Credentials::load(stores.acl_ks).await?;
    read_with(stores, did, &exports, &entries, &credentials).await
}

/// The channel a release is recorded under starts with this when provisioning
/// made it.
const PROVISIONING: &str = "provision-integration";

/// Who may have the keys `revoked` of `did`, by what the markers and the audit
/// trail say, and is not accounted for by the holder record: each with why, for
/// whoever reads the audit trail. `named` are the entries already named, as told
/// or as not told.
///
/// The two markers name nobody, and a DID has one of each, so a marker counts as
/// that of a recorded holder that took the keys the same way: by provisioning, or
/// otherwise. An export has its actor on record, and is accounted for by that
/// actor being recorded or named, or by the row of the release it was part of.
pub(crate) async fn unnamed_takers(
    stores: GuardStores<'_>,
    keys_ks: &KeyspaceHandle,
    did: &str,
    revoked: &[&str],
    named: &[&str],
) -> Result<Vec<(String, String)>, AppError> {
    let log_did = log_did(stores.webvh_ks, did).await?;
    let names = names(stores.webvh_ks, did).await?;
    let row = row(stores.webvh_ks, &log_did).await?;
    let by_provisioning = |t: &Taken| t.through.starts_with(PROVISIONING);
    // A kind is recorded by provisioning alone, and stays when the same holder
    // later takes the keys another way.
    let provisioned = row
        .taken
        .iter()
        .any(|t| t.kind.is_some() || by_provisioning(t));

    let mut out = Vec::new();
    for e in marker_evidence(stores, &names, &row).await? {
        let accounted = match e {
            Evidence::Transport | Evidence::AuditedExport => true,
            Evidence::Provisioned => provisioned,
            Evidence::SecretsExported(_) => row.taken.iter().any(|t| !by_provisioning(t)),
        };
        if !accounted {
            let why = format!(
                "{}, before it was recorded who took them; that may be a service named in this \
                 same record. If every service that has the keys is listed by its access entry, \
                 `vta holders clear {log_did} --reason <text>`, offline, ends this. Without --credential it also \
                 forgets every credential recorded as having taken the keys, so it is not safe \
                 otherwise",
                e.describe()
            );
            out.push(("unnamed".to_string(), why));
        }
    }

    let credentials = Credentials::load(stores.acl_ks).await?;
    let mut known: BTreeSet<&str> = BTreeSet::new();
    for t in &row.taken {
        known.extend(t.credential.as_deref());
        let now = t.entry.as_ref().and_then(|e| credentials.0.get(e));
        known.extend(now.map(String::as_str));
    }
    let holders = vti_common::acl::list_secrets_holders(stores.acl_ks).await?;
    for h in &holders {
        // One that is told of other keys alone, and is not named, is not known
        // to have had this one.
        if named.contains(&h.entry.as_str()) && names.iter().any(|n| same_identity(n, &h.did)) {
            known.extend(credentials.0.get(&h.entry).map(String::as_str));
        }
    }

    let revoked: BTreeSet<&str> = revoked.iter().map(|k| fragment(k)).collect();
    // By actor: the channels, and whether a revoked key is named.
    let mut by: BTreeMap<String, (BTreeSet<String>, bool)> = BTreeMap::new();
    for x in &Exports::load(stores.audit_ks).await?.0 {
        if !x.of(&names, row.cleared_at) {
            continue;
        }
        // One of a key that is not known here may be of a revoked one.
        let mut counts = x.keys.is_empty();
        for k in &x.keys {
            counts = counts
                || revoked.contains(fragment(k))
                || !is_key_of(keys_ks, &names, fragment(k)).await?;
        }
        let accounted = known.contains(x.actor.as_str())
            || (provisioned && x.channel.starts_with(PROVISIONING))
            || row
                .taken
                .iter()
                .any(|t| t.credential.is_none() && t.through == x.channel);
        if !counts || accounted {
            continue;
        }
        let actor = if x.actor.is_empty() {
            "unnamed"
        } else {
            &x.actor
        };
        let (channels, certain) = by.entry(actor.to_string()).or_default();
        channels.insert(x.channel.clone());
        *certain |= x.keys.iter().any(|k| revoked.contains(fragment(k)));
    }
    for (actor, (channels, certain)) in by {
        let what = if certain {
            "a revoked key"
        } else {
            "keys of the DID that may include a revoked one"
        };
        let channels = channels.into_iter().collect::<Vec<_>>().join(", ");
        let why = format!(
            "the audit trail records that it exported {what} ({channels}); it may have passed \
             that on to a holder listed here"
        );
        out.push((actor, why));
    }
    Ok(out)
}

/// Whether this VTA has a record of the key `fragment` of the DID known by
/// `names`.
async fn is_key_of(
    keys_ks: &KeyspaceHandle,
    names: &[String],
    fragment: &str,
) -> Result<bool, AppError> {
    for n in names {
        let key = crate::keys::store_key(&format!("{n}#{fragment}"));
        if keys_ks.get_raw(key).await?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The part of a key id after its DID.
fn fragment(key_id: &str) -> &str {
    key_id.rsplit_once('#').map_or(key_id, |(_, f)| f)
}

/// The subject of each ACL entry, by its `entry_id`.
struct Credentials(BTreeMap<String, String>);

impl Credentials {
    async fn load(acl_ks: &KeyspaceHandle) -> Result<Self, AppError> {
        Ok(Self(
            vti_common::acl::list_acl_entries(acl_ks)
                .await?
                .into_iter()
                .filter_map(|e| Some((e.entry_id?, e.did)))
                .collect(),
        ))
    }
}

async fn read_with(
    stores: GuardStores<'_>,
    did: &str,
    exports: &Exports,
    entries: &[SecretsHolder],
    credentials: &Credentials,
) -> Result<HolderRecord, AppError> {
    let log_did = log_did(stores.webvh_ks, did).await?;
    let names = names(stores.webvh_ks, did).await?;
    let mut row = row(stores.webvh_ks, &log_did).await?;
    for t in &mut row.taken {
        if let Some(now) = t.entry.as_ref().and_then(|e| credentials.0.get(e)) {
            t.credential = Some(now.clone());
        }
    }
    let mut evidence = marker_evidence(stores, &names, &row).await?;
    if exports.any(&names, row.cleared_at) {
        evidence.push(Evidence::AuditedExport);
    }
    Ok(HolderRecord {
        entries: entries
            .iter()
            .filter(|h| names.iter().any(|n| same_identity(n, &h.did)))
            .cloned()
            .collect(),
        did: log_did,
        row,
        evidence,
    })
}

/// The holder record of every DID that is held outside this VTA, owned by
/// another party, or imported and not yet given an owner, in DID order.
pub async fn list(stores: GuardStores<'_>) -> Result<Vec<HolderRecord>, AppError> {
    let exports = Exports::load(stores.audit_ks).await?;
    let entries = vti_common::acl::list_secrets_holders(stores.acl_ks).await?;
    let credentials = Credentials::load(stores.acl_ks).await?;
    let mut dids: BTreeSet<String> = BTreeSet::new();
    for record in crate::webvh_store::list_dids(stores.webvh_ks).await? {
        dids.insert(record.did);
    }
    // What was recorded of a DID whose log this VTA does not hold, or no
    // longer holds.
    for prefix in [HOLDER_PREFIX, "secrets_exported:"] {
        for (key, _) in stores.webvh_ks.prefix_iter_raw(prefix).await? {
            if let Some(did) = key.strip_prefix(prefix.as_bytes()) {
                dids.insert(String::from_utf8_lossy(did).into_owned());
            }
        }
    }
    dids.extend(entries.iter().map(|h| h.did.clone()));
    dids.extend(exports.0.iter().filter(|x| x.by_key).map(|x| x.did.clone()));
    dids.extend(stores.mediator_did.map(str::to_owned));

    let mut out: Vec<HolderRecord> = Vec::new();
    for did in dids {
        let record = read_with(stores, &did, &exports, &entries, &credentials).await?;
        if (record.is_held()
            || record.row.owner.other().is_some()
            || record.row.imported_at.is_some())
            && !out.iter().any(|r| r.did == record.did)
        {
            out.push(record);
        }
    }
    Ok(out)
}

/// One audited export of a DID's keys.
struct Export {
    did: String,
    /// In epoch seconds.
    at: u64,
    /// Empty where the row no longer has it.
    actor: String,
    channel: String,
    /// The keys, by id; none where the row does not say.
    keys: Vec<String>,
    /// Whether it is on record by its key, not by the DID of its bundle.
    by_key: bool,
}

impl Export {
    /// Whether it is of the DID known by `names`, after `cleared_at` where the
    /// operator cleared it.
    fn of(&self, names: &[String], cleared_at: Option<u64>) -> bool {
        cleared_at.is_none_or(|c| self.at > c) && names.iter().any(|n| same_identity(n, &self.did))
    }
}

/// The audited exports of DIDs' keys. Those on record by key are the evidence of
/// releases made before the markers existed.
pub(crate) struct Exports(Vec<Export>);

impl Exports {
    pub(crate) async fn load(audit_ks: &KeyspaceHandle) -> Result<Self, AppError> {
        // A release under `context-secrets-release` is evidenced by its
        // holder-of-record row alone, which goes with its entry
        // (VTI-CTX-032); its audit rows must not hold the DID for ever.
        let under_capability = format!(
            "authority={}",
            crate::operations::context_secrets_release::AUTHORITY
        );
        Ok(Self(
            crate::operations::audit::successful_rows(audit_ks, "key.secret_export")
                .await?
                .into_iter()
                .filter(|r| {
                    !r.detail
                        .as_deref()
                        .is_some_and(|d| d.contains(&under_capability))
                })
                .filter_map(|r| {
                    let resource = r.resource?;
                    let (did, keys, by_key) = match resource.split_once('#') {
                        Some((did, _)) => (did.to_string(), vec![resource.clone()], true),
                        // A bundle's row names its keys in its detail.
                        None => {
                            let keys = r
                                .detail
                                .as_deref()
                                .and_then(|d| d.split("; ").find_map(|m| m.strip_prefix("keys=")))
                                .into_iter()
                                .flat_map(|k| k.split(','))
                                .filter(|k| !k.is_empty())
                                .map(str::to_owned)
                                .collect();
                            (resource, keys, false)
                        }
                    };
                    Some(Export {
                        did,
                        at: r.timestamp,
                        actor: r.actor,
                        channel: r.channel.unwrap_or_default(),
                        keys,
                        by_key,
                    })
                })
                .collect(),
        ))
    }

    /// Whether one of the keys of the DID known by `names` was exported, after `cleared_at` where the
    /// operator cleared it.
    pub(crate) fn any(&self, names: &[String], cleared_at: Option<u64>) -> bool {
        self.0.iter().any(|x| x.by_key && x.of(names, cleared_at))
    }
}

/// What the offline corrections write to.
pub struct Correction<'a> {
    pub actor: &'a str,
    pub channel: &'a str,
    /// Why, for the audit row.
    pub reason: &'a str,
}

/// Forget who holds `did`'s keys: all of it, or only `credential`. For an
/// operator who knows the holder is gone, or that it never kept them.
///
/// Holders under `context-secrets-release` are not cleared here: they go with
/// their entry's capability. Nor is this VTA's own mediator. The markers stay,
/// as history: `cleared_at` ends what they say. The next release records its
/// holder again.
pub async fn clear(
    stores: GuardStores<'_>,
    did: &str,
    credential: Option<&str>,
    by: Correction<'_>,
) -> Result<HolderRecord, AppError> {
    let record = read(stores, did).await?;
    let known = match credential {
        Some(c) => record
            .row
            .taken
            .iter()
            .any(|t| t.credential.as_deref() == Some(c)),
        None => {
            !record.row.taken.is_empty()
                || record.evidence.iter().any(|e| *e != Evidence::Transport)
        }
    };
    if !known {
        return Err(AppError::NotFound(match credential {
            Some(c) => format!("{c} is not recorded as having taken {did}'s keys"),
            None => format!("nothing that can be cleared here says {did}'s keys are held"),
        }));
    }
    let what = match credential {
        Some(c) => format!("credential={c}"),
        None => format!(
            "credentials={}; evidence={}",
            record
                .row
                .taken
                .iter()
                .map(|t| t.credential.as_deref().unwrap_or("unnamed"))
                .collect::<Vec<_>>()
                .join(","),
            record
                .evidence
                .iter()
                .map(Evidence::describe)
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    correct(stores, CLEARED_ACTION, &record.did, &what, &by).await?;
    let now = crate::clock::now_secs_u64();
    edit(stores.webvh_ks, &record.did, |row| {
        match credential {
            // Every row that is shown under this name, and no other: a stored
            // row may carry a name its entry has since given up.
            Some(c) => {
                let shown = |t: &Taken| {
                    record.row.taken.iter().any(|r| {
                        r.credential.as_deref() == Some(c)
                            && r.entry == t.entry
                            && (t.entry.is_some() || t.credential == r.credential)
                    })
                };
                row.taken.retain(|t| !shown(t));
            }
            None => {
                row.taken.clear();
                row.cleared_at = Some(now);
            }
        }
        Some(Batch::new())
    })
    .await?;
    read(stores, did).await
}

/// Hand `did`'s key changes over to `owner`, or back to this VTA. The caller
/// has checked that no change to it is being applied. Refused for this VTA's
/// own identity (`vta_did`), and for an `owner` that is this VTA under its DID:
/// recorded as another party, it would lock the DID against its own owner.
///
/// `did` need not be held here to be another party's: after a restore from an
/// older backup this VTA may know neither the DID nor that it was handed over,
/// while its slot is still listed under this VTA at the host.
pub async fn set_owner(
    stores: GuardStores<'_>,
    vta_did: Option<&str>,
    did: &str,
    owner: Owner,
    by: Correction<'_>,
) -> Result<HolderRecord, AppError> {
    if let Some(other) = owner.other()
        && (!other.starts_with("did:") || other.contains(['#', '?', '/']))
    {
        return Err(AppError::Validation(format!("`{other}` is not a DID")));
    }
    let log_did = log_did(stores.webvh_ks, did).await?;
    if let (Some(other), Some(vta_did)) = (owner.other(), vta_did) {
        let own = names(stores.webvh_ks, vta_did).await?;
        let is_own = |d: &str| own.iter().any(|n| same_identity(n, d));
        if is_own(did) || is_own(&log_did) {
            return Err(AppError::Validation(
                "this VTA's own identity is always its own to change".into(),
            ));
        }
        if is_own(other) {
            return Err(AppError::Validation(format!(
                "`{other}` is this VTA: to take the DID's key changes back, use `--this-vta`"
            )));
        }
    }
    let before = row(stores.webvh_ks, &log_did).await?;
    // A DID handed over may have no log here any more: its record stays, and
    // can still be corrected.
    if before.owner.other().is_none()
        && crate::webvh_store::get_did(stores.webvh_ks, &log_did)
            .await?
            .is_none()
    {
        if owner.other().is_none() {
            return Err(AppError::NotFound(format!(
                "{did} is not a did:webvh identity held here"
            )));
        }
        check_not_held(stores.webvh_ks, &log_did).await?;
    }
    // A deactivation is kept here before it is published, so the published log
    // may not show it yet: whoever took the DID over would lose it.
    if owner.other().is_some() && is_deactivated(stores.webvh_ks, &log_did).await? {
        return Err(AppError::Conflict(format!(
            "{did} was deactivated here, which ends it for good once that is published: there \
             is nothing to hand over"
        )));
    }
    // Its holders have been told of a change that only this VTA can finish. A
    // revocation or a removal is published already, and may never be answered.
    if owner.other().is_some()
        && let Some(open) = super::held_change::changes(stores.webvh_ks, &log_did)
            .await?
            .into_iter()
            .find(|c| c.state.is_open() && !c.only_tells())
    {
        return Err(AppError::Conflict(format!(
            "the key change {0} of {did} is still open: let it finish, or end it before it is \
             published (`pnm did-mgmt key-changes abort`), then hand the DID over. A holder that \
             cannot answer is confirmed with `pnm did-mgmt key-changes advance`, or offline with \
             `vta holders confirm`",
            open.change_id
        )));
    }
    if before.owner != owner || before.imported_at.is_some() {
        let assumed = if before.imported_at.is_some() {
            " (assumed at import)"
        } else {
            ""
        };
        let what = format!("from={}{assumed}; to={owner}", before.owner);
        correct(stores, OWNER_ACTION, &log_did, &what, &by).await?;
        edit(stores.webvh_ks, &log_did, |row| {
            row.owner = owner.clone();
            row.imported_at = None;
            Some(Batch::new())
        })
        .await?;
    }
    read(stores, did).await
}

/// Refuse to hand over `log_did`, of which this VTA holds no log, under a name
/// that no check would find again: one that is not a did:webvh DID, or that is
/// another address of a log held here.
async fn check_not_held(webvh_ks: &KeyspaceHandle, log_did: &str) -> Result<(), AppError> {
    let well_formed = log_did.starts_with("did:webvh:")
        && !log_did.contains(|c: char| matches!(c, '#' | '?' | '/') || c.is_whitespace())
        && didwebvh_rs::url::WebVHURL::parse_did_url(log_did).is_ok();
    if !well_formed {
        return Err(AppError::Validation(format!(
            "this VTA holds no log of `{log_did}`: name it by its did:webvh DID, as the host \
             lists it"
        )));
    }
    let scid = vta_sdk::did_scid::scid_of(log_did);
    let held = crate::webvh_store::list_dids(webvh_ks).await?;
    match held
        .iter()
        .find(|r| vta_sdk::did_scid::scid_of(&r.did) == scid)
    {
        Some(r) => Err(AppError::Validation(format!(
            "`{log_did}` is held here as {}: name it so",
            r.did
        ))),
        None => Ok(()),
    }
}

/// Whether the log held here of `log_did` ends in its deactivation, published
/// or not. A log that does not read is an error.
async fn is_deactivated(webvh_ks: &KeyspaceHandle, log_did: &str) -> Result<bool, AppError> {
    let Some(log) = crate::webvh_store::get_did_log(webvh_ks, log_did).await? else {
        return Ok(false);
    };
    let Some(head) = log.lines().rfind(|l| !l.trim().is_empty()) else {
        return Ok(false);
    };
    let head: serde_json::Value = serde_json::from_str(head)?;
    Ok(head["parameters"]["deactivated"].as_bool() == Some(true))
}

/// Audit a correction before it is made: one that cannot be audited does not
/// happen.
async fn correct(
    stores: GuardStores<'_>,
    action: &str,
    did: &str,
    what: &str,
    by: &Correction<'_>,
) -> Result<(), AppError> {
    vta_audit::record_with_detail(
        stores.audit,
        action,
        by.actor,
        Some(did),
        "success",
        Some(by.channel),
        None,
        Some(&format!("{what}; reason={}", by.reason)),
    )
    .await?;
    tracing::warn!(
        security_alert = true,
        action,
        did,
        actor = by.actor,
        what,
        "the holder record of a DID was corrected by an operator"
    );
    Ok(())
}
