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

use std::collections::BTreeSet;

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
const WRITE_ATTEMPTS: usize = 8;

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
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
    /// in epoch seconds: the `provisioned:` marker and audited exports up to
    /// it no longer count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleared_at: Option<u64>,
}

impl Row {
    /// Whether the `provisioned:` marker still says the keys are held: until
    /// an operator clears it, and again once a credential took them since.
    pub fn counts_provisioned(&self) -> bool {
        self.cleared_at.is_none() || !self.taken.is_empty()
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
    for _ in 0..WRITE_ATTEMPTS {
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
    did: &str,
    credential: Option<&str>,
    kind: Option<&str>,
    through: &str,
) -> Result<(), AppError> {
    let log_did = log_did(webvh_ks, did).await?;
    let now = crate::clock::now_secs_u64();
    edit(webvh_ks, &log_did, |row| {
        match row
            .taken
            .iter_mut()
            .find(|t| t.credential.as_deref() == credential)
        {
            Some(t) => {
                t.last_at = now;
                t.through = through.to_string();
                if kind.is_some() {
                    t.kind = kind.map(str::to_owned);
                }
            }
            None => row.taken.push(Taken {
                credential: credential.map(str::to_owned),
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

/// The log DID `did` names, or `did` itself where this VTA holds no log.
async fn log_did(webvh_ks: &KeyspaceHandle, did: &str) -> Result<String, AppError> {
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
    read_with(stores, did, &exports, &entries).await
}

async fn read_with(
    stores: GuardStores<'_>,
    did: &str,
    exports: &Exports,
    entries: &[SecretsHolder],
) -> Result<HolderRecord, AppError> {
    let log_did = log_did(stores.webvh_ks, did).await?;
    let forms = [did, log_did.as_str()];
    let row = row(stores.webvh_ks, &log_did).await?;
    let mut evidence = Vec::new();
    if let Some(mediator) = stores.mediator_did
        && forms.iter().any(|f| same_identity(f, mediator))
    {
        evidence.push(Evidence::Transport);
    }
    if row.counts_provisioned() {
        for f in forms {
            if crate::operations::collection::is_provisioned(stores.collection_ks, f).await? {
                evidence.push(Evidence::Provisioned);
                break;
            }
        }
    }
    for f in forms {
        if let Some(channel) = crate::webvh_store::secrets_exported(stores.webvh_ks, f).await? {
            evidence.push(Evidence::SecretsExported(channel));
            break;
        }
    }
    if exports.any(&forms, row.cleared_at) {
        evidence.push(Evidence::AuditedExport);
    }
    Ok(HolderRecord {
        entries: entries
            .iter()
            .filter(|h| forms.iter().any(|f| same_identity(f, &h.did)))
            .cloned()
            .collect(),
        did: log_did,
        row,
        evidence,
    })
}

/// The holder record of every DID that is held outside this VTA, or owned by
/// another party, in DID order.
pub async fn list(stores: GuardStores<'_>) -> Result<Vec<HolderRecord>, AppError> {
    let exports = Exports::load(stores.audit_ks).await?;
    let entries = vti_common::acl::list_secrets_holders(stores.acl_ks).await?;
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
    dids.extend(exports.0.iter().map(|(did, _)| did.clone()));
    dids.extend(stores.mediator_did.map(str::to_owned));

    let mut out: Vec<HolderRecord> = Vec::new();
    for did in dids {
        let record = read_with(stores, &did, &exports, &entries).await?;
        if (record.is_held() || record.row.owner.other().is_some())
            && !out.iter().any(|r| r.did == record.did)
        {
            out.push(record);
        }
    }
    Ok(out)
}

/// The audited exports of DIDs' keys: `(DID, epoch seconds)`. The evidence of
/// releases made before the markers existed.
pub(crate) struct Exports(Vec<(String, u64)>);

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
                    let did = r.resource.as_deref()?.split_once('#')?.0.to_string();
                    Some((did, r.timestamp))
                })
                .collect(),
        ))
    }

    /// Whether one of `forms`' keys was exported, after `cleared_at` where the
    /// operator cleared it.
    pub(crate) fn any(&self, forms: &[&str], cleared_at: Option<u64>) -> bool {
        self.0.iter().any(|(did, at)| {
            cleared_at.is_none_or(|c| *at > c) && forms.iter().any(|f| same_identity(f, did))
        })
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
/// their entry's capability. Nor is this VTA's own mediator. The next release
/// records its holder again.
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
        let mut batch = Batch::new();
        match credential {
            Some(c) => row.taken.retain(|t| t.credential.as_deref() != Some(c)),
            None => {
                row.taken.clear();
                row.cleared_at = Some(now);
                crate::webvh_store::clear_exported_in_batch(&mut batch, &record.did);
                if did != record.did {
                    crate::webvh_store::clear_exported_in_batch(&mut batch, did);
                }
            }
        }
        Some(batch)
    })
    .await?;
    read(stores, did).await
}

/// Hand `did`'s key changes over to `owner`, or back to this VTA. The caller
/// has checked that no change to it is being applied, and that it is not this
/// VTA's own identity.
pub async fn set_owner(
    stores: GuardStores<'_>,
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
    if crate::webvh_store::get_did(stores.webvh_ks, &log_did)
        .await?
        .is_none()
    {
        return Err(AppError::NotFound(format!(
            "{did} is not a did:webvh identity held here"
        )));
    }
    let from = row(stores.webvh_ks, &log_did).await?.owner;
    if from != owner {
        let what = format!("from={from}; to={owner}");
        correct(stores, OWNER_ACTION, &log_did, &what, &by).await?;
        edit(stores.webvh_ks, &log_did, |row| {
            row.owner = owner.clone();
            Some(Batch::new())
        })
        .await?;
    }
    read(stores, did).await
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
