use vta_sdk::webvh::{WebvhDidRecord, WebvhServerRecord};

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

fn server_key(id: &str) -> String {
    format!("server:{id}")
}

fn did_key(did: &str) -> String {
    format!("did:{did}")
}

fn log_key(did: &str) -> String {
    format!("log:{did}")
}

/// The version id last **confirmed published** to the hosting server for this
/// DID. Kept in a service-private key rather than on the record so it never
/// leaks to `list` responses or backups, and so adding it needs no change to
/// the published `WebvhDidRecord` type.
///
/// Its job is recovery: a webvh update commits local state (counter, keys, log)
/// before it can confirm the host received it, so a failed publish leaves the
/// local head ahead of the host. Comparing the local head against this marker
/// tells the next update to *re-publish* the pending log rather than build a
/// new version on top of a divergence — which is what lets a failed attempt
/// self-heal instead of wedging the DID.
fn published_key(did: &str) -> String {
    format!("published:{did}")
}

/// The `did:scid:vh:1` identity of a log, keyed by the bare did:scid DID.
///
/// Kept beside the record rather than on it: the published `WebvhDidRecord`
/// is the wire record of `list`/`get`, whose schema refuses unknown members, and
/// its `did` stays the log's did:webvh DID, the handle every webvh/dids task
/// takes. The prefix is not `did:`, which [`list_dids`] scans.
fn scid_key(scid_did: &str) -> String {
    format!("scid:{scid_did}")
}

/// What the VTA knows about the did:scid identity of one of its logs.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ScidIdentity {
    /// The bare `did:scid:vh:1:<scid>` DID.
    pub scid_did: String,
    /// The did:webvh DID of the log that verifies it.
    pub webvh_did: String,
    /// Whether the DID is presented as the did:scid (VTI-KEY-165) rather than
    /// only listing it as an alias (VTI-KEY-166).
    pub presented: bool,
    /// Whether the log lists the did:scid DID URL in `alsoKnownAs`, linking the
    /// two forms as one subject (VTI-KEY-164).
    pub alias_listed: bool,
}

impl ScidIdentity {
    /// The identity of `webvh_did`'s log in did:scid form, or `None` for a DID
    /// that is not a did:webvh.
    pub fn of(webvh_did: &str, presented: bool, alias_listed: bool) -> Option<Self> {
        let (scid_did, _) = vta_sdk::did_scid::scid_forms(webvh_did)?;
        Some(Self {
            scid_did,
            webvh_did: webvh_did.to_string(),
            presented,
            alias_listed,
        })
    }

    /// The `did:scid:vh:1:<scid>?src=…` DID URL of the log's location.
    pub fn did_url(&self) -> String {
        vta_sdk::did_scid::scid_forms(&self.webvh_did)
            .map(|(_, url)| url)
            .unwrap_or_else(|| self.scid_did.clone())
    }

    /// The identity the DID is given out as: the did:scid DID when presented
    /// as one, and otherwise the did:webvh DID.
    pub fn identity(&self) -> &str {
        if self.presented {
            &self.scid_did
        } else {
            &self.webvh_did
        }
    }
}

pub async fn store_scid_identity(
    ks: &KeyspaceHandle,
    identity: &ScidIdentity,
) -> Result<(), AppError> {
    ks.insert(scid_key(&identity.scid_did), identity).await
}

/// The did:scid identity of a log, by its did:scid DID (with or without
/// `src`) or its did:webvh DID.
pub async fn get_scid_identity(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<ScidIdentity>, AppError> {
    let scid_did = if vta_sdk::did_scid::is_scid(did) {
        vta_sdk::did_scid::identity(did)
    } else if let Some((bare, _)) = vta_sdk::did_scid::scid_forms(did) {
        bare
    } else {
        return Ok(None);
    };
    let found: Option<ScidIdentity> = ks.get(scid_key(&scid_did)).await?;
    // A did:webvh only finds the identity of its own log: the same SCID under
    // another host is another log.
    Ok(found.filter(|f| vta_sdk::did_scid::is_scid(did) || f.webvh_did == did))
}

pub async fn delete_scid_identity(ks: &KeyspaceHandle, scid_did: &str) -> Result<(), AppError> {
    ks.remove(scid_key(&vta_sdk::did_scid::identity(scid_did)))
        .await
}

/// Every did:scid identity this VTA holds, for seeding the resolver's did:scid
/// sources at boot so a bare did:scid DID resolves after a restart.
pub async fn list_scid_identities(ks: &KeyspaceHandle) -> Result<Vec<ScidIdentity>, AppError> {
    let raw = ks.prefix_iter_raw("scid:").await?;
    let mut out = Vec::with_capacity(raw.len());
    for (_key, value) in raw {
        out.push(serde_json::from_slice(&value)?);
    }
    Ok(out)
}

/// The did:webvh DID of the log a `webvh/dids` request names: a did:webvh DID
/// is its own, and a did:scid DID (with or without `src`) is the log of the
/// identity recorded for it. `None` for a did:scid this VTA holds no log for.
pub async fn log_did_for(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    if !vta_sdk::did_scid::is_scid(did) {
        return Ok(Some(did.to_string()));
    }
    Ok(get_scid_identity(ks, did).await?.map(|i| i.webvh_did))
}

pub async fn get_server(
    ks: &KeyspaceHandle,
    id: &str,
) -> Result<Option<WebvhServerRecord>, AppError> {
    ks.get(server_key(id)).await
}

pub async fn store_server(ks: &KeyspaceHandle, record: &WebvhServerRecord) -> Result<(), AppError> {
    ks.insert(server_key(&record.id), record).await
}

/// Delete a webvh server record.
pub async fn delete_server(ks: &KeyspaceHandle, id: &str) -> Result<(), AppError> {
    ks.remove(server_key(id)).await
}

pub async fn list_servers(ks: &KeyspaceHandle) -> Result<Vec<WebvhServerRecord>, AppError> {
    let raw = ks.prefix_iter_raw("server:").await?;
    let mut servers = Vec::with_capacity(raw.len());
    for (_key, value) in raw {
        let record: WebvhServerRecord = serde_json::from_slice(&value)?;
        servers.push(record);
    }
    Ok(servers)
}

pub async fn get_did(ks: &KeyspaceHandle, did: &str) -> Result<Option<WebvhDidRecord>, AppError> {
    ks.get(did_key(did)).await
}

pub async fn store_did(ks: &KeyspaceHandle, record: &WebvhDidRecord) -> Result<(), AppError> {
    ks.insert(did_key(&record.did), record).await
}

pub async fn delete_did(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    ks.remove(did_key(did)).await
}

pub async fn list_dids(ks: &KeyspaceHandle) -> Result<Vec<WebvhDidRecord>, AppError> {
    let raw = ks.prefix_iter_raw("did:").await?;
    let mut dids = Vec::with_capacity(raw.len());
    for (_key, value) in raw {
        let record: WebvhDidRecord = serde_json::from_slice(&value)?;
        dids.push(record);
    }
    Ok(dids)
}

pub async fn get_did_log(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    let bytes = ks.get_raw(log_key(did)).await?;
    Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

pub async fn store_did_log(
    ks: &KeyspaceHandle,
    did: &str,
    log_content: &str,
) -> Result<(), AppError> {
    ks.insert_raw(log_key(did), log_content.as_bytes().to_vec())
        .await
}

/// Read the version id last confirmed published to the host (see
/// [`published_key`]). `None` means never confirmed — treat the local head as
/// unpublished and re-publish before building on it.
pub async fn get_published_version(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Option<String>, AppError> {
    let bytes = ks.get_raw(published_key(did)).await?;
    Ok(bytes.map(|b| String::from_utf8_lossy(&b).into_owned()))
}

/// Record that `version_id` is now confirmed present on the host. Called only
/// after a publish returns success.
pub async fn set_published_version(
    ks: &KeyspaceHandle,
    did: &str,
    version_id: &str,
) -> Result<(), AppError> {
    ks.insert_raw(published_key(did), version_id.as_bytes().to_vec())
        .await
}

fn own_raised_key(did: &str) -> String {
    format!("own_raised:{did}")
}

/// Record that `did`, the log DID of this VTA's own identity, is being or was
/// raised to key roles (`vta/dids/upgrade`, VTI-KEY-147), naming the plan
/// that raises it. Written before the raise is published and never removed:
/// from then on the VTA reads its own document strictly — at boot and
/// wherever it finds its own keys — and never falls back to the level-1
/// convention (`#key-0`, `#key-1`), which after a raise names retired keys.
/// A raise that was withdrawn leaves it: a level-1 document still reads.
pub async fn mark_own_raised(
    ks: &KeyspaceHandle,
    did: &str,
    preview_id: &str,
) -> Result<(), AppError> {
    ks.insert_raw(own_raised_key(did), preview_id.as_bytes().to_vec())
        .await
}

/// Whether [`mark_own_raised`] recorded a raise of `did`.
pub async fn own_raised(ks: &KeyspaceHandle, did: &str) -> Result<bool, AppError> {
    Ok(ks.get_raw(own_raised_key(did)).await?.is_some())
}

/// The plan [`mark_own_raised`] last recorded as raising `did`, if any.
pub async fn own_raise_plan(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    Ok(ks
        .get_raw(own_raised_key(did))
        .await?
        .map(|raw| String::from_utf8_lossy(&raw).into_owned()))
}

fn secrets_exported_key(did: &str) -> String {
    format!("secrets_exported:{did}")
}

/// Record that the private keys of `did` were released to a party outside
/// this VTA — a `vta/contexts/secrets` fetch, a sealed export or a
/// reprovision — naming the channel of the first release. Written before the
/// keys leave and never removed: the holder may keep them for the life of
/// the identity, so from then on a change that removes or replaces one of
/// them strands a holder (VTI-KEY-227, VTI-KEY-233). Only the first release
/// is kept; a later one changes nothing.
pub async fn mark_secrets_exported(
    ks: &KeyspaceHandle,
    did: &str,
    channel: &str,
) -> Result<(), AppError> {
    let key = secrets_exported_key(did);
    if ks.get_raw(key.clone()).await?.is_some() {
        return Ok(());
    }
    ks.insert_raw(key, channel.as_bytes().to_vec()).await
}

fn secrets_holder_prefix(did: &str) -> String {
    format!("secrets_holder:{did}\0")
}

fn secrets_holder_key(did: &str, entry: &str) -> String {
    format!("{}{entry}", secrets_holder_prefix(did))
}

/// One holder of record (VTI-KEY-227) of a DID's keys, recorded **by the
/// access control entry** through which it took delivery under
/// `context-secrets-release` (VTI-CTX-035): the entry's `entryId`, and its
/// subject when it did. One row per (DID, entry), added beside any other
/// holder and never in place of one, and removed only with that entry or its
/// capability (VTI-CTX-032).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct SecretsHolder {
    /// The releasing entry's `entryId`.
    pub entry: String,
    /// The entry's subject when it took delivery.
    pub subject: String,
}

impl SecretsHolder {
    /// The holder `entry` (its `entryId`) with `subject`.
    pub fn new(entry: impl Into<String>, subject: impl Into<String>) -> Self {
        Self {
            entry: entry.into(),
            subject: subject.into(),
        }
    }
}

/// Record `holder` as a holder of record of `did`, beside any others.
/// Written before the keys leave (VTI-CTX-035): a failed write refuses the
/// release. Writing it again for the same entry changes nothing.
pub async fn mark_secrets_holder(
    ks: &KeyspaceHandle,
    did: &str,
    holder: &SecretsHolder,
) -> Result<(), AppError> {
    ks.insert(secrets_holder_key(did, &holder.entry), holder)
        .await
}

/// Every holder of record of `did` that a release under
/// `context-secrets-release` recorded, in entry order. An unreadable row is an
/// error, never "no holder".
pub async fn secrets_holders(
    ks: &KeyspaceHandle,
    did: &str,
) -> Result<Vec<SecretsHolder>, AppError> {
    let mut out = Vec::new();
    for (_, raw) in ks.prefix_iter_raw(secrets_holder_prefix(did)).await? {
        out.push(serde_json::from_slice(&raw)?);
    }
    Ok(out)
}

/// Whether `entry` is recorded as a holder of record of `did`.
pub async fn is_secrets_holder(
    ks: &KeyspaceHandle,
    did: &str,
    entry: &str,
) -> Result<bool, AppError> {
    Ok(ks.get_raw(secrets_holder_key(did, entry)).await?.is_some())
}

/// Remove every holder-of-record row `entry` holds, whatever the DID: called
/// when the entry, or its `context-secrets-release`, is removed (VTI-CTX-032).
/// Only these rows go; a marker any other delivery wrote stays. Returns the
/// DIDs the entry had been a holder of.
pub async fn remove_secrets_holder_entry(
    ks: &KeyspaceHandle,
    entry: &str,
) -> Result<Vec<String>, AppError> {
    let mut dids = Vec::new();
    let mut batch = vti_common::store::Batch::new();
    for (key, raw) in ks.prefix_iter_raw("secrets_holder:").await? {
        // Unreadable: it may be this entry's; matched by the key's tail.
        let tail = key
            .rsplit(|b| *b == 0)
            .next()
            .map(|t| String::from_utf8_lossy(t).into_owned());
        let held: Option<SecretsHolder> = serde_json::from_slice(&raw).ok();
        let is_this = held.as_ref().map(|h| h.entry == entry).unwrap_or(false)
            || tail.as_deref() == Some(entry);
        if !is_this {
            continue;
        }
        let did = String::from_utf8_lossy(&key["secrets_holder:".len()..])
            .split('\0')
            .next()
            .unwrap_or_default()
            .to_string();
        dids.push(did);
        batch.remove(key);
    }
    if !dids.is_empty() {
        ks.apply_batch(batch).await?;
    }
    Ok(dids)
}

/// The channel of the first release [`mark_secrets_exported`] recorded for
/// `did`, if any.
pub async fn secrets_exported(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    Ok(ks
        .get_raw(secrets_exported_key(did))
        .await?
        .map(|raw| String::from_utf8_lossy(&raw).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig as VtiStoreConfig;
    use vti_common::store::Store;

    async fn setup_ks() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&VtiStoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::WEBVH).unwrap();
        (dir, ks)
    }

    /// A did:scid identity is found by its bare DID, by a DID URL with `src`,
    /// and by its own log's did:webvh DID — never by another log's.
    #[tokio::test]
    async fn scid_identity_round_trips_by_either_form() {
        let (_dir, ks) = setup_ks().await;
        let webvh = "did:webvh:QmScid:host.example:alice";
        let identity = ScidIdentity::of(webvh, true, true).unwrap();
        assert_eq!(identity.scid_did, "did:scid:vh:1:QmScid");
        assert_eq!(
            identity.did_url(),
            "did:scid:vh:1:QmScid?src=host.example/alice"
        );
        assert_eq!(identity.identity(), "did:scid:vh:1:QmScid");
        store_scid_identity(&ks, &identity).await.unwrap();

        for did in [
            "did:scid:vh:1:QmScid",
            "did:scid:vh:1:QmScid?src=elsewhere.example",
            webvh,
        ] {
            assert_eq!(
                get_scid_identity(&ks, did).await.unwrap(),
                Some(identity.clone()),
                "{did}"
            );
        }
        assert_eq!(
            get_scid_identity(&ks, "did:webvh:QmScid:other.example")
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            log_did_for(&ks, "did:scid:vh:1:QmScid")
                .await
                .unwrap()
                .as_deref(),
            Some(webvh)
        );
        assert_eq!(
            log_did_for(&ks, webvh).await.unwrap().as_deref(),
            Some(webvh)
        );
        assert_eq!(
            log_did_for(&ks, "did:scid:vh:1:QmNone").await.unwrap(),
            None
        );
        // Not a did: key, so a DID listing never sees it.
        assert!(list_dids(&ks).await.unwrap().is_empty());
        assert_eq!(
            list_scid_identities(&ks).await.unwrap(),
            vec![identity.clone()]
        );

        delete_scid_identity(&ks, "did:scid:vh:1:QmScid?src=x")
            .await
            .unwrap();
        assert_eq!(get_scid_identity(&ks, webvh).await.unwrap(), None);
    }

    /// The reconcile marker: absent until a publish is confirmed, then it
    /// round-trips and overwrites. The update path compares it against the
    /// local head to decide whether to re-publish before building anew.
    #[tokio::test]
    async fn secrets_exported_marker_keeps_the_first_release() {
        let (_dir, ks) = setup_ks().await;
        let did = "did:webvh:abc:host.example:mediator";
        assert_eq!(secrets_exported(&ks, did).await.unwrap(), None);
        mark_secrets_exported(&ks, did, "trust-task").await.unwrap();
        mark_secrets_exported(&ks, did, "offline").await.unwrap();
        assert_eq!(
            secrets_exported(&ks, did).await.unwrap().as_deref(),
            Some("trust-task")
        );
        // Not a `did:` row, so `list_dids` never reads it.
        assert!(list_dids(&ks).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn published_version_marker_round_trips() {
        let (_dir, ks) = setup_ks().await;
        let did = "did:webvh:abc:host.example:alice";

        // Absent by default — the update path reads this as "unconfirmed" and
        // re-publishes, which is the safe assumption for a DID that has never
        // confirmed a publish (including one whose create-time publish failed).
        assert_eq!(get_published_version(&ks, did).await.unwrap(), None);

        set_published_version(&ks, did, "3-QmHead").await.unwrap();
        assert_eq!(
            get_published_version(&ks, did).await.unwrap().as_deref(),
            Some("3-QmHead")
        );

        // Overwrites, so a later confirmed version replaces the earlier one.
        set_published_version(&ks, did, "4-QmNext").await.unwrap();
        assert_eq!(
            get_published_version(&ks, did).await.unwrap().as_deref(),
            Some("4-QmNext")
        );

        // Its own key prefix — it must not collide with the log or record.
        assert_eq!(get_did_log(&ks, did).await.unwrap(), None);
    }

    fn sample_server(id: &str) -> WebvhServerRecord {
        let now = affinidi_time::now();
        WebvhServerRecord {
            id: id.into(),
            did: format!("did:web:{id}.example"),
            label: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn delete_server_removes_the_record() {
        let (_dir, ks) = setup_ks().await;
        store_server(&ks, &sample_server("prod")).await.unwrap();
        assert_eq!(list_servers(&ks).await.unwrap().len(), 1);
        delete_server(&ks, "prod").await.unwrap();
        assert!(get_server(&ks, "prod").await.unwrap().is_none());
        assert!(list_servers(&ks).await.unwrap().is_empty());
    }
}
