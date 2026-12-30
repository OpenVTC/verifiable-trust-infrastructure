//! `did:webs` DID records ([`vta_keyspaces::WEBS`]).
//!
//! One row per identifier this VTA holds: what it published (`keri.cesr`), the
//! controller state that continues the key event log, and the key records
//! that sign it. The row is backed up, so a restored VTA can rotate and update
//! the identifier (`docs/05-design-notes/did-webs-in-the-vta.md`, decision 6).
//!
//! The context purge reads only `contextId` and is built without the `webs`
//! feature, so a build that cannot create a `did:webs` still removes the
//! records of a deleted context.

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

const DID_PREFIX: &str = "did:";

// Read only by the `webs`-gated accessors; `purge_context` (built without the
// feature) scans by prefix.
#[cfg_attr(not(feature = "webs"), allow(dead_code))]
fn did_key(did: &str) -> String {
    format!("{DID_PREFIX}{did}")
}

/// A `did:webs` identifier this VTA holds.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebsDidRecord {
    /// The `did:webs:{host}:{path}:{aid}` identifier.
    pub did: String,
    /// The identifier's KERI AID, the DID's last segment.
    pub aid: String,
    /// The trust context the identifier and its keys belong to.
    pub context_id: String,
    /// The did-hosting server it is published on.
    pub server_id: String,
    /// The slot on that server: the DID's path, ending in the AID.
    pub mnemonic: String,
    /// The host domain the DID names, when the server serves several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// A label for operators.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// The published key event stream, `keri.cesr`.
    #[serde(with = "base64_bytes")]
    pub keri_cesr: Vec<u8>,
    /// Where the controller is in its key event log: the next event is signed
    /// from here.
    pub state: affinidi_keri::controller::ControllerState,
    /// The key record of the current signing key.
    pub signing_key_id: String,
    /// The key record of the committed successor, installed by the next
    /// rotation.
    pub next_key_id: String,
    /// The key record of the designated key agreement key (a key-role
    /// identity's `messaging` key).
    pub key_agreement_key_id: String,
    /// A key-role identity's `attestation` key record (VTI-KEY-072); `None`
    /// for an identity without key roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_key_id: Option<String>,
    /// A key-role identity's `operational` key record; `None` without key
    /// roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operational_key_id: Option<String>,
    /// The DID class it was created in (VTI-KEY-190 – 193), fixed for its
    /// life. `None` for a DID `vta/webs/dids/create/0.1` made, which states
    /// none and is never inferred one: the family reads that as "not a service
    /// DID".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_class: Option<WebsDidClass>,
    /// The DID template it was shaped from, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<WebsTemplateUse>,
    /// Whether its host serves it. `false` only for this VTA's own identity
    /// between setup, which mints it offline, and first boot, which registers
    /// it (`operations::did_webs::publish_own_identity`). A record written
    /// before this existed was published by its create.
    #[serde(default = "published_default")]
    pub published: bool,
    /// A rotation signed but not yet accepted by the host. While one is staged
    /// nothing else is written: every write publishes it again first, since
    /// the successor it installs has signed it and cannot sign another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged: Option<StagedRotation>,
    /// A role-key rotation signed and staged before it is published
    /// (VTI-VTA-009, VTI-KEY-125). The keys it replaces are held out of force
    /// from before the publish (`retire_pending` marks owned by its
    /// `preview_id`), so a failure at any later step leaves them refused; the
    /// next write, or for this VTA's own identity the next boot, commits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_roles: Option<StagedRoleRotation>,
    /// The last rotation committed to no next keys: the identifier is ended,
    /// and nothing more is signed as it.
    #[serde(default)]
    pub deactivated: bool,
    /// Whether the host confirmed removing the slot of a deactivated DID.
    #[serde(default)]
    pub slot_removed: bool,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339.
    pub updated_at: String,
}

/// A `did:webs` DID's class (VTI-KEY-190 – 193; `vta/webs/_shared/0.2`
/// `WebsDidClass`), as the record keeps it.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebsDidClass {
    /// One relationship, community or trust context (VTI-KEY-190).
    Relationship,
    /// A person's own identity (VTI-KEY-191).
    Persona,
    /// A node's or a service's durable identity (VTI-KEY-192).
    Service,
}

#[cfg(feature = "webs")]
impl WebsDidClass {
    /// The wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Relationship => "relationship",
            Self::Persona => "persona",
            Self::Service => "service",
        }
    }
}

/// The DID template a `did:webs` was shaped from: its name, the scope it
/// resolved in (`builtin`, `global`, or a context id) and its `kind`, the DID's
/// integration kind. Recorded, never published.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebsTemplateUse {
    pub name: String,
    pub scope: String,
    pub kind: String,
}

/// A signed rotation, staged before it is published.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedRotation {
    /// The whole stream with the rotation appended: what is published.
    #[serde(with = "base64_bytes")]
    pub keri_cesr: Vec<u8>,
    /// The controller state after the rotation.
    pub state: affinidi_keri::controller::ControllerState,
    /// The key record that becomes the signing key: the successor installed.
    pub signing_key_id: String,
    /// The key record of the new successor; `None` for a deactivation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_key_id: Option<String>,
    /// The key record the rotation retires.
    pub retired_key_id: String,
}

/// A signed role-key rotation (an interaction event designating new role
/// keys), staged before it is published: what its commit needs once the host
/// has it.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedRoleRotation {
    /// The owner of the `retire_pending` marks on [`Self::retired`]: a
    /// `dids::role_keys::WEBS_ROLE_ROTATION_PREFIX` id naming the identity
    /// and the event.
    pub preview_id: String,
    /// The whole stream with the event appended: what is published.
    #[serde(with = "base64_bytes")]
    pub keri_cesr: Vec<u8>,
    /// The controller state after the event.
    pub state: affinidi_keri::controller::ControllerState,
    /// The keys the event designates, not yet recorded.
    pub successors: Vec<StagedRoleKey>,
    /// The `attestation` and `operational` key records it replaces, held out
    /// of force until the commit revokes them.
    pub retired: Vec<String>,
}

/// One key a [`StagedRoleRotation`] designates.
#[cfg(feature = "webs")]
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StagedRoleKey {
    /// `attestation`, `operational` or `messaging`.
    pub role: String,
    /// Its key record id (`<did>#<CESR key>`).
    pub key_id: String,
    /// Its derivation path.
    pub derivation_path: String,
    /// Its key type.
    pub key_type: vta_sdk::keys::KeyType,
    /// Multibase.
    pub public_key: String,
    /// Its label.
    pub label: String,
    /// The seed generation it was derived under.
    pub seed_id: u32,
}

#[cfg(feature = "webs")]
mod base64_bytes {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// The document `record`'s own key event stream implies: no resolution, since
/// an answer from the network is one a host can shape.
#[cfg(feature = "webs")]
pub fn document_of(record: &WebsDidRecord) -> Result<serde_json::Value, AppError> {
    let did = &record.did;
    let parsed = affinidi_did_webs::DidWebs::parse(did)
        .map_err(|e| AppError::Internal(format!("{did} is not a did:webs: {e}")))?;
    let document = affinidi_did_webs::resolve_from_artifacts(&parsed, &record.keri_cesr, None)
        .map_err(|e| AppError::Internal(format!("read the document of {did}: {e}")))?;
    serde_json::to_value(&document)
        .map_err(|e| AppError::Internal(format!("encode the document of {did}: {e}")))
}

/// What the raw row of a record states of its DID ([`vta_support::ties`]).
/// Where its document cannot be read, it could state anything.
#[cfg(feature = "webs")]
fn tie_of(did: String, context: String, raw: &[u8]) -> vta_support::ties::Tie {
    let mut stated = vta_support::ties::Stated::default();
    match serde_json::from_slice::<WebsDidRecord>(raw)
        .map_err(AppError::from)
        .and_then(|record| document_of(&record))
    {
        Ok(document) => stated.add_document(&document),
        Err(_) => stated.unreadable = true,
    }
    vta_support::ties::Tie {
        did,
        context: Some(context),
        stated,
    }
}

#[cfg(not(feature = "webs"))]
fn tie_of(did: String, context: String, _raw: &[u8]) -> vta_support::ties::Tie {
    vta_support::ties::Tie {
        did,
        context: Some(context),
        stated: vta_support::ties::Stated {
            unreadable: true,
            ..Default::default()
        },
    }
}

/// Store `record`, replacing any row for its DID. What the DID now states, and
/// what the row replaced said, is kept first: a record holds its present
/// document alone.
#[cfg(feature = "webs")]
pub async fn put(ks: &KeyspaceHandle, record: &WebsDidRecord) -> Result<(), AppError> {
    keep_ties(ks, &record.did).await?;
    let raw = serde_json::to_vec(record)?;
    let now = tie_of(record.did.clone(), record.context_id.clone(), &raw);
    vta_support::ties::keep(ks, &now).await?;
    ks.insert(did_key(&record.did), record).await
}

/// Keep what the row of `did` states, if it has one.
#[cfg(feature = "webs")]
async fn keep_ties(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    let Some(raw) = ks.get_raw(did_key(did)).await? else {
        return Ok(());
    };
    let record: WebsDidRecord = serde_json::from_slice(&raw)?;
    vta_support::ties::keep(ks, &tie_of(record.did, record.context_id, &raw)).await
}

/// Keep what every record states now, for those stored by a version that did
/// not. Run at start; run again, it changes nothing.
#[cfg(feature = "webs")]
pub async fn keep_all_ties(ks: &KeyspaceHandle) -> Result<(), AppError> {
    for record in list(ks).await? {
        keep_ties(ks, &record.did).await?;
    }
    Ok(())
}

/// The record for `did`, if this VTA holds it.
#[cfg(feature = "webs")]
pub async fn get(ks: &KeyspaceHandle, did: &str) -> Result<Option<WebsDidRecord>, AppError> {
    ks.get(did_key(did)).await
}

/// Every record, in key order.
#[cfg(feature = "webs")]
pub async fn list(ks: &KeyspaceHandle) -> Result<Vec<WebsDidRecord>, AppError> {
    ks.prefix_iter_raw(DID_PREFIX)
        .await?
        .into_iter()
        .map(|(_, value)| serde_json::from_slice(&value).map_err(AppError::from))
        .collect()
}

/// The records of `context_id`.
#[cfg(feature = "webs")]
pub async fn list_by_context(
    ks: &KeyspaceHandle,
    context_id: &str,
) -> Result<Vec<WebsDidRecord>, AppError> {
    Ok(list(ks)
        .await?
        .into_iter()
        .filter(|r| r.context_id == context_id)
        .collect())
}

/// Remove the record for `did`.
#[cfg(feature = "webs")]
pub async fn delete(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    keep_ties(ks, did).await?;
    ks.remove(did_key(did)).await
}

/// Every did:webs slot this VTA holds, as the webvh records reconcile and
/// retire-orphan compare a host's listing against: the DID, its server, its
/// slot and its context. Reads only those members, so it runs in a build
/// without the `webs` feature — a slot must never look orphaned because the
/// build cannot read the record that holds it.
pub async fn held_slots(
    ks: &KeyspaceHandle,
) -> Result<Vec<vta_sdk::webvh::WebvhDidRecord>, AppError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Slot {
        did: String,
        server_id: String,
        mnemonic: String,
        context_id: String,
    }
    let now = crate::clock::now();
    ks.prefix_iter_raw(DID_PREFIX)
        .await?
        .into_iter()
        .map(|(key, value)| {
            let s: Slot = serde_json::from_slice(&value).map_err(|e| {
                AppError::Internal(format!(
                    "a did:webs record under {} is unreadable: {e}",
                    String::from_utf8_lossy(&key)
                ))
            })?;
            Ok(vta_sdk::webvh::WebvhDidRecord {
                did: s.did,
                server_id: s.server_id,
                mnemonic: s.mnemonic,
                scid: String::new(),
                context_id: s.context_id,
                portable: false,
                log_entry_count: 0,
                pre_rotation_count: 0,
                next_fragment_id: 0,
                created_at: now,
                updated_at: now,
            })
        })
        .collect()
}

/// Remove every record of `context_id`, returning how many went. What each DID
/// stated stays ([`vta_support::ties`]).
///
/// Reads only `contextId`, so it runs in a build without the `webs` feature.
/// A row it cannot read is left in place and reported, never guessed at.
pub async fn purge_context(ks: &KeyspaceHandle, context_id: &str) -> Result<usize, AppError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Scoped {
        #[serde(default)]
        did: String,
        context_id: String,
    }
    let mut removed = 0;
    for (key, value) in ks.prefix_iter_raw(DID_PREFIX).await? {
        let scoped: Scoped = serde_json::from_slice(&value).map_err(|e| {
            AppError::Internal(format!(
                "a did:webs record under {} is unreadable: {e}",
                String::from_utf8_lossy(&key)
            ))
        })?;
        if scoped.context_id == context_id {
            vta_support::ties::keep(ks, &tie_of(scoped.did, scoped.context_id, &value)).await?;
            ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(feature = "webs")]
fn published_default() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn keyspace() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::WEBS).unwrap();
        (dir, ks)
    }

    /// Reconcile and retire-orphan compare a host's listing against these: a
    /// did:webs slot left out read as host-only, and could be retired.
    #[tokio::test]
    async fn every_did_webs_slot_is_held_for_reconcile() {
        let (_dir, ks) = keyspace().await;
        ks.insert(
            did_key("did:webs:h.example:people:E1"),
            &serde_json::json!({ "did": "did:webs:h.example:people:E1", "contextId": "acme",
                                 "serverId": "host-1", "mnemonic": "people/E1" }),
        )
        .await
        .unwrap();
        let held = held_slots(&ks).await.unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].server_id, "host-1");
        assert_eq!(held[0].mnemonic, "people/E1");
        assert_eq!(held[0].context_id, "acme");
    }

    #[tokio::test]
    async fn a_context_purge_takes_only_that_contexts_records() {
        let (_dir, ks) = keyspace().await;
        for (did, ctx) in [("did:webs:a:E1", "acme"), ("did:webs:a:E2", "other")] {
            ks.insert(
                did_key(did),
                &serde_json::json!({ "did": did, "contextId": ctx }),
            )
            .await
            .unwrap();
        }
        assert_eq!(purge_context(&ks, "acme").await.unwrap(), 1);
        assert!(
            ks.get_raw(did_key("did:webs:a:E1"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            ks.get_raw(did_key("did:webs:a:E2"))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn an_unreadable_row_fails_the_purge_rather_than_surviving_it_silently() {
        let (_dir, ks) = keyspace().await;
        ks.insert_raw(did_key("did:webs:a:E1"), b"not json".to_vec())
            .await
            .unwrap();
        assert!(purge_context(&ks, "acme").await.is_err());
    }
}
