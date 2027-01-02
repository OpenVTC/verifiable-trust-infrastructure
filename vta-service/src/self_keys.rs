//! This VTA's own keys, found by role in its own DID document.
//!
//! The VTA signs, authenticates, decrypts and asserts sealed transfers with keys
//! its own DID document lists. Each has two names: the **verification method**
//! the document gives it, which a proof or a `kid` names and a peer resolves,
//! and the **key record** it is stored under. Both used to be assumed —
//! `{did}#key-0`, `#key-1`, `#sealed-transfer-0` — which is the shape one
//! minting path gives a `did:webvh` and nothing more general. They are read from
//! the document instead ([`vta_sdk::node_keys`]), so a VTA whose identity names
//! its keys otherwise signs and decrypts under the ids it publishes.
//!
//! The document is the VTA's own, read from its own store — its `did:webvh` log,
//! or the key event stream of a `did:webs` it holds — never resolved: an answer
//! that depends on the network is one a host can shape. A VTA whose document is
//! not held locally falls back to the `did:webvh` convention, which is what every
//! VTA minted by this workspace's webvh path publishes.
//!
//! - **The record** is the document's method id under the DID the records are
//!   named for: the VTA DID, or for a `did:scid` VTA the `did:webvh` log that
//!   verifies it (VTI-KEY-161).
//! - **The method** is the same fragment under the VTA DID as configured.
//! - **A `did:key` VTA** keeps its records under `#key-0` (signing only; its
//!   X25519 key is converted from the Ed25519 one at runtime), and its one
//!   method is `did:key:<id>#<id>`.

use vta_sdk::node_keys::{self, NodeKeyIds};

use crate::store::KeyspaceHandle;

/// One of the VTA's keys: where it is stored, and the method its document gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfKey {
    /// The key record's id (`keys` keyspace, through `store_key`).
    pub record_id: String,
    /// The verification method a proof or `kid` names.
    pub vm_id: String,
}

impl SelfKey {
    /// The key stored as `record_id` (an id the document of the DID the
    /// records are minted for gives it), named under `vta_did` as a proof or
    /// `kid` names it.
    pub fn named(vta_did: &str, record_id: &str) -> Self {
        Self {
            vm_id: match node_keys::fragment(record_id) {
                Some(fragment) => format!("{vta_did}#{fragment}"),
                None => record_id.to_string(),
            },
            record_id: record_id.to_string(),
        }
    }

    /// The method's fragment, without `#`.
    pub fn fragment(&self) -> &str {
        node_keys::fragment(&self.vm_id).unwrap_or_default()
    }
}

/// The VTA's keys by role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfKeys {
    /// Signs attestation artefacts: credentials and other assertions
    /// (`assertionMethod`; the `attestation` key of a key-role identity).
    pub signing: SelfKey,
    /// Authenticates this VTA: its Trust Task requests and responses
    /// (`proofPurpose: authentication`) and its DIDComm sender (the
    /// `operational` key of a key-role identity, VTI-KEY-072). The same key as
    /// [`Self::signing`] for an identity without key roles, such as a webvh
    /// VTA's `#key-0`.
    pub authentication: SelfKey,
    /// Key agreement; `None` for a `did:key` VTA, whose X25519 key is converted
    /// from its signing key rather than stored.
    pub key_agreement: Option<SelfKey>,
    /// Signs sealed-transfer producer assertions, if the identity has one: a
    /// key-role identity's `operational` key, the same as
    /// [`Self::authentication`] — the assertion is operational material
    /// (VTI-KEY-082), never signed with an `attestation` key (VTI-VTA-009).
    pub sealed_transfer: Option<SelfKey>,
    /// Every key a key-role identity binds to `attestation`, in document
    /// order, the ML-DSA-44 sibling included (VTI-KEY-080, VTI-KEY-103).
    /// These sign the identity's attestation artefacts and nothing else
    /// (VTI-VTA-009). Empty for an identity without key roles.
    pub attestation: Vec<SelfKey>,
}

impl SelfKeys {
    /// The keys `ids` (from the document of `key_record_did`) give a VTA
    /// configured as `vta_did`.
    pub fn from_ids(vta_did: &str, key_record_did: &str, ids: &NodeKeyIds) -> Self {
        let key = |record_id: &str| SelfKey::named(vta_did, record_id);
        let _ = key_record_did;
        Self {
            signing: key(&ids.signing),
            authentication: key(&ids.authentication),
            key_agreement: ids.key_agreement.as_deref().map(key),
            sealed_transfer: ids.sealed_transfer.as_deref().map(key),
            attestation: ids.attestation.iter().map(|id| key(id)).collect(),
        }
    }

    /// Whether `record_id` is one of this identity's `attestation` keys.
    pub fn is_attestation(&self, record_id: &str) -> bool {
        self.attestation.iter().any(|k| k.record_id == record_id)
    }

    /// Keys that name no record: what a VTA whose own key-role document gives
    /// no usable key serves with. Every id is the DID with an empty fragment,
    /// which no minting path gives a key, so every signer, decrypter and
    /// sealed-transfer assertion fails closed with "not found" instead of
    /// falling back to a key the document does not list.
    pub fn unusable(vta_did: &str, key_record_did: &str) -> Self {
        let none = SelfKey {
            record_id: format!("{key_record_did}#"),
            vm_id: format!("{vta_did}#"),
        };
        Self {
            signing: none.clone(),
            authentication: none,
            key_agreement: None,
            sealed_transfer: None,
            attestation: Vec::new(),
        }
    }

    /// A `did:key` VTA's keys.
    pub fn did_key(vta_did: &str) -> Self {
        let id = vta_did.strip_prefix("did:key:").unwrap_or(vta_did);
        let signing = SelfKey {
            record_id: format!("{vta_did}#key-0"),
            vm_id: format!("{vta_did}#{id}"),
        };
        Self {
            authentication: signing.clone(),
            signing,
            key_agreement: None,
            sealed_transfer: Some(SelfKey {
                record_id: format!("{vta_did}#{}", node_keys::SEALED_TRANSFER_FRAGMENT),
                vm_id: format!("{vta_did}#{}", node_keys::SEALED_TRANSFER_FRAGMENT),
            }),
            attestation: Vec::new(),
        }
    }
}

/// The DID the VTA's own key records are named under: the VTA DID itself, or for
/// a `did:scid` VTA DID, the `did:webvh` log recorded for it. Falls back to the
/// VTA DID, whose lookups then fail with the usual "run setup first".
pub async fn key_record_did_for(vta_did: &str, webvh_ks: Option<&KeyspaceHandle>) -> String {
    #[cfg(feature = "webvh")]
    if vta_sdk::did_scid::is_scid(vta_did)
        && let Some(ks) = webvh_ks
        && let Ok(Some(log_did)) = crate::webvh_store::log_did_for(ks, vta_did).await
    {
        return log_did;
    }
    let _ = webvh_ks;
    vta_did.to_string()
}

/// The VTA's own current DID document, from its own store, if it holds it.
pub(crate) async fn own_document(
    did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Option<serde_json::Value> {
    #[cfg(feature = "webvh")]
    if did.starts_with("did:webvh:")
        && let Some(ks) = webvh_ks
    {
        let log = crate::webvh_store::get_did_log(ks, did).await.ok()??;
        return crate::operations::protocol::document::current_document_from_log(&log).ok();
    }
    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:")
        && let Some(ks) = webs_ks
    {
        let record = crate::webs_store::get(ks, did).await.ok()??;
        let parsed = affinidi_did_webs::DidWebs::parse(did).ok()?;
        let document =
            affinidi_did_webs::resolve_from_artifacts(&parsed, &record.keri_cesr, None).ok()?;
        return serde_json::to_value(&document).ok();
    }
    let _ = (did, webvh_ks, webs_ks);
    None
}

/// This VTA's keys, read from its own document (see the module documentation).
pub async fn self_keys(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> SelfKeys {
    if vta_did.starts_with("did:key:") {
        return SelfKeys::did_key(vta_did);
    }
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    // Once its own identity is raised to key roles, no convention stands in
    // for the document: `#key-0` and `#key-1` are the retired level-1 keys
    // (VTI-KEY-125). Serve no key rather than those (#3340 review, note (c)).
    let raised = own_identity_raised(&key_record_did, webvh_ks).await;
    let ids = match own_document(&key_record_did, webvh_ks, webs_ks).await {
        // A key-role did:webvh document with no raise marker: the marker was
        // deleted (every such identity is marked before it is committed), so
        // the document is not one the VTA can trust to be its current one.
        // Serve no key (#3364 review, S1); boot refuses to start on it
        // (`own_raise::refuse_boot_if_unreadable`).
        Some(document) if !raised && claims_key_roles(&key_record_did, &document) => {
            tracing::error!(
                did = %key_record_did, security_alert = true,
                "this VTA's own DID document is a key-role identity but the raise marker is \
                 missing; the VTA signs, decrypts and asserts with no key"
            );
            return SelfKeys::unusable(vta_did, &key_record_did);
        }
        // Read for signing and sending: a key-role identity without a
        // `messaging` key still signs, and only receiving fails, for want of
        // the key-agreement key, which no other key stands in for.
        Some(document) => match NodeKeyIds::for_sending(&key_record_did, &document) {
            Ok(ids) => {
                if let Err(e) = NodeKeyIds::messaging_from_document(&key_record_did, &document) {
                    tracing::error!(
                        did = %key_record_did, error = %e, security_alert = true,
                        "this VTA's own DID document binds no `messaging` key; it signs and \
                         sends, but receives nothing (DIDComm, auth) until a `messaging` key \
                         is added"
                    );
                }
                ids
            }
            // A key-role document names its keys by role and no convention
            // stands in for them: a `#key-0` record left from before a raise
            // is a key the document no longer lists. Serve no key at all
            // (VTI-KEY-072, VTI-VTA-009).
            Err(e) if document.get("keyRoles").is_some_and(|r| r.is_object()) => {
                tracing::error!(
                    did = %key_record_did, error = %e, security_alert = true,
                    "this VTA's own DID document binds key roles but gives no usable key for \
                     them; the VTA signs, decrypts and asserts with no key until its document \
                     is corrected"
                );
                return SelfKeys::unusable(vta_did, &key_record_did);
            }
            Err(e) if raised => {
                tracing::error!(
                    did = %key_record_did, error = %e, security_alert = true,
                    "this VTA's own identity was raised to key roles but its document gives no \
                     usable key; the VTA signs, decrypts and asserts with no key until it does"
                );
                return SelfKeys::unusable(vta_did, &key_record_did);
            }
            // A level-1 document that lists no signing key at all: the
            // did:webvh convention, as before. Never for a document that
            // separates its keys by role (declared level 2 or 3 included, or
            // one whose `keyRoles` / `keyAssurance` cannot be read): no
            // position stands in for a role key (VTI-KEY-081, VTI-KEY-101).
            Err(e @ vta_sdk::node_keys::NodeKeyError::NoSigningKey(_))
                if vta_sdk::key_assurance::separates_keys_by_role(&document) == Ok(false) =>
            {
                tracing::warn!(
                    did = %key_record_did, error = %e,
                    "this VTA's own DID document lists no signing key; using the did:webvh \
                     convention (#key-0, #key-1, #sealed-transfer-0)"
                );
                NodeKeyIds::conventional(&key_record_did)
            }
            Err(e) => {
                tracing::error!(
                    did = %key_record_did, error = %e, security_alert = true,
                    "this VTA's own DID document separates its keys by role, or cannot be read \
                     as level 1, but gives no usable key for them; the VTA signs, decrypts and \
                     asserts with no key until its document is corrected"
                );
                return SelfKeys::unusable(vta_did, &key_record_did);
            }
        },
        None if raised => {
            tracing::error!(
                did = %key_record_did, security_alert = true,
                "this VTA's own identity was raised to key roles but its document cannot be \
                 read; the VTA signs, decrypts and asserts with no key until it can"
            );
            return SelfKeys::unusable(vta_did, &key_record_did);
        }
        None => NodeKeyIds::conventional(&key_record_did),
    };
    SelfKeys::from_ids(vta_did, &key_record_did, &ids)
}

/// Whether this VTA's own identity, whose records are named under
/// `key_record_did`, was raised to key roles (`webvh_store::own_raised`,
/// written before the raise is published). A marker that cannot be read is
/// taken as set: the strict reading is the one that fails closed.
pub async fn own_identity_raised(key_record_did: &str, webvh_ks: Option<&KeyspaceHandle>) -> bool {
    #[cfg(feature = "webvh")]
    if let Some(ks) = webvh_ks {
        return match crate::webvh_store::own_raised(ks, key_record_did).await {
            Ok(raised) => raised,
            Err(e) => {
                tracing::error!(
                    did = %key_record_did, error = %e, security_alert = true,
                    "whether this VTA's own identity was raised cannot be read; its document is \
                     read strictly"
                );
                true
            }
        };
    }
    let _ = (key_record_did, webvh_ks);
    false
}

/// Whether `document`, the own document of a VTA whose records are named under
/// `key_record_did`, claims key roles where the raise marker
/// ([`own_identity_raised`]) gates strictness: a `did:webvh`, whose key-role
/// identities are all marked before they are committed (creation and raise
/// alike). Read by `vta_key_roles::is_single_key_identity`, so a malformed
/// `keyAssurance` claims key roles too. A `did:webs` keeps no marker.
fn claims_key_roles(key_record_did: &str, document: &serde_json::Value) -> bool {
    key_record_did.starts_with("did:webvh:") && !vta_key_roles::is_single_key_identity(document)
}

/// Whether the VTA's own stored document is a key-role identity while the raise
/// marker is missing — which only a deletion of the marker produces, never a
/// level-1 VTA (#3364 review, S1). False when the document cannot be read.
pub async fn unmarked_key_role_document(
    key_record_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> bool {
    if own_identity_raised(key_record_did, webvh_ks).await {
        return false;
    }
    own_document(key_record_did, webvh_ks, webs_ks)
        .await
        .is_some_and(|document| claims_key_roles(key_record_did, &document))
}

/// [`self_keys`] and [`ml_kem_keys`] read only from the VTA's own stored
/// document, with **no fallback**: an unreadable or unparseable document is
/// an error, never the did:webvh convention (`#key-0`, `#key-1`). For a
/// switch to changed own key ids (`own_key_switch`): after a raise the
/// conventional ids are the retired level-1 keys, so a fallback would keep
/// them live (VTI-KEY-125). Boot keeps the fallback, for a level-1 VTA whose
/// document is not held locally — until its identity is raised
/// ([`own_identity_raised`]): then boot reads strictly too, and refuses to
/// start on a document it cannot read (`did_webvh::own_raise`).
pub async fn self_keys_strict(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Result<(SelfKeys, Vec<SelfKey>), String> {
    if vta_did.starts_with("did:key:") {
        return Ok((SelfKeys::did_key(vta_did), Vec::new()));
    }
    let (key_record_did, document, ids) = own_document_strict(vta_did, webvh_ks, webs_ks).await?;
    Ok((
        SelfKeys::from_ids(vta_did, &key_record_did, &ids),
        ml_kem_keys_of(vta_did, &key_record_did, &document),
    ))
}

/// The strict read [`self_keys_strict`] and [`listed_own_keys_strict`] share:
/// the DID the key records are named under, the own document, and the keys it
/// gives a node.
async fn own_document_strict(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Result<(String, serde_json::Value, NodeKeyIds), String> {
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    let document = own_document(&key_record_did, webvh_ks, webs_ks).await;
    #[cfg(test)]
    let document =
        if crate::operations::key_custody::test_hooks::should_fail("own-document", vta_did) {
            None
        } else {
            document
        };
    let document =
        document.ok_or_else(|| format!("the own document of {key_record_did} cannot be read"))?;
    if claims_key_roles(&key_record_did, &document)
        && !own_identity_raised(&key_record_did, webvh_ks).await
    {
        return Err(format!(
            "the own document of {key_record_did} is a key-role identity and the raise marker \
             is missing: the store has been altered"
        ));
    }
    let ids = NodeKeyIds::from_document(&key_record_did, &document)
        .map_err(|e| format!("the own document of {key_record_did} lists no usable key: {e}"))?;
    Ok((key_record_did, document, ids))
}

/// The key material the VTA's own document publishes for each method it lists,
/// from one strict read ([`self_keys_strict`]'s rules): what decides whether a
/// secret held under a listed id is the key listed there.
pub(crate) async fn listed_own_keys_strict(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Result<ListedOwnKeys, String> {
    if vta_did.starts_with("did:key:") {
        return Err("a did:key's keys are not read from a document".into());
    }
    let (_, document, _) = own_document_strict(vta_did, webvh_ks, webs_ks).await?;
    Ok(ListedOwnKeys::of(vta_did, &document))
}

/// The ML-KEM-1024 key-agreement keys of the VTA's own document, which open the
/// hybrid post-quantum DIDComm envelope (`didcomm/v2;env=pq-hybrid`), named as
/// [`SelfKeys::from_ids`] names the others: the record under the DID the
/// records are minted for, the method under the VTA DID. Empty for a `did:key`
/// VTA and for one whose document is not held locally — a key the VTA cannot
/// read from its own store is not one it loads.
pub async fn ml_kem_keys(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Vec<SelfKey> {
    if vta_did.starts_with("did:key:") {
        return Vec::new();
    }
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    let Some(document) = own_document(&key_record_did, webvh_ks, webs_ks).await else {
        return Vec::new();
    };
    ml_kem_keys_of(vta_did, &key_record_did, &document)
}

/// [`ml_kem_keys`] over a document already read.
pub fn ml_kem_keys_of(
    vta_did: &str,
    key_record_did: &str,
    document: &serde_json::Value,
) -> Vec<SelfKey> {
    vta_sdk::did_templates::ml_kem_key_agreement_ids(document)
        .iter()
        .filter_map(|id| node_keys::fragment(id))
        .filter(|fragment| !fragment.is_empty())
        .map(|fragment| SelfKey {
            record_id: format!("{key_record_did}#{fragment}"),
            vm_id: format!("{vta_did}#{fragment}"),
        })
        .collect()
}

/// The post-quantum TSP keys of the VTA's own document (`keys/_shared/0.5`
/// §10, `vta/dids/_shared/0.5` §21.3): every ML-DSA-65 key under
/// `authentication`, which signs TSP, and every `mlkem768x25519` key under
/// `keyAgreement`, which opens hybrid TSP. Named as [`ml_kem_keys`] names its
/// keys. The messaging SDK uses the first of each it holds the secret of, and
/// only those the document lists, so these are loaded wherever the
/// ML-KEM-1024 keys are (`server::load_own_pq_tsp_secrets`). Empty for a
/// `did:key` VTA and for one whose document is not held locally.
pub async fn pq_tsp_keys(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Vec<SelfKey> {
    if vta_did.starts_with("did:key:") {
        return Vec::new();
    }
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    let Some(document) = own_document(&key_record_did, webvh_ks, webs_ks).await else {
        return Vec::new();
    };
    pq_tsp_keys_of(vta_did, &key_record_did, &document)
}

/// The VTA's own post-quantum `authentication` key: the first ML-DSA-65 key
/// its document lists there, which signs `anoncrypt(sign)` DIDComm replies
/// under `[crypto] pq_signed_didcomm` (VTI-KEY-152). `None` for a `did:key`
/// VTA, an unreadable document or one that lists none.
pub async fn pq_authentication_key(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> Option<SelfKey> {
    if vta_did.starts_with("did:key:") {
        return None;
    }
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    let document = own_document(&key_record_did, webvh_ks, webs_ks).await?;
    pq_authentication_key_of(vta_did, &key_record_did, &document)
}

/// [`pq_authentication_key`] over a document already read.
pub fn pq_authentication_key_of(
    vta_did: &str,
    key_record_did: &str,
    document: &serde_json::Value,
) -> Option<SelfKey> {
    pq_tsp_keys_of(vta_did, key_record_did, document)
        .into_iter()
        .find(|key| {
            method_ids_of_type(document, "authentication", vta_sdk::keys::KeyType::MlDsa65)
                .iter()
                .filter_map(|id| node_keys::fragment(id))
                .any(|fragment| key.vm_id.ends_with(&format!("#{fragment}")))
        })
}

/// [`pq_tsp_keys`] over a document already read.
pub fn pq_tsp_keys_of(
    vta_did: &str,
    key_record_did: &str,
    document: &serde_json::Value,
) -> Vec<SelfKey> {
    use vta_sdk::keys::KeyType;
    [
        ("authentication", KeyType::MlDsa65),
        ("keyAgreement", KeyType::MlKem768X25519),
    ]
    .into_iter()
    .flat_map(|(relationship, key_type)| method_ids_of_type(document, relationship, key_type))
    .filter_map(|id| node_keys::fragment(&id).map(str::to_string))
    .filter(|fragment| !fragment.is_empty())
    .map(|fragment| SelfKey {
        record_id: format!("{key_record_did}#{fragment}"),
        vm_id: format!("{vta_did}#{fragment}"),
    })
    .collect()
}

/// What the VTA's own document says about the post-quantum proof its replies
/// carry (`own_identity::ReplyPqKey`, `vta/contexts/secrets/2.0`
/// *Conformance* item 10). Read at boot, at a switch of the own keys and after
/// an in-place posture change, so a reply reads it from the live ids, never
/// from the store. Fails closed: a key-role own identity whose document cannot
/// be read is `Unreadable`, never "classical". A `did:key` VTA, and a level-1
/// identity whose document is not held here, have no ML-DSA key to list
/// (an own identity takes an ML-DSA authentication key only through a
/// posture change, which needs key roles).
pub async fn reply_pq_key(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> crate::operations::own_identity::ReplyPqKey {
    own_document_state(vta_did, webvh_ks, webs_ks)
        .await
        .reply_pq
}

/// One read of the VTA's own document: its version and what replies'
/// post-quantum proof is read from in it ([`reply_pq_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnDocumentState {
    /// The SHA-256 (hex) of the document as read; `None` when it cannot be
    /// read (and for a `did:key`, which has none to change). Two reads with
    /// the same version read the same document.
    pub version: Option<String>,
    /// [`reply_pq_key`] of this read.
    pub reply_pq: crate::operations::own_identity::ReplyPqKey,
}

/// [`OwnDocumentState`] from one read of the own document.
pub(crate) async fn own_document_state(
    vta_did: &str,
    webvh_ks: Option<&KeyspaceHandle>,
    webs_ks: Option<&KeyspaceHandle>,
) -> OwnDocumentState {
    use crate::operations::own_identity::ReplyPqKey;
    let unread = |reply_pq| OwnDocumentState {
        version: None,
        reply_pq,
    };
    if vta_did.starts_with("did:key:") {
        return unread(ReplyPqKey::None);
    }
    let key_record_did = key_record_did_for(vta_did, webvh_ks).await;
    match own_document(&key_record_did, webvh_ks, webs_ks).await {
        Some(document) => {
            use sha2::Digest as _;
            let bytes = serde_json::to_vec(&document).unwrap_or_default();
            OwnDocumentState {
                version: Some(hex::encode(sha2::Sha256::digest(&bytes))),
                reply_pq: reply_pq_key_of(vta_did, &document),
            }
        }
        // Only a raised did:webvh own identity can list an ML-DSA key: a
        // posture change is a did:webvh operation, and a did:webs own
        // identity takes no key role it could carry one under. So only the
        // did:webvh raise marker decides that an unreadable document fails
        // closed.
        None if own_identity_raised(&key_record_did, webvh_ks).await => {
            tracing::error!(
                did = %key_record_did, security_alert = true,
                "this VTA's own document could not be read: replies whose post-quantum proof \
                 it decides are withheld until it can be"
            );
            unread(ReplyPqKey::Unreadable)
        }
        None => unread(ReplyPqKey::None),
    }
}

/// A public key as a verification method publishes it, decoded, so two
/// spellings of one key compare equal: a Multikey in either base (`z`, or the
/// `u` an ML-DSA key takes), or a JWK (a `did:webs`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum PublishedKey {
    /// The multicodec prefix and the key, whatever multibase carried them.
    Multikey(Vec<u8>),
    /// A JWK's key type and raw key.
    Jwk(affinidi_crypto::KeyType, Vec<u8>),
}

impl PublishedKey {
    fn of_multibase(encoded: &str) -> Option<Self> {
        let (_, bytes) = vta_sdk::bounded_multibase::decode(encoded).ok()?;
        Some(Self::Multikey(bytes))
    }

    /// The key `method` publishes; `None` when it cannot be read as one.
    fn of_method(method: &serde_json::Value) -> Option<Self> {
        if let Some(encoded) = method.get("publicKeyMultibase") {
            return Self::of_multibase(encoded.as_str()?);
        }
        let jwk: affinidi_crypto::JWK =
            serde_json::from_value(method.get("publicKeyJwk")?.clone()).ok()?;
        let method: affinidi_did_common::verification_method::VerificationMethod =
            serde_json::from_value(method.clone()).ok()?;
        let (_, bytes) = method.decode_public_key().ok()?;
        Some(Self::Jwk(jwk.key_type(), bytes))
    }

    /// Whether this is the public half of `secret`: key type and bytes.
    fn is_of(&self, secret: &affinidi_tdk::secrets_resolver::secrets::Secret) -> bool {
        match self {
            Self::Multikey(_) => {
                secret
                    .get_public_keymultibase()
                    .ok()
                    .and_then(|own| Self::of_multibase(&own))
                    .as_ref()
                    == Some(self)
            }
            Self::Jwk(key_type, bytes) => {
                secret.get_key_type() == *key_type && secret.get_public_bytes() == bytes.as_slice()
            }
        }
    }
}

/// The keys the VTA's own document publishes, by the id the running VTA holds
/// the secret of each under (`own_identity::self_secret_ids`). The default
/// lists nothing.
#[derive(Debug, Clone, Default)]
pub(crate) struct ListedOwnKeys(std::collections::BTreeMap<String, Vec<PublishedKey>>);

impl ListedOwnKeys {
    /// What `document` lists: its `verificationMethod`s, and methods embedded
    /// in a verification relationship; never a `service` entry. A method whose
    /// key cannot be read lists its id with no key, so it proves none.
    pub(crate) fn of(vta_did: &str, document: &serde_json::Value) -> Self {
        use serde_json::Value;
        let mut methods: Vec<&Value> = document
            .get("verificationMethod")
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        for relationship in [
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            if let Some(entries) = document.get(relationship).and_then(Value::as_array) {
                methods.extend(entries.iter().filter(|v| v.is_object()));
            }
        }
        let mut listed = Self::default();
        for method in methods {
            let Some(fragment) = method
                .get("id")
                .and_then(Value::as_str)
                .and_then(node_keys::fragment)
                .filter(|f| !f.is_empty())
            else {
                continue;
            };
            let key = PublishedKey::of_method(method);
            for id in crate::operations::own_identity::self_secret_ids(vta_did, fragment) {
                listed.0.entry(id).or_default().extend(key.clone());
            }
        }
        listed
    }

    /// Whether the document lists `id`, whatever its key.
    pub(crate) fn names(&self, id: &str) -> bool {
        self.0.contains_key(id)
    }

    /// Whether the document lists `id` with `secret`'s public key.
    pub(crate) fn lists(
        &self,
        id: &str,
        secret: &affinidi_tdk::secrets_resolver::secrets::Secret,
    ) -> bool {
        self.0
            .get(id)
            .is_some_and(|keys| keys.iter().any(|key| key.is_of(secret)))
    }

    /// Every id the document lists.
    #[cfg(feature = "webvh")]
    pub(crate) fn ids(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }

    /// Take `public_key` as listed under `id` as well, where the document
    /// lists `id`.
    #[cfg(feature = "webvh")]
    pub(crate) fn also(&mut self, id: &str, public_key: &str) {
        if let Some(keys) = self.0.get_mut(id) {
            keys.extend(PublishedKey::of_multibase(public_key));
        }
    }
}

/// [`reply_pq_key`] over a document already read: the first ML-DSA-65 key it
/// lists under `authentication`. Only ML-DSA-65 is ever minted for the own
/// identity (`vta_key_roles::posture::PLAN_OPERATIONAL_ML_DSA`, suite 2026;
/// `keys/add` refuses the own identity) and loaded for it
/// (`server::load_own_pq_tsp_secrets`), so a document listing an ML-DSA-44 or
/// -87 authentication key and no ML-DSA-65 one is `NotSignable`: its clients
/// require a proof this VTA does not make.
pub fn reply_pq_key_of(
    vta_did: &str,
    document: &serde_json::Value,
) -> crate::operations::own_identity::ReplyPqKey {
    use crate::operations::own_identity::ReplyPqKey;
    use vta_sdk::keys::KeyType;
    let fragment_of = |id: &str| node_keys::fragment(id).map(str::to_string);
    if let Some(fragment) = method_ids_of_type(document, "authentication", KeyType::MlDsa65)
        .iter()
        .find_map(|id| fragment_of(id).filter(|f| !f.is_empty()))
    {
        let id = format!("{vta_did}#{fragment}");
        return if declares_pq(document) {
            ReplyPqKey::MlDsa65Always(id)
        } else {
            ReplyPqKey::MlDsa65(id)
        };
    }
    if [KeyType::MlDsa44, KeyType::MlDsa87]
        .into_iter()
        .any(|t| !method_ids_of_type(document, "authentication", t).is_empty())
    {
        return ReplyPqKey::NotSignable;
    }
    ReplyPqKey::None
}

/// Whether the own document's effective posture is `pq`. One that lists an
/// ML-DSA key and whose posture cannot be read counts as `pq`: a `pq` signer's
/// one classical proof is refused everywhere, so it is never the guess.
fn declares_pq(document: &serde_json::Value) -> bool {
    use affinidi_did_common::posture::{CryptoPosture, crypto_posture};
    match serde_json::from_value(document.clone()) {
        Ok(document) => crypto_posture(&document).effective == CryptoPosture::Pq,
        Err(error) => {
            tracing::error!(
                %error,
                "this VTA's own document does not parse, so its cryptographic posture is \
                 unknown; every request it signs carries its ML-DSA proof"
            );
            true
        }
    }
}

/// The ids of the methods `document` lists under `relationship` whose key,
/// published as a Multikey or a JWK
/// ([`vta_sdk::trust_task_proof::method_key`]), is a `key_type` key: a reference
/// is read from `verificationMethod` (a relative one, `#x`, matches an id
/// ending in it), an embedded method from the relationship itself.
///
/// `document` is this VTA's own, so a method that cannot be read is left out
/// with a warning rather than failing the call: every reply this VTA signs is
/// decided here, and it can only sign with a key it can name.
fn method_ids_of_type(
    document: &serde_json::Value,
    relationship: &str,
    key_type: vta_sdk::keys::KeyType,
) -> Vec<String> {
    use serde_json::Value;
    let methods = document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let is_type = |method: &Value| match vta_sdk::trust_task_proof::method_key_type_of_json(method)
    {
        Ok(key) => key.is(&key_type),
        Err(unreadable) => {
            tracing::warn!(
                method = ?method.get("id"), relationship, %unreadable,
                "a verification method of this VTA's own document cannot be read; it is not \
                 used"
            );
            false
        }
    };
    document
        .get(relationship)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| match entry {
            Value::String(reference) => methods
                .iter()
                .find(|m| {
                    m.get("id").and_then(Value::as_str).is_some_and(|id| {
                        id == reference || (reference.starts_with('#') && id.ends_with(reference))
                    })
                })
                .filter(|m| is_type(m))
                .map(|_| reference.clone()),
            Value::Object(_) if is_type(entry) => {
                entry.get("id").and_then(Value::as_str).map(str::to_string)
            }
            _ => None,
        })
        .collect()
}

/// [`pq_tsp_keys`] for the running service.
pub async fn pq_tsp_keys_from_state(
    state: &crate::server::AppState,
    vta_did: &str,
) -> Vec<SelfKey> {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    pq_tsp_keys(vta_did, webvh_ks, Some(&state.webs_ks)).await
}

/// [`ml_kem_keys`] for the running service.
pub async fn ml_kem_keys_from_state(
    state: &crate::server::AppState,
    vta_did: &str,
) -> Vec<SelfKey> {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    ml_kem_keys(vta_did, webvh_ks, Some(&state.webs_ks)).await
}

/// Whether `record_id` is one of the records the running VTA loaded at boot
/// for its own identity ([`self_keys`]). Those secrets are held for the
/// process's life, so retiring such a record while it runs would leave the
/// VTA signing with a retired key until restart (VTI-KEY-125): the doors that
/// retire or revoke a record refuse it instead.
pub async fn is_own_record(state: &crate::server::AppState, record_id: &str) -> bool {
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return false;
    };
    let own = self_keys_from_state(state, &vta_did).await;
    [
        Some(&own.signing),
        Some(&own.authentication),
        own.key_agreement.as_ref(),
        own.sealed_transfer.as_ref(),
    ]
    .into_iter()
    .flatten()
    .chain(&own.attestation)
    .any(|k| k.record_id == record_id)
}

/// [`self_keys`] for the running service.
pub async fn self_keys_from_state(state: &crate::server::AppState, vta_did: &str) -> SelfKeys {
    #[cfg(feature = "webvh")]
    let webvh_ks = Some(&state.webvh_ks);
    #[cfg(not(feature = "webvh"))]
    let webvh_ks = None;
    self_keys(vta_did, webvh_ks, Some(&state.webs_ks)).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A VTA's own did:webvh document as the creation path renders it
    /// (`build_vta_did_document_with_sealed_transfer`, over keys derived the way
    /// `create_did_webvh` derives them): its ids are exactly the ones every
    /// webvh peer has always seen.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_webvh_vta_document_from_the_creation_path_gives_todays_ids() {
        let ts = crate::test_support::open_test_store().await;
        let seed = [9u8; 32];
        let derived = crate::keys::derive_entity_keys(
            &seed,
            "m/26'/2'/0'",
            "vta signing key",
            "vta key-agreement key",
            &ts.keys_ks,
        )
        .await
        .expect("derive");
        let sealed = crate::keys::derive_sealed_transfer_key(
            &seed,
            "m/26'/2'/0'",
            "vta sealed-transfer key",
            &ts.keys_ks,
        )
        .await
        .expect("derive");
        let config = crate::test_support::test_app_config(ts.data_dir.clone());
        let did = "did:webvh:QmScid:vta.example";
        let template =
            crate::operations::did_webvh::document::build_vta_did_document_with_sealed_transfer(
                &derived, &sealed, &config, true, &None,
            );
        let document: serde_json::Value =
            serde_json::from_str(&template.to_string().replace("{DID}", did)).unwrap();

        let ids = NodeKeyIds::from_document(did, &document).expect("ids");
        assert_eq!(ids, NodeKeyIds::conventional(did));
        let keys = SelfKeys::from_ids(did, did, &ids);
        assert_eq!(keys.signing.record_id, format!("{did}#key-0"));
        assert_eq!(keys.signing.vm_id, format!("{did}#key-0"));
        assert_eq!(
            keys.key_agreement.map(|k| k.vm_id),
            Some(format!("{did}#key-1"))
        );
        assert_eq!(
            keys.sealed_transfer.map(|k| k.vm_id),
            Some(format!("{did}#sealed-transfer-0"))
        );
    }

    /// What replies' post-quantum proof is read from: the first ML-DSA-65
    /// authentication key; an ML-DSA-44 or -87 one alone, which this VTA
    /// neither mints for nor loads into its own identity, is `NotSignable`,
    /// never classical; a classical document, `None`.
    #[test]
    fn replies_take_the_ml_dsa_65_authentication_key_and_refuse_another_set() {
        use crate::operations::own_identity::ReplyPqKey;
        use vta_sdk::keys::KeyType;
        let did = "did:webvh:scid:vta.example";
        let key = |t: KeyType, len: usize| {
            let mut bytes = t.multicodec_public().to_vec();
            bytes.extend(vec![7u8; len]);
            multibase::encode(multibase::Base::Base58Btc, bytes)
        };
        let doc = |methods: &[(&str, String)]| {
            serde_json::json!({
                "id": did,
                "verificationMethod": methods.iter().map(|(f, mb)| serde_json::json!({
                    "id": format!("{did}#{f}"),
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": mb,
                })).collect::<Vec<_>>(),
                "authentication": methods.iter().map(|(f, _)| format!("{did}#{f}"))
                    .collect::<Vec<_>>(),
            })
        };
        let ed = ("op", key(KeyType::Ed25519, 32));
        assert_eq!(
            reply_pq_key_of(did, &doc(std::slice::from_ref(&ed))),
            ReplyPqKey::None
        );
        assert_eq!(
            reply_pq_key_of(
                did,
                &doc(&[ed.clone(), ("pq", key(KeyType::MlDsa65, 1952))])
            ),
            ReplyPqKey::MlDsa65(format!("{did}#pq"))
        );
        // The posture the document itself declares decides whether every
        // request needs that proof too. One that does not parse counts as `pq`.
        for (posture, always) in [("hybrid", false), ("pq", true)] {
            let mut document = doc(&[ed.clone(), ("pq", key(KeyType::MlDsa65, 1952))]);
            document["keyRoles"] = serde_json::json!({});
            document["cryptoPosture"] = serde_json::json!(posture);
            let id = format!("{did}#pq");
            let want = if always {
                ReplyPqKey::MlDsa65Always(id)
            } else {
                ReplyPqKey::MlDsa65(id)
            };
            assert_eq!(reply_pq_key_of(did, &document), want, "{posture}");
            document["service"] = serde_json::json!("not a list");
            assert!(
                matches!(
                    reply_pq_key_of(did, &document),
                    ReplyPqKey::MlDsa65Always(_)
                ),
                "{posture}"
            );
        }
        for (t, len) in [(KeyType::MlDsa44, 1312), (KeyType::MlDsa87, 2592)] {
            assert_eq!(
                reply_pq_key_of(did, &doc(&[ed.clone(), ("pq", key(t.clone(), len))])),
                ReplyPqKey::NotSignable,
                "{t:?}"
            );
        }

        // Published as a JWK, the same key is read the same way, for replies
        // and for TSP. A method that cannot be read is not used, and leaves
        // the others as they are.
        let with_jwk = |edit: fn(&mut serde_json::Value)| {
            use affinidi_crypto::ml_dsa::{ParameterSet, public_jwk};
            let public = ParameterSet::MlDsa65
                .generate(Some(&[0x5a; 32]))
                .public_bytes
                .clone();
            let mut jwk =
                serde_json::to_value(public_jwk(ParameterSet::MlDsa65, &public).unwrap()).unwrap();
            edit(&mut jwk);
            let mut d = doc(std::slice::from_ref(&ed));
            d["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "id": format!("{did}#pq"), "type": "JsonWebKey", "controller": did,
                    "publicKeyJwk": jwk,
                }));
            d["authentication"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!("#pq"));
            d
        };
        let d = with_jwk(|_| {});
        assert_eq!(
            reply_pq_key_of(did, &d),
            ReplyPqKey::MlDsa65(format!("{did}#pq"))
        );
        let tsp: Vec<String> = pq_tsp_keys_of(did, did, &d)
            .into_iter()
            .map(|k| k.vm_id)
            .collect();
        assert_eq!(tsp, [format!("{did}#pq")]);

        let mut d = with_jwk(|jwk| drop(jwk.as_object_mut().unwrap().remove("pub")));
        assert_eq!(reply_pq_key_of(did, &d), ReplyPqKey::None);
        d["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "id": format!("{did}#pq2"), "type": "Multikey", "controller": did,
                "publicKeyMultibase": key(KeyType::MlDsa65, 1952),
            }));
        d["authentication"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!("#pq2"));
        assert_eq!(
            reply_pq_key_of(did, &d),
            ReplyPqKey::MlDsa65(format!("{did}#pq2"))
        );
    }

    /// A did:webs key-role identity (affinidi-did-webs `key_roles`): its keys
    /// are found by role, under the ids its document gives them.
    #[cfg(feature = "webs")]
    #[test]
    fn a_did_webs_key_role_document_is_read_by_role() {
        use affinidi_did_webs::key_roles::{KeyRoles, VerificationKey};
        use affinidi_did_webs::{CreateConfig, DidWebs, KeyAgreementKey, create_controlled};
        use affinidi_keri::controller::{Inception, KeySigner, NextKey};
        use affinidi_keri_core::threshold::Threshold;

        let controller = crate::operations::did_webs::ed25519_signer(&[1u8; 32]).unwrap();
        let next = crate::operations::did_webs::ed25519_signer(&[2u8; 32]).unwrap();
        let attestation = VerificationKey::Ed25519([3u8; 32]);
        let operational = VerificationKey::Ed25519([4u8; 32]);
        let roles = KeyRoles::new()
            .with_attestation(attestation.clone())
            .with_operational(operational.clone())
            .with_messaging(KeyAgreementKey::X25519([5u8; 32]));
        let config = CreateConfig::builder("node.example")
            .controlled(Inception::new(
                vec![controller.public_key().unwrap()],
                Threshold::Simple(1),
                vec![NextKey::PublicKey(next.public_key().unwrap())],
                Threshold::Simple(1),
            ))
            .key_roles(roles)
            .build();
        let created = create_controlled(config, &[&controller as &dyn KeySigner]).unwrap();
        let did = created.did().to_string();
        let parsed = DidWebs::parse(&did).unwrap();
        let document = serde_json::to_value(
            affinidi_did_webs::resolve_from_artifacts(
                &parsed,
                &created.artifacts().keri_cesr,
                None,
            )
            .unwrap(),
        )
        .unwrap();

        let ids = NodeKeyIds::from_document(&did, &document).expect("ids");
        let attest = format!("{did}#{}", attestation.to_cesr().unwrap());
        let oper = format!("{did}#{}", operational.to_cesr().unwrap());
        assert_eq!(ids.signing, attest);
        assert_eq!(ids.attestation, vec![attest.clone()]);
        // The producer assertion is operational material (VTI-KEY-082).
        assert_eq!(ids.sealed_transfer.as_deref(), Some(oper.as_str()));
        assert_eq!(ids.authentication, oper);
        let ka = ids.key_agreement.expect("messaging key");
        assert!(ka.starts_with(&format!("{did}#")), "{ka}");
        // The KEL's own key is in no relationship of a key-role document.
        let kel_key = format!("{did}#{}", controller.public_key().unwrap());
        assert!(![&ids.signing, &ids.authentication, &ka].contains(&&kel_key));
    }

    /// A key-role did:webs identity, as the S6 creation path will mint one:
    /// distinct attestation, operational and messaging keys, and the KEL's own
    /// key in no relationship. Returns its DID and the record a VTA keeps.
    #[cfg(feature = "webs")]
    pub(crate) fn key_role_webs_record() -> (String, crate::webs_store::WebsDidRecord) {
        use affinidi_did_webs::key_roles::{KeyRoles, VerificationKey};
        use affinidi_did_webs::{CreateConfig, KeyAgreementKey, create_controlled};
        use affinidi_keri::controller::{Inception, KeySigner, NextKey};
        use affinidi_keri_core::threshold::Threshold;

        let controller = crate::operations::did_webs::ed25519_signer(&[1u8; 32]).unwrap();
        let next = crate::operations::did_webs::ed25519_signer(&[2u8; 32]).unwrap();
        let roles = KeyRoles::new()
            .with_attestation(VerificationKey::Ed25519([3u8; 32]))
            .with_operational(VerificationKey::Ed25519([4u8; 32]))
            .with_messaging(KeyAgreementKey::X25519([5u8; 32]));
        let config = CreateConfig::builder("node.example")
            .controlled(Inception::new(
                vec![controller.public_key().unwrap()],
                Threshold::Simple(1),
                vec![NextKey::PublicKey(next.public_key().unwrap())],
                Threshold::Simple(1),
            ))
            .key_roles(roles)
            .build();
        let created = create_controlled(config, &[&controller as &dyn KeySigner]).unwrap();
        let did = created.did().to_string();
        let (artifacts, state) = created.into_parts();
        let now = vta_sdk::tt_time::now_rfc3339_offset();
        let record = crate::webs_store::WebsDidRecord {
            did: did.clone(),
            aid: did.rsplit(':').next().unwrap().to_string(),
            context_id: "vta".into(),
            server_id: "host".into(),
            mnemonic: did.rsplit(':').next().unwrap().to_string(),
            domain: None,
            label: None,
            keri_cesr: artifacts.keri_cesr,
            state,
            signing_key_id: format!("{did}#kel-0"),
            next_key_id: format!("{did}#kel-1"),
            key_agreement_key_id: format!("{did}#ka-0"),
            attestation_key_id: None,
            operational_key_id: None,
            did_class: None,
            template: None,
            published: true,
            staged: None,
            staged_roles: None,
            deactivated: false,
            slot_removed: false,
            created_at: now.clone(),
            updated_at: now,
        };
        (did, record)
    }

    /// S6: a key-role did:webs VTA authenticates with its `operational` key
    /// and attests with its `attestation` key — two different keys — and the
    /// ids come from its own key event log, held in the `webs` keyspace.
    #[cfg(feature = "webs")]
    #[tokio::test]
    async fn a_key_role_did_webs_vta_authenticates_with_its_operational_key() {
        use affinidi_did_webs::key_roles::VerificationKey;
        let ts = crate::test_support::open_test_store().await;
        let (did, record) = key_role_webs_record();
        crate::webs_store::put(&ts.webs_ks, &record).await.unwrap();

        let keys = self_keys(&did, None, Some(&ts.webs_ks)).await;
        let attest = format!(
            "{did}#{}",
            VerificationKey::Ed25519([3u8; 32]).to_cesr().unwrap()
        );
        let oper = format!(
            "{did}#{}",
            VerificationKey::Ed25519([4u8; 32]).to_cesr().unwrap()
        );
        assert_eq!(keys.signing.vm_id, attest);
        assert_eq!(keys.authentication.vm_id, oper);
        assert_ne!(keys.signing, keys.authentication);
        assert_eq!(
            keys.sealed_transfer.as_ref().map(|k| k.vm_id.as_str()),
            Some(oper.as_str()),
            "a key-role identity's sealed transfer is its operational key (VTI-KEY-082)"
        );
        assert_eq!(
            keys.attestation
                .iter()
                .map(|k| k.vm_id.as_str())
                .collect::<Vec<_>>(),
            vec![attest.as_str()]
        );
        assert!(keys.is_attestation(&keys.signing.record_id));
        assert!(!keys.is_attestation(&keys.authentication.record_id));
    }

    /// A webvh VTA authenticates and attests with the same `#key-0`, as it
    /// always has.
    #[test]
    fn a_webvh_vta_authenticates_with_the_key_it_signs_with() {
        let did = "did:webvh:QmScid:vta.example";
        let keys = SelfKeys::from_ids(did, did, &NodeKeyIds::conventional(did));
        assert_eq!(keys.authentication, keys.signing);
        assert_eq!(keys.authentication.vm_id, format!("{did}#key-0"));
    }

    #[test]
    fn a_did_key_vta_signs_under_its_one_method_and_stores_at_key_0() {
        let did = "did:key:z6MkExample";
        let keys = SelfKeys::did_key(did);
        assert_eq!(keys.signing.record_id, format!("{did}#key-0"));
        assert_eq!(keys.signing.vm_id, format!("{did}#z6MkExample"));
        assert!(keys.key_agreement.is_none());
    }

    #[test]
    fn a_scid_vta_names_methods_under_its_own_did_and_records_under_the_log() {
        let log = "did:webvh:QmScid:vta.example";
        let scid = "did:scid:vh:1:QmScid?src=vta.example";
        let keys = SelfKeys::from_ids(scid, log, &NodeKeyIds::conventional(log));
        assert_eq!(keys.signing.record_id, format!("{log}#key-0"));
        assert_eq!(keys.signing.vm_id, format!("{scid}#key-0"));
        assert_eq!(keys.signing.fragment(), "key-0");
    }

    /// #3524: a published key is compared decoded, never as text — one key in
    /// either base, or as a JWK, is the same key; another key, another key
    /// type over the same bytes, and a form that cannot be read are not.
    #[test]
    fn a_published_key_is_compared_by_what_it_decodes_to() {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        const DID: &str = "did:webs:vta.example:EAid";
        let ed = Secret::generate_ed25519(None, Some(&[1; 32]));
        let x = Secret::generate_x25519(None, Some(&[2; 32])).unwrap();
        let kinds = [
            ed.clone(),
            x.clone(),
            Secret::generate_ml_dsa_65(None, Some(&[3; 32])),
            Secret::generate_ml_kem_1024(None, None),
            Secret::generate_mlkem768_x25519(None, None),
        ];
        let id = format!("{DID}#key-0");
        let listing = |key: serde_json::Value| {
            let mut method = serde_json::json!({ "id": id, "type": "Multikey", "controller": DID });
            for (k, v) in key.as_object().unwrap() {
                method[k] = v.clone();
            }
            ListedOwnKeys::of(DID, &serde_json::json!({ "verificationMethod": [method] }))
        };
        for (n, secret) in kinds.iter().enumerate() {
            let z = secret.get_public_keymultibase().unwrap();
            let (_, raw) = multibase::decode(&z).unwrap();
            let u = multibase::encode(multibase::Base::Base64Url, raw);
            for text in [z, u] {
                let listed = listing(serde_json::json!({ "publicKeyMultibase": text }));
                for (m, other) in kinds.iter().enumerate() {
                    assert_eq!(listed.lists(&id, other), n == m, "{n} against {m}");
                }
                assert!(!listed.lists(&format!("{DID}#key-1"), secret), "another id");
            }
        }
        for (secret, curve) in [(&ed, "Ed25519"), (&x, "X25519")] {
            use base64::Engine as _;
            let raw =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.get_public_bytes());
            let jwk = |crv: &str| {
                listing(serde_json::json!({
                    "type": "JsonWebKey",
                    "publicKeyJwk": { "kty": "OKP", "crv": crv, "x": raw, "alg": "any" },
                }))
            };
            assert!(jwk(curve).lists(&id, secret), "{curve}");
            let other = if curve == "Ed25519" {
                "X25519"
            } else {
                "Ed25519"
            };
            assert!(!jwk(other).lists(&id, secret), "the same bytes as {other}");
        }
        for unreadable in [
            serde_json::json!({}),
            serde_json::json!({ "publicKeyMultibase": "not multibase" }),
            serde_json::json!({ "publicKeyMultibase": 7 }),
            serde_json::json!({ "publicKeyJwk": { "kty": "OKP" } }),
        ] {
            let listed = listing(unreadable);
            assert!(listed.names(&id) && !listed.lists(&id, &ed));
        }
    }

    /// The document a did:webs VTA stores publishes its keys as JWKs: its own
    /// keys are still found listed.
    #[cfg(feature = "webs")]
    #[tokio::test]
    async fn a_did_webs_documents_keys_are_read() {
        let (did, record) = key_role_webs_record();
        let parsed = affinidi_did_webs::DidWebs::parse(&did).unwrap();
        let document = serde_json::to_value(
            affinidi_did_webs::resolve_from_artifacts(&parsed, &record.keri_cesr, None).unwrap(),
        )
        .unwrap();
        let listed = ListedOwnKeys::of(&did, &document);
        assert!(!listed.0.is_empty(), "{document}");
        for (id, keys) in &listed.0 {
            assert!(!keys.is_empty(), "{id}: {document}");
        }
    }
}
