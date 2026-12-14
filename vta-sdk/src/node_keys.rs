//! A node's own keys, found by role in its own DID document.
//!
//! A node (a VTA, a VTC, a host service) signs, authenticates, decrypts and
//! asserts sealed transfers with keys its DID document lists. Which
//! verification method each is used to be assumed from a fragment —
//! `#key-0` signing, `#key-1` key agreement, `#sealed-transfer-0` — the shape
//! one minting path gives a `did:webvh`. That numbering is a property of the
//! minting path, not of DIDs: a `did:peer` numbers from `#key-1`, a level-1
//! `did:webs` names each key by itself (and so a new id on every rotation),
//! and a `did:webs` key-role identity names each role's key by the key. So a
//! node reads its ids from **its own current document**, which it already
//! holds, by relationship and role (VTI-KEY-150):
//!
//! | Purpose | Key-role document (`keyRoles`) | Otherwise |
//! |---|---|---|
//! | attestation artefacts (credentials, status lists) | every `keyRoles.attestation` key, in document order | none listed: the one signing key signs them |
//! | signing (credentials, proofs) | `keyRoles.attestation[0]` | `assertionMethod[0]`, else `authentication[0]` |
//! | authentication (Trust Tasks, DIDComm, sessions) | `keyRoles.operational[0]`, else `authentication[0]` | `authentication[0]` |
//! | key agreement | `keyRoles.messaging[0]` | `keyAgreement[0]` |
//! | sealed-transfer producer assertion | the authentication (`operational`) key | the `assertionMethod` entry whose fragment is `sealed-transfer-0`, as a VTA's own `did:webvh` publishes it |
//!
//! For a `did:webvh` node minted by this workspace these are exactly
//! `#key-0`, `#key-0`, `#key-1` and `#sealed-transfer-0`, so nothing a webvh
//! peer sees changes. A node's secrets must be held under the same ids, which
//! is what a peer and a mediator match on.
//!
//! # Key roles
//!
//! A key-role identity (level 2 or 3) signs by role (VTI-KEY-072): its
//! `attestation` keys sign attestation artefacts (VTI-KEY-080, VTI-KEY-082)
//! and nothing else (VTI-VTA-009), and its `operational` key signs everything
//! else it signs (VTI-KEY-081, VTI-KEY-082). A sealed-transfer producer
//! assertion tells the bundle's one recipient which node sealed it: it asserts
//! no decision about anyone's membership, standing, authority or status, so
//! under VTI-KEY-082 it is not an attestation artefact and is signed with the
//! `operational` key. A key-role document that offers only an `attestation`
//! key for authentication is refused ([`NodeKeyError::NoOperationalKey`])
//! rather than that key being used for operational material. An `update` key
//! is no verification method of the document (VTI-KEY-072), so no id here is
//! one.

use serde_json::Value;

/// The verification-method ids a node's own document gives its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeKeyIds {
    /// The key that signs credentials and Data-Integrity proofs: a key-role
    /// identity's first `attestation` key.
    pub signing: String,
    /// The key that authenticates the node (Trust Tasks, DIDComm, sessions):
    /// a key-role identity's `operational` key (VTI-KEY-081).
    pub authentication: String,
    /// The key agreement key, if the document lists one.
    pub key_agreement: Option<String>,
    /// The key that signs sealed-transfer producer assertions, if any: a
    /// key-role identity's `operational` key (VTI-KEY-082).
    pub sealed_transfer: Option<String>,
    /// Every key the document binds to the `attestation` role, in document
    /// order: an Ed25519 key and its ML-DSA-44 sibling alike (VTI-KEY-080,
    /// VTI-KEY-103). Empty for a document without key roles, whose one
    /// signing key ([`Self::signing`]) signs its attestation artefacts.
    pub attestation: Vec<String>,
}

/// Why a document gives no key ids.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum NodeKeyError {
    /// The document lists no signing key in any relationship.
    #[error("the DID document of {0} lists no signing key")]
    NoSigningKey(String),
    /// A key-role document gives no `operational` key to authenticate and
    /// sign operational material with, only a key bound to `attestation`,
    /// which signs nothing but attestation artefacts (VTI-KEY-081,
    /// VTI-KEY-082, VTI-VTA-009).
    #[error(
        "the DID document of {0} binds key roles but gives no operational key that is not an \
         attestation key"
    )]
    NoOperationalKey(String),
}

/// The sealed-transfer key's fragment in a VTA's own `did:webvh`.
pub const SEALED_TRANSFER_FRAGMENT: &str = "sealed-transfer-0";

impl NodeKeyIds {
    /// The ids `document`, the current DID document of `did`, gives a node's
    /// keys (see the module documentation).
    ///
    /// # Errors
    /// [`NodeKeyError::NoSigningKey`] if the document lists no signing key.
    pub fn from_document(did: &str, document: &Value) -> Result<Self, NodeKeyError> {
        let roles = document.get("keyRoles").filter(|r| r.is_object());
        let role_keys = |name: &str| -> Vec<String> {
            roles
                .and_then(|r| r.get(name))
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(entry_id)
                .map(|id| absolute(did, &id))
                .collect()
        };
        let role = |name: &str| -> Option<String> { role_keys(name).into_iter().next() };
        let first = |relationship: &str| -> Option<String> {
            document
                .get(relationship)?
                .as_array()?
                .iter()
                .find_map(entry_id)
                .map(|id| absolute(did, &id))
        };

        if roles.is_some() {
            let attestation = role_keys("attestation");
            let signing = Self::signing_from_document(did, document)?;
            // Operational material (Trust Tasks, messaging, the sealed-transfer
            // producer assertion) is signed with the `operational` key, never
            // with an `attestation` key (VTI-KEY-081, VTI-KEY-082, VTI-VTA-009).
            let authentication = role("operational")
                .or_else(|| first("authentication"))
                .filter(|id| !attestation.contains(id))
                .ok_or_else(|| NodeKeyError::NoOperationalKey(did.to_string()))?;
            return Ok(Self {
                key_agreement: role("messaging").or_else(|| first("keyAgreement")),
                sealed_transfer: Some(authentication.clone()),
                authentication,
                signing,
                attestation,
            });
        }

        let signing = Self::signing_from_document(did, document)?;
        let sealed_transfer = document
            .get("assertionMethod")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(entry_id)
            .map(|id| absolute(did, &id))
            .find(|id| fragment(id) == Some(SEALED_TRANSFER_FRAGMENT));
        Ok(Self {
            authentication: first("authentication").unwrap_or_else(|| signing.clone()),
            key_agreement: first("keyAgreement"),
            sealed_transfer,
            signing,
            attestation: Vec::new(),
        })
    }

    /// The id of the signing key `document`, the current DID document of
    /// `did`, gives a node — [`Self::signing`] alone, for a reader that needs
    /// nothing else (a party sealing to the node's signing key). A key-role
    /// document's first `attestation` key, else its first `assertionMethod`;
    /// a document without key roles' first `assertionMethod`, else its first
    /// `authentication`.
    ///
    /// Unlike [`Self::from_document`], a key-role document without an
    /// `operational` key still answers: whether the node can authenticate is
    /// no concern of a reader of its signing key.
    ///
    /// # Errors
    /// [`NodeKeyError::NoSigningKey`] if the document lists no signing key.
    pub fn signing_from_document(did: &str, document: &Value) -> Result<String, NodeKeyError> {
        let first = |relationship: &str| -> Option<String> {
            document
                .get(relationship)?
                .as_array()?
                .iter()
                .find_map(entry_id)
                .map(|id| absolute(did, &id))
        };
        let signing = match document.get("keyRoles").filter(|r| r.is_object()) {
            Some(roles) => roles
                .get("attestation")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find_map(entry_id)
                .map(|id| absolute(did, &id))
                .or_else(|| first("assertionMethod")),
            None => first("assertionMethod").or_else(|| first("authentication")),
        };
        signing.ok_or_else(|| NodeKeyError::NoSigningKey(did.to_string()))
    }

    /// The ids a node minted by this workspace's `did:webvh` path has
    /// (`#key-0`, `#key-1`, `#sealed-transfer-0`): the fallback for a node
    /// whose own document it does not hold locally.
    pub fn conventional(did: &str) -> Self {
        Self {
            signing: format!("{did}#key-0"),
            authentication: format!("{did}#key-0"),
            key_agreement: Some(format!("{did}#key-1")),
            sealed_transfer: Some(format!("{did}#{SEALED_TRANSFER_FRAGMENT}")),
            attestation: Vec::new(),
        }
    }
}

/// The Ed25519 public key `document`, the DID document of `did`, publishes under
/// the verification method `id` — as `publicKeyMultibase`, or as an `OKP` /
/// `Ed25519` `publicKeyJwk` (how a `did:webs` publishes its keys). `id` may be
/// absolute or `#fragment`; the document's own ids may be either.
///
/// `None` when the document lists no such method or it holds no Ed25519 key.
pub fn ed25519_public_key(did: &str, document: &Value, id: &str) -> Option<[u8; 32]> {
    let wanted = absolute(did, id);
    let method = document
        .get("verificationMethod")?
        .as_array()?
        .iter()
        .find(|m| {
            m.get("id")
                .and_then(Value::as_str)
                .map(|i| absolute(did, i))
                == Some(wanted.clone())
        })?;
    if let Some(mb) = method.get("publicKeyMultibase").and_then(Value::as_str) {
        return crate::did_key::decode_ed25519_public_key_multibase(mb).ok();
    }
    let jwk = method.get("publicKeyJwk")?;
    if jwk.get("kty")?.as_str()? != "OKP" || jwk.get("crv")?.as_str()? != "Ed25519" {
        return None;
    }
    use base64::Engine as _;
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(jwk.get("x")?.as_str()?)
        .ok()?;
    <[u8; 32]>::try_from(x.as_slice()).ok()
}

/// The fragment of a DID URL, without the `#`.
pub fn fragment(id: &str) -> Option<&str> {
    id.split_once('#').map(|(_, f)| f)
}

/// A relationship entry's id: a reference, or an embedded method's `id`.
fn entry_id(entry: &Value) -> Option<String> {
    match entry {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o.get("id")?.as_str().map(str::to_string),
        _ => None,
    }
}

/// An id made absolute under `did`: a relationship may list `#fragment`.
fn absolute(did: &str, id: &str) -> String {
    match id.strip_prefix('#') {
        Some(fragment) => format!("{did}#{fragment}"),
        None => id.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// VTI-KEY-150: the signing key is read in either shape a document publishes
    /// it — multibase at `#key-0` on a did:webvh, a JWK under its own id on a
    /// did:webs — and nothing else is taken for it.
    #[test]
    fn vti_key_150_an_ed25519_key_is_read_as_multibase_or_jwk() {
        use base64::Engine as _;
        let public = [9u8; 32];
        let mb = crate::did_key::ed25519_multibase_pubkey(&public);
        let did = "did:webvh:QmScid:vtc.example";
        let webvh = json!({ "id": did, "verificationMethod": [
            { "id": "#key-0", "type": "Multikey", "publicKeyMultibase": mb } ] });
        assert_eq!(
            ed25519_public_key(did, &webvh, &format!("{did}#key-0")),
            Some(public)
        );
        assert_eq!(ed25519_public_key(did, &webvh, "#key-1"), None);

        let did = "did:webs:vtc.example:EAid";
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public);
        let webs = json!({ "id": did, "verificationMethod": [
            { "id": format!("{did}#DKey"), "type": "JsonWebKey",
              "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519", "x": x } },
            { "id": format!("{did}#XKey"), "type": "JsonWebKey",
              "publicKeyJwk": { "kty": "OKP", "crv": "X25519", "x": x } } ] });
        assert_eq!(ed25519_public_key(did, &webs, "#DKey"), Some(public));
        assert_eq!(ed25519_public_key(did, &webs, "#XKey"), None);
    }

    const DID: &str = "did:webvh:QmScid:vta.example";

    /// The shape `build_vta_did_document_with_sealed_transfer` publishes.
    fn webvh_vta_document() -> Value {
        json!({
            "id": DID,
            "verificationMethod": [
                { "id": format!("{DID}#key-0"), "type": "Multikey" },
                { "id": format!("{DID}#key-1"), "type": "Multikey" },
                { "id": format!("{DID}#sealed-transfer-0"), "type": "Multikey" },
            ],
            "authentication": [format!("{DID}#key-0")],
            "assertionMethod": [format!("{DID}#key-0"), format!("{DID}#sealed-transfer-0")],
            "keyAgreement": [format!("{DID}#key-1")],
        })
    }

    #[test]
    fn a_webvh_vta_document_gives_the_conventional_ids() {
        let ids = NodeKeyIds::from_document(DID, &webvh_vta_document()).unwrap();
        assert_eq!(ids, NodeKeyIds::conventional(DID));
    }

    #[test]
    fn a_document_without_a_sealed_transfer_key_has_none() {
        let mut doc = webvh_vta_document();
        doc["assertionMethod"] = json!([format!("{DID}#key-0")]);
        let ids = NodeKeyIds::from_document(DID, &doc).unwrap();
        assert_eq!(ids.signing, format!("{DID}#key-0"));
        assert_eq!(ids.sealed_transfer, None);
    }

    #[test]
    fn relative_ids_and_embedded_methods_are_made_absolute() {
        let doc = json!({
            "id": DID,
            "authentication": [{ "id": "#key-1", "type": "Multikey" }],
            "keyAgreement": ["#key-2"],
        });
        let ids = NodeKeyIds::from_document(DID, &doc).unwrap();
        assert_eq!(ids.signing, format!("{DID}#key-1"));
        assert_eq!(ids.authentication, format!("{DID}#key-1"));
        assert_eq!(
            ids.key_agreement.as_deref(),
            Some(format!("{DID}#key-2").as_str())
        );
    }

    #[test]
    fn a_key_role_document_is_read_by_role() {
        let did = "did:webs:host.example:EAid";
        let doc = json!({
            "id": did,
            "assertionMethod": ["#DAttest"],
            "authentication": ["#DOper"],
            "keyAgreement": ["#CMsg"],
            "keyRoles": {
                "attestation": ["#DAttest"],
                "operational": ["#DOper"],
                "messaging": ["#CMsg"],
            },
        });
        let ids = NodeKeyIds::from_document(did, &doc).unwrap();
        assert_eq!(ids.signing, format!("{did}#DAttest"));
        assert_eq!(ids.attestation, vec![format!("{did}#DAttest")]);
        assert_eq!(ids.authentication, format!("{did}#DOper"));
        assert_eq!(
            ids.key_agreement.as_deref(),
            Some(format!("{did}#CMsg").as_str())
        );
    }

    /// A key-role document as the `vta-key-roles` template shapes it: an
    /// Ed25519 and an ML-DSA-44 `attestation` key, an `operational` key and a
    /// `messaging` key.
    fn level_two_document(did: &str) -> Value {
        json!({
            "id": did,
            "assertionMethod": ["#DAttest", "#MlDsaAttest"],
            "authentication": ["#DOper"],
            "keyAgreement": ["#CMsg"],
            "keyRoles": {
                "attestation": ["#DAttest", "#MlDsaAttest"],
                "operational": ["#DOper"],
                "messaging": ["#CMsg"],
            },
        })
    }

    /// VTI-VTA-009, VTI-KEY-082: a sealed-transfer producer assertion tells
    /// the bundle's one recipient which node sealed it, asserting no decision
    /// about anyone's membership, standing, authority or status, so it is
    /// operational material: signed with the `operational` key, never an
    /// `attestation` key.
    #[test]
    fn vti_vta_009_sealed_transfer_is_operational() {
        let did = "did:webs:host.example:EAid";
        let ids = NodeKeyIds::from_document(did, &level_two_document(did)).unwrap();
        assert_eq!(
            ids.sealed_transfer.as_deref(),
            Some(format!("{did}#DOper").as_str())
        );
        assert_eq!(
            ids.sealed_transfer.as_deref(),
            Some(ids.authentication.as_str())
        );
        for attestation in &ids.attestation {
            assert_ne!(ids.sealed_transfer.as_ref(), Some(attestation));
            assert_ne!(&ids.authentication, attestation);
        }
    }

    /// VTI-KEY-080, VTI-KEY-103: every `attestation` key is listed, in
    /// document order, the post-quantum one included; `signing` stays the
    /// first.
    #[test]
    fn vti_key_103_every_attestation_key_is_listed() {
        let did = "did:webvh:QmScid:vta.example";
        let ids = NodeKeyIds::from_document(did, &level_two_document(did)).unwrap();
        assert_eq!(
            ids.attestation,
            vec![format!("{did}#DAttest"), format!("{did}#MlDsaAttest")]
        );
        assert_eq!(ids.signing, ids.attestation[0]);
    }

    /// VTI-KEY-081, VTI-VTA-009: a key-role document whose only candidate for
    /// operational material is an `attestation` key is refused, rather than
    /// that key being used to authenticate and seal.
    #[test]
    fn vti_key_081_a_key_role_document_without_an_operational_key_is_refused() {
        let did = "did:webs:host.example:EAid";
        for doc in [
            json!({
                "id": did,
                "assertionMethod": ["#DAttest"],
                "authentication": ["#DAttest"],
                "keyRoles": { "attestation": ["#DAttest"] },
            }),
            json!({
                "id": did,
                "assertionMethod": ["#DAttest"],
                "keyRoles": { "attestation": ["#DAttest"] },
            }),
        ] {
            assert_eq!(
                NodeKeyIds::from_document(did, &doc),
                Err(NodeKeyError::NoOperationalKey(did.to_string())),
                "{doc}"
            );
            // A reader of the signing key alone is not refused for it.
            assert_eq!(
                NodeKeyIds::signing_from_document(did, &doc).as_deref(),
                Ok(format!("{did}#DAttest").as_str()),
                "{doc}"
            );
        }
    }

    /// The signing key alone is the one [`NodeKeyIds::from_document`] gives.
    #[test]
    fn the_signing_key_alone_is_the_one_the_whole_mapping_gives() {
        for (did, doc) in [
            (DID, webvh_vta_document()),
            (
                "did:webs:host.example:EAid",
                level_two_document("did:webs:host.example:EAid"),
            ),
        ] {
            assert_eq!(
                NodeKeyIds::signing_from_document(did, &doc),
                Ok(NodeKeyIds::from_document(did, &doc).unwrap().signing),
                "{doc}"
            );
        }
    }

    /// A document without key roles binds nothing to `attestation`: its one
    /// signing key signs its attestation artefacts.
    #[test]
    fn a_document_without_key_roles_lists_no_attestation_key() {
        let ids = NodeKeyIds::from_document(DID, &webvh_vta_document()).unwrap();
        assert!(ids.attestation.is_empty());
    }

    #[test]
    fn a_document_with_no_signing_key_is_refused() {
        let doc = json!({ "id": DID, "keyAgreement": ["#key-1"] });
        assert!(matches!(
            NodeKeyIds::from_document(DID, &doc),
            Err(NodeKeyError::NoSigningKey(_))
        ));
    }
}
