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
//! | Purpose | Key-role identity (level 2 or 3) | Level 1 |
//! |---|---|---|
//! | attestation artefacts (credentials, status lists) | every `keyRoles.attestation` key, in document order | none listed: the one signing key signs them |
//! | signing (credentials, proofs) | `keyRoles.attestation[0]` | `assertionMethod[0]`, else `authentication[0]` |
//! | authentication (Trust Tasks, DIDComm, sessions) | `keyRoles.operational[0]`, and nothing else | `authentication[0]` |
//! | key agreement | `keyRoles.messaging[0]`, and nothing else | `keyAgreement[0]` |
//! | sealed-transfer producer assertion | the authentication (`operational`) key | the `assertionMethod` entry whose fragment is `sealed-transfer-0`, as a VTA's own `did:webvh` publishes it |
//!
//! A document is a key-role identity when it separates its keys by role —
//! binds a role other than `authenticator`, or declares level 2 or 3
//! ([`crate::key_assurance::separates_keys_by_role`], VTI-KEY-101) — the same
//! predicate a verifier judges the node's own signatures by. A level-1 position
//! never stands in for a role key: a key a level-1 document lists first may be
//! an `authenticator` or an `attestation` key, which sign no operational
//! material (VTI-KEY-081, VTI-VTA-009, VTI-KEY-234). In a level-1 document
//! (a persona DID's included) a key bound to `authenticator` — a passkey,
//! which signs no Data Integrity proof (VTI-KEY-155) — is never taken.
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
//! `operational` key. A key-role document with no `operational` key, or one
//! whose `operational` key is also bound to `attestation` or `authenticator`,
//! is refused ([`NodeKeyError::NoOperationalKey`]), and one with no
//! `messaging` key too ([`NodeKeyError::NoMessagingKey`]): nothing else is
//! used in their place. A reader that needs one role reads only that role
//! ([`NodeKeyIds::attestation_from_document`],
//! [`NodeKeyIds::operational_from_document`],
//! [`NodeKeyIds::messaging_from_document`]), so a missing `messaging` key
//! fails a receive path and nothing else ([`NodeKeyIds::for_sending`]). An
//! `update` key is no verification method of the
//! document (VTI-KEY-072), so no id here is one.

use serde_json::Value;

/// The verification-method ids a node's own document gives its keys.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct NodeKeyIds {
    /// The key that signs credentials and Data-Integrity proofs: a key-role
    /// identity's first `attestation` key. From [`Self::for_sending`], for a
    /// key-role identity that binds none, `<did>#` ([`NO_KEY_FRAGMENT`]),
    /// which names no key.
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
        "the DID document of {0} separates its keys by role but binds no `operational` key that \
         is not also an `attestation` or `authenticator` key"
    )]
    NoOperationalKey(String),
    /// A key-role document binds no `attestation` key to sign attestation
    /// artefacts with. Its first `assertionMethod` entry is never taken
    /// instead (VTI-KEY-080, VTI-VTA-009).
    #[error("the DID document of {0} separates its keys by role but binds no `attestation` key")]
    NoAttestationKey(String),
    /// A key-role document binds no `messaging` key to receive with. Its
    /// first `keyAgreement` entry is never taken instead (VTI-KEY-081).
    #[error("the DID document of {0} separates its keys by role but binds no `messaging` key")]
    NoMessagingKey(String),
    /// The document's `keyRoles` or `keyAssurance` cannot be read, so whether
    /// it separates its keys by role cannot be told: refused, never read as
    /// level 1.
    #[error("the DID document of {0} has a malformed `{1}`")]
    Malformed(String, &'static str),
}

/// The fragment of the id [`NodeKeyIds::for_sending`] gives
/// [`NodeKeyIds::signing`] for a key-role identity that binds no
/// `attestation` key: empty, so `<did>#` names no key and anything signing
/// with it fails closed.
pub const NO_KEY_FRAGMENT: &str = "";

/// The sealed-transfer key's fragment in a VTA's own `did:webvh`.
pub const SEALED_TRANSFER_FRAGMENT: &str = "sealed-transfer-0";

impl NodeKeyIds {
    /// The ids `document`, the current DID document of `did`, gives a node's
    /// keys (see the module documentation).
    ///
    /// # Errors
    /// - [`NodeKeyError::NoSigningKey`] if the document lists no signing key.
    /// - [`NodeKeyError::NoOperationalKey`] / [`NodeKeyError::NoMessagingKey`]
    ///   / [`NodeKeyError::NoAttestationKey`] if a document that separates its
    ///   keys by role binds no usable `operational` / `messaging` /
    ///   `attestation` key.
    /// - [`NodeKeyError::Malformed`] if its `keyRoles` or `keyAssurance`
    ///   cannot be read.
    pub fn from_document(did: &str, document: &Value) -> Result<Self, NodeKeyError> {
        let mut ids = Self::for_sending(did, document)?;
        ids.key_agreement = Self::messaging_from_document(did, document)?;
        ids.signing = Self::signing_from_document(did, document)?;
        Ok(ids)
    }

    /// [`Self::from_document`] for a node that authenticates and sends, whose
    /// other roles may be missing. A key-role identity that binds no
    /// `messaging` key answers with [`Self::key_agreement`] `None`, and one
    /// that binds no `attestation` key with an empty [`Self::attestation`]
    /// and a [`Self::signing`] that names no key ([`NO_KEY_FRAGMENT`]: the DID
    /// with an empty fragment, which no minting path gives a key), where
    /// [`Self::from_document`] refuses either. Neither is licence to take
    /// another key: a receive path asks [`Self::messaging_from_document`] and
    /// an attesting one [`Self::signing_from_document`], which name the
    /// missing role ([`NodeKeyError::NoMessagingKey`],
    /// [`NodeKeyError::NoAttestationKey`]); anything that signs with the empty
    /// id fails closed, finding no key.
    ///
    /// # Errors
    /// As [`Self::from_document`], except [`NodeKeyError::NoMessagingKey`] and
    /// [`NodeKeyError::NoAttestationKey`].
    pub fn for_sending(did: &str, document: &Value) -> Result<Self, NodeKeyError> {
        let authentication = Self::operational_in_use(did, document)?;
        let attestation = Self::attestation_from_document(did, document)?;
        let signing = match Self::signing_from_document(did, document) {
            Ok(signing) => signing,
            Err(NodeKeyError::NoAttestationKey(_)) => format!("{did}#{NO_KEY_FRAGMENT}"),
            Err(e) => return Err(e),
        };
        let key_agreement = match Self::messaging_from_document(did, document) {
            Ok(key_agreement) => key_agreement,
            Err(NodeKeyError::NoMessagingKey(_)) => None,
            Err(e) => return Err(e),
        };
        let sealed_transfer = if separates(did, document)? {
            // The producer assertion is operational material (VTI-KEY-082).
            Some(authentication.clone())
        } else {
            document
                .get("assertionMethod")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(entry_id)
                .map(|id| absolute(did, &id))
                .find(|id| fragment(id) == Some(SEALED_TRANSFER_FRAGMENT))
        };
        Ok(Self {
            signing,
            authentication,
            key_agreement,
            sealed_transfer,
            attestation,
        })
    }

    /// The keys `document` binds to `attestation`, in document order — all a
    /// reader that signs attestation artefacts needs, whatever else the
    /// identity lacks. Empty for a level-1 document, whose one signing key
    /// ([`Self::signing_from_document`]) signs them.
    ///
    /// # Errors
    /// [`NodeKeyError::Malformed`] if its `keyRoles` or `keyAssurance` cannot
    /// be read.
    pub fn attestation_from_document(
        did: &str,
        document: &Value,
    ) -> Result<Vec<String>, NodeKeyError> {
        Ok(if separates(did, document)? {
            role_keys(did, document, "attestation")
        } else {
            Vec::new()
        })
    }

    /// The key a node signs its operational material with (Trust Tasks,
    /// DIDComm, sessions, sealed-transfer assertions): a key-role identity's
    /// `operational` key and nothing else — never an `attestation` key
    /// (VTI-KEY-081, VTI-KEY-082, VTI-VTA-009), never an `authenticator` key
    /// (VTI-KEY-155, VTI-KEY-234), never whatever `authentication` lists
    /// first; a level-1 document's first `authentication` entry that is not
    /// an `authenticator` key, else its signing key.
    ///
    /// The first one listed, also where the document marks it as revoked or
    /// expired: a node that holds one key and reads only its name here must not
    /// take the name of another. A node that looks its key up by the name takes
    /// it from [`Self::for_sending`].
    ///
    /// # Errors
    /// [`NodeKeyError::NoOperationalKey`] for a key-role identity without a
    /// usable `operational` key; [`NodeKeyError::NoSigningKey`] for a level-1
    /// document with no key at all; [`NodeKeyError::Malformed`].
    pub fn operational_from_document(did: &str, document: &Value) -> Result<String, NodeKeyError> {
        let authenticator = role_keys(did, document, "authenticator");
        if separates(did, document)? {
            let attestation = role_keys(did, document, "attestation");
            return role_keys(did, document, "operational")
                .into_iter()
                .next()
                .filter(|id| !attestation.contains(id) && !authenticator.contains(id))
                .ok_or_else(|| NodeKeyError::NoOperationalKey(did.to_string()));
        }
        match first(did, document, "authentication", &authenticator) {
            Some(id) => Ok(id),
            None => Self::signing_from_document(did, document),
        }
    }

    /// [`Self::operational_from_document`], passing over a key the document
    /// marks as revoked or expired for the next one of its type that
    /// [`Self::authentication_keys`] gives: a verifier refuses what an ended key
    /// signs. Where there is none the ended key is named, so the peer's refusal
    /// names it too, where no key at all would hide the cause.
    fn operational_in_use(did: &str, document: &Value) -> Result<String, NodeKeyError> {
        let named = Self::operational_from_document(did, document)?;
        if !ended_keys(did, document).contains(&named) {
            return Ok(named);
        }
        let of_type = key_type(did, document, &named);
        Ok(Self::authentication_keys(did, document)?
            .into_iter()
            .find(|id| key_type(did, document, id) == of_type)
            .unwrap_or(named))
    }

    /// Every key `document` lets its subject authenticate with, in document
    /// order: a key-role identity's `operational` keys, never one also bound
    /// to `attestation` or `authenticator`; a level-1 document's
    /// `authentication` entries that are not `authenticator` keys. A key the
    /// document marks as revoked or expired is left out, as a verifier refuses
    /// it. For a holder of some of the keys, which during a rotation need not be the
    /// first. Empty when it lists none: a signing key does not stand in.
    ///
    /// # Errors
    /// [`NodeKeyError::Malformed`] if its `keyRoles` or `keyAssurance` cannot
    /// be read.
    pub fn authentication_keys(did: &str, document: &Value) -> Result<Vec<String>, NodeKeyError> {
        let ended = ended_keys(did, document);
        let mut keys = Self::listed_for_authentication(did, document)?;
        keys.retain(|id| !ended.contains(id));
        Ok(keys)
    }

    /// The keys [`Self::authentication_keys`] leaves out only because the
    /// document marks them as revoked or expired: why a holder of one of them
    /// has nothing to sign with.
    ///
    /// # Errors
    /// As [`Self::authentication_keys`].
    pub fn ended_authentication_keys(
        did: &str,
        document: &Value,
    ) -> Result<Vec<String>, NodeKeyError> {
        let ended = ended_keys(did, document);
        let mut keys = Self::listed_for_authentication(did, document)?;
        keys.retain(|id| ended.contains(id));
        Ok(keys)
    }

    /// [`Self::authentication_keys`], those that have ended included.
    fn listed_for_authentication(did: &str, document: &Value) -> Result<Vec<String>, NodeKeyError> {
        let mut never = role_keys(did, document, "authenticator");
        let mut keys = if separates(did, document)? {
            never.extend(role_keys(did, document, "attestation"));
            role_keys(did, document, "operational")
        } else {
            document
                .get("authentication")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(entry_id)
                .map(|id| absolute(did, &id))
                .collect()
        };
        keys.retain(|id| !never.contains(id));
        Ok(keys)
    }

    /// The key a node receives with (key agreement): a key-role identity's
    /// `messaging` key and nothing else — its first `keyAgreement` entry is
    /// never taken instead (VTI-KEY-081); a level-1 document's first
    /// `keyAgreement` entry, `None` if it lists none.
    ///
    /// # Errors
    /// [`NodeKeyError::NoMessagingKey`] for a key-role identity that binds no
    /// `messaging` key; [`NodeKeyError::Malformed`].
    pub fn messaging_from_document(
        did: &str,
        document: &Value,
    ) -> Result<Option<String>, NodeKeyError> {
        if separates(did, document)? {
            return role_keys(did, document, "messaging")
                .into_iter()
                .next()
                .map(Some)
                .ok_or_else(|| NodeKeyError::NoMessagingKey(did.to_string()));
        }
        Ok(first(did, document, "keyAgreement", &[]))
    }

    /// The id of the signing key `document`, the current DID document of
    /// `did`, gives a node — [`Self::signing`] alone, for a reader that needs
    /// nothing else (a party sealing to the node's signing key). A key-role
    /// identity's first `attestation` key and nothing else; a level-1
    /// document's first `assertionMethod`, else its first `authentication`.
    /// A key bound to `authenticator` is never taken.
    ///
    /// Unlike [`Self::from_document`], a key-role document without an
    /// `operational` or `messaging` key still answers: whether the node can
    /// authenticate is no concern of a reader of its signing key.
    ///
    /// # Errors
    /// [`NodeKeyError::NoAttestationKey`] for a key-role identity that binds
    /// no `attestation` key; [`NodeKeyError::NoSigningKey`] if a level-1
    /// document lists no signing key; [`NodeKeyError::Malformed`] if its
    /// `keyRoles` or `keyAssurance` cannot be read.
    pub fn signing_from_document(did: &str, document: &Value) -> Result<String, NodeKeyError> {
        let authenticator = role_keys(did, document, "authenticator");
        let first = |relationship: &str| -> Option<String> {
            document
                .get(relationship)?
                .as_array()?
                .iter()
                .filter_map(entry_id)
                .map(|id| absolute(did, &id))
                .find(|id| !authenticator.contains(id))
        };
        let signing = if separates(did, document)? {
            // The attestation key or nothing: never whatever `assertionMethod`
            // lists first (VTI-KEY-080, VTI-VTA-009).
            return role_keys(did, document, "attestation")
                .into_iter()
                .next()
                .ok_or_else(|| NodeKeyError::NoAttestationKey(did.to_string()));
        } else {
            first("assertionMethod").or_else(|| first("authentication"))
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

/// Whether `document` separates its keys by role
/// ([`crate::key_assurance::separates_keys_by_role`]).
fn separates(did: &str, document: &Value) -> Result<bool, NodeKeyError> {
    use crate::key_assurance::RoleSeparationError;
    crate::key_assurance::separates_keys_by_role(document).map_err(|e| match e {
        RoleSeparationError::MalformedKeyRoles => {
            NodeKeyError::Malformed(did.to_string(), "keyRoles")
        }
        _ => NodeKeyError::Malformed(did.to_string(), "keyAssurance"),
    })
}

/// The first entry of `relationship` in `document`, made absolute under
/// `did`, that is not in `skip`.
fn first(did: &str, document: &Value, relationship: &str, skip: &[String]) -> Option<String> {
    document
        .get(relationship)?
        .as_array()?
        .iter()
        .filter_map(entry_id)
        .map(|id| absolute(did, &id))
        .find(|id| !skip.contains(id))
}

/// The absolute ids `document` binds to `role`, in document order.
fn role_keys(did: &str, document: &Value, role: &str) -> Vec<String> {
    document
        .get("keyRoles")
        .and_then(|r| r.get(role))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(entry_id)
        .map(|id| absolute(did, &id))
        .collect()
}

/// The ids of the methods `document` marks as revoked, or as expired by now,
/// where it declares them or embeds them in `authentication`. Read as a
/// verifier reads them (`trust_task_proof::has_ended`): any `revoked` counts,
/// and an `expires` that is not a time.
fn ended_keys(did: &str, document: &Value) -> Vec<String> {
    let ended = |method: &&Value| {
        method.get("revoked").is_some_and(|v| !v.is_null())
            || method
                .get("expires")
                .filter(|v| !v.is_null())
                .is_some_and(|at| {
                    at.as_str()
                        .and_then(|at| affinidi_time::parse_rfc3339(at).ok())
                        .is_none_or(|at| at <= affinidi_time::now())
                })
    };
    ["verificationMethod", "authentication"]
        .iter()
        .filter_map(|list| document.get(list)?.as_array())
        .flatten()
        .filter(ended)
        .filter_map(entry_id)
        .map(|id| absolute(did, &id))
        .collect()
}

/// The type of the key `document` publishes as `id`, where its
/// `publicKeyMultibase` says it.
fn key_type(did: &str, document: &Value, id: &str) -> Option<crate::keys::KeyType> {
    ["verificationMethod", "authentication"]
        .iter()
        .filter_map(|list| document.get(list)?.as_array())
        .flatten()
        .find(|m| m.is_object() && entry_id(m).is_some_and(|i| absolute(did, &i) == id))?
        .get("publicKeyMultibase")?
        .as_str()
        .and_then(crate::keys::KeyType::from_public_multibase)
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

    /// VTI-KEY-081, VTI-KEY-234: a key-role identity's authentication key is
    /// its `operational` key and nothing else — not the first
    /// `authentication` entry, which here is an `authenticator` passkey.
    #[test]
    fn vti_key_081_a_key_role_identity_never_falls_back_to_a_position() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "assertionMethod": ["#a"],
            "authentication": ["#authn", "#other"],
            "keyAgreement": ["#x"],
            "keyRoles": { "attestation": ["#a"], "authenticator": ["#authn"], "messaging": ["#x"] },
        });
        assert_eq!(
            NodeKeyIds::from_document(did, &doc),
            Err(NodeKeyError::NoOperationalKey(did.to_string()))
        );
    }

    /// VTI-KEY-101: a document that declares level 2 without `keyRoles` is a
    /// key-role identity, judged by role — so it has no `operational` key —
    /// not a level-1 document read by position.
    #[test]
    fn vti_key_101_a_declared_level_2_without_roles_is_read_by_role() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "keyAssurance": { "level": 2 },
            "assertionMethod": ["#key-0"],
            "authentication": ["#key-0"],
            "keyAgreement": ["#key-1"],
        });
        assert_eq!(
            NodeKeyIds::from_document(did, &doc),
            Err(NodeKeyError::NoOperationalKey(did.to_string()))
        );
        assert!(crate::key_assurance::separates_keys_by_role(&doc).unwrap());
    }

    /// VTI-KEY-081: a key-role identity receives with its `messaging` key
    /// only; its first `keyAgreement` entry is never taken instead.
    #[test]
    fn vti_key_081_a_key_role_identity_without_a_messaging_key_is_refused() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "assertionMethod": ["#a"],
            "authentication": ["#op"],
            "keyAgreement": ["#x"],
            "keyRoles": { "attestation": ["#a"], "operational": ["#op"] },
        });
        assert_eq!(
            NodeKeyIds::from_document(did, &doc),
            Err(NodeKeyError::NoMessagingKey(did.to_string()))
        );
        assert_eq!(
            NodeKeyIds::messaging_from_document(did, &doc),
            Err(NodeKeyError::NoMessagingKey(did.to_string()))
        );
    }

    /// Only a receive path needs the `messaging` key: a key-role identity
    /// with `operational` and `attestation` keys and no `messaging` key still
    /// attests and signs, and only receive-key selection refuses it, naming
    /// the missing role.
    #[test]
    fn a_missing_messaging_key_fails_only_the_receive_path() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "assertionMethod": ["#a"],
            "authentication": ["#op"],
            "keyRoles": { "attestation": ["#a"], "operational": ["#op"] },
        });
        assert_eq!(
            NodeKeyIds::attestation_from_document(did, &doc),
            Ok(vec![format!("{did}#a")])
        );
        assert_eq!(
            NodeKeyIds::signing_from_document(did, &doc),
            Ok(format!("{did}#a"))
        );
        assert_eq!(
            NodeKeyIds::operational_from_document(did, &doc),
            Ok(format!("{did}#op"))
        );
        let sending = NodeKeyIds::for_sending(did, &doc).unwrap();
        assert_eq!(sending.authentication, format!("{did}#op"));
        assert_eq!(sending.sealed_transfer, Some(format!("{did}#op")));
        assert_eq!(sending.attestation, vec![format!("{did}#a")]);
        assert_eq!(sending.key_agreement, None);
        assert_eq!(
            NodeKeyIds::messaging_from_document(did, &doc),
            Err(NodeKeyError::NoMessagingKey(did.to_string()))
        );
        assert_eq!(
            NodeKeyIds::from_document(did, &doc),
            Err(NodeKeyError::NoMessagingKey(did.to_string()))
        );
    }

    /// VTI-KEY-080, VTI-VTA-009: a key-role identity signs attestation
    /// artefacts with its `attestation` key or not at all — never its first
    /// `assertionMethod` entry — and lacking one does not stop it
    /// authenticating with its `operational` key.
    #[test]
    fn a_key_role_identity_without_an_attestation_key_signs_no_artefact() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "assertionMethod": ["#op"],
            "authentication": ["#op"],
            "keyAgreement": ["#x"],
            "keyRoles": { "operational": ["#op"], "messaging": ["#x"] },
        });
        let refused = NodeKeyError::NoAttestationKey(did.to_string());
        assert_eq!(
            NodeKeyIds::signing_from_document(did, &doc),
            Err(refused.clone())
        );
        assert_eq!(NodeKeyIds::from_document(did, &doc), Err(refused));
        assert_eq!(
            NodeKeyIds::attestation_from_document(did, &doc),
            Ok(Vec::new())
        );
        let sending = NodeKeyIds::for_sending(did, &doc).unwrap();
        assert_eq!(sending.authentication, format!("{did}#op"));
        assert_eq!(sending.key_agreement, Some(format!("{did}#x")));
        assert_eq!(sending.signing, format!("{did}#"), "names no key");
        assert!(sending.attestation.is_empty());
    }

    /// VTI-KEY-074: a role identifier the reader does not know is ignored —
    /// it neither makes a level-1 document a key-role identity nor is read.
    #[test]
    fn vti_key_074_an_unknown_role_is_ignored() {
        let mut doc = webvh_vta_document();
        doc["keyRoles"] = json!({ "org.example.future": ["#key-0"] });
        assert!(!crate::key_assurance::separates_keys_by_role(&doc).unwrap());
        assert_eq!(
            NodeKeyIds::from_document(DID, &doc),
            Ok(NodeKeyIds::conventional(DID))
        );
    }

    /// The per-role readers agree with the whole mapping.
    #[test]
    fn the_per_role_readers_agree_with_the_whole_mapping() {
        for (did, doc) in [
            (DID, webvh_vta_document()),
            (
                "did:webs:host.example:EAid",
                level_two_document("did:webs:host.example:EAid"),
            ),
        ] {
            let ids = NodeKeyIds::from_document(did, &doc).unwrap();
            assert_eq!(NodeKeyIds::for_sending(did, &doc).unwrap(), ids);
            assert_eq!(
                NodeKeyIds::operational_from_document(did, &doc).unwrap(),
                ids.authentication
            );
            assert_eq!(
                NodeKeyIds::messaging_from_document(did, &doc).unwrap(),
                ids.key_agreement
            );
            assert_eq!(
                NodeKeyIds::attestation_from_document(did, &doc).unwrap(),
                ids.attestation
            );
        }
    }

    /// VTI-KEY-155, VTI-KEY-234: an `operational` key that is also bound to
    /// `authenticator` or `attestation` is not used for operational material.
    #[test]
    fn an_operational_key_shared_with_another_role_is_refused() {
        let did = "did:webvh:QmScid:host.example";
        for other in ["authenticator", "attestation"] {
            let mut doc = json!({
                "id": did,
                "assertionMethod": ["#a"],
                "authentication": ["#op"],
                "keyAgreement": ["#x"],
                "keyRoles": { "operational": ["#op"], "messaging": ["#x"] },
            });
            doc["keyRoles"][other] = json!(["#op"]);
            assert_eq!(
                NodeKeyIds::from_document(did, &doc),
                Err(NodeKeyError::NoOperationalKey(did.to_string())),
                "{other}"
            );
        }
    }

    /// What a node signs with passes over a key marked as revoked or expired for
    /// the next one of its type, at either level; one that expires later stays.
    /// With nothing else listed, the ended one is still named.
    #[test]
    fn an_ended_operational_key_is_passed_over() {
        let did = "did:webvh:QmScid:host.example";
        let method = |id: &str, key: &str| json!({ "id": id, "type": "Multikey", "publicKeyMultibase": key });
        let multibase = |t: crate::keys::KeyType, len: usize| {
            let bytes = [t.multicodec_public(), &vec![7; len]].concat();
            multibase::encode(multibase::Base::Base58Btc, bytes)
        };
        let ed = multibase(crate::keys::KeyType::Ed25519, 32);
        let pq = multibase(crate::keys::KeyType::MlDsa65, 1952);
        for (member, at, ended) in [
            ("revoked", "2026-01-01T00:00:00Z", true),
            ("expires", "2026-01-01T00:00:00Z", true),
            ("expires", "9999-01-01T00:00:00Z", false),
        ] {
            for level in [1, 2] {
                let case = format!("{member} {at}, level {level}");
                let mut old = method("#old", &ed);
                old[member] = json!(at);
                let document = |listed: Value| {
                    let mut doc = json!({
                        "id": did,
                        "verificationMethod": [old, method("#pq", &pq), method("#new", &ed)],
                        "authentication": listed,
                        "assertionMethod": ["#old"],
                    });
                    if level == 2 {
                        doc["keyRoles"] = json!({ "attestation": ["#a"], "operational": listed });
                    }
                    doc
                };
                let signs_with = |doc: &Value| {
                    NodeKeyIds::operational_in_use(did, doc).map(|id| id.replace(did, ""))
                };
                let doc = document(json!(["#old", "#pq", "#new"]));
                let want = if ended { "#new" } else { "#old" };
                assert_eq!(signs_with(&doc), Ok(want.to_string()), "{case}");
                // A node that only names the key it holds never takes another's.
                assert_eq!(
                    NodeKeyIds::operational_from_document(did, &doc),
                    Ok(format!("{did}#old")),
                    "{case}"
                );
                let passed_over = NodeKeyIds::ended_authentication_keys(did, &doc).unwrap();
                assert_eq!(passed_over == [format!("{did}#old")], ended, "{case}");

                let doc = document(json!(["#old", "#pq"]));
                assert_eq!(signs_with(&doc), Ok("#old".to_string()), "{case}");
            }
        }
    }

    /// The next key is never one that is also an `attestation` key.
    #[test]
    fn passing_over_an_ended_key_never_reaches_a_key_of_another_role() {
        let did = "did:webvh:QmScid:host.example";
        let doc = json!({
            "id": did,
            "verificationMethod": [{ "id": "#old", "revoked": "2026-01-01T00:00:00Z" }],
            "authentication": ["#old", "#a"],
            "keyRoles": { "attestation": ["#a"], "operational": ["#old", "#a"] },
        });
        assert_eq!(
            NodeKeyIds::operational_in_use(did, &doc),
            Ok(format!("{did}#old"))
        );
    }

    /// A persona DID binds `authenticator` alone (VTI-KEY-191): it is read as
    /// level 1, by position, but its passkey is never taken (VTI-KEY-155).
    #[test]
    fn a_persona_document_is_level_1_and_its_passkey_is_never_taken() {
        let did = "did:webvh:QmScid:alice.example";
        let doc = json!({
            "id": did,
            "authentication": ["#passkey-1", "#key-0"],
            "keyAgreement": ["#key-1"],
            "keyRoles": { "authenticator": ["#passkey-1"] },
        });
        let ids = NodeKeyIds::from_document(did, &doc).unwrap();
        assert_eq!(ids.authentication, format!("{did}#key-0"));
        assert_eq!(ids.signing, format!("{did}#key-0"));
        assert_eq!(ids.key_agreement, Some(format!("{did}#key-1")));
        assert!(ids.attestation.is_empty());
    }

    /// An unreadable `keyRoles` or `keyAssurance` is refused, never read as a
    /// level-1 document.
    #[test]
    fn malformed_roles_or_declaration_are_refused() {
        let did = "did:webvh:QmScid:host.example";
        for (member, value) in [
            ("keyRoles", json!(["#op"])),
            ("keyAssurance", json!({ "level": 7 })),
        ] {
            let mut doc = webvh_vta_document();
            doc["id"] = json!(did);
            doc[member] = value;
            assert_eq!(
                NodeKeyIds::from_document(did, &doc),
                Err(NodeKeyError::Malformed(did.to_string(), member)),
                "{member}"
            );
            assert_eq!(
                NodeKeyIds::signing_from_document(did, &doc),
                Err(NodeKeyError::Malformed(did.to_string(), member)),
                "{member}"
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
