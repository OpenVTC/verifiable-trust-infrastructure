//! The document renderer: role keys → `verificationMethod`, the verification
//! relationships, top-level `keyRoles` and `keyAssurance`, and CID `revoked`
//! (VTI-KEY-090 – 096, 126, 127, 150, 197, 198; CONVENTIONS §2.1, §9.1, §15).
//!
//! The renderer writes the key-bearing parts of a document from the roles the
//! VTA holds, never from a template (CONVENTIONS §15), and leaves every other
//! member (services, `alsoKnownAs`, …) as it found them. What it emits passes
//! [`crate::check_key_role_identity`] and establishes, through
//! `vta_sdk::key_assurance`, the level it declares wherever the method's facts
//! support that level.
//!
//! **Algorithms.** Every algorithm CONVENTIONS §2.2 lets a role use is
//! rendered: Ed25519, P-256, ML-DSA-44, -65 and -87 for the signing roles, as
//! `Multikey` under their multicodec, and X25519 and ML-KEM-1024 for
//! `messaging` (`vta/dids/_shared/0.4` CONVENTIONS §2.2). A role may hold
//! several, which sign as a proof set (CONVENTIONS §14). An X-Wing
//! key-agreement method (`XWingKeyAgreementKey2026`) is not a role key, so the
//! renderer refuses it rather than publish a method no role binds.

use std::collections::BTreeSet;

use multibase::Base;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use vta_sdk::key_assurance::{KeyAssuranceLevel, RecoveryCommitment};
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::registry::{self, RELATIONSHIPS};

/// The term definition of `keyRoles` (VTI-KEY-096).
pub fn key_roles_term() -> Value {
    json!({
        "@id": "https://w3id.org/vti#keyRoles",
        "@container": "@index",
        "@type": "@id"
    })
}

/// The term definition of `keyAssurance` (VTI-KEY-198).
pub fn key_assurance_term() -> Value {
    json!({ "@id": "https://w3id.org/vti#keyAssurance", "@type": "@json" })
}

/// The Multikey context, which also defines CID `revoked`.
pub const MULTIKEY_CONTEXT: &str = "https://w3id.org/security/multikey/v1";

/// The longest `publicKeyMultibase` used verbatim as a fragment. A classical
/// key's (48 – 50 characters) is; an ML-DSA key's (1 700 – 2 700) is not, and
/// gets the digest form instead (see [`fragment_for`]).
const MAX_VERBATIM_FRAGMENT: usize = 64;

/// One key in one role, as the VTA holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleKey {
    /// Its role.
    pub role: IdentityKeyRole,
    /// Its algorithm.
    pub key_type: KeyType,
    /// The raw public key: 32 bytes for Ed25519 and X25519, the 33-byte
    /// compressed point for P-256, the FIPS 204 encoding for ML-DSA.
    pub public_key: Vec<u8>,
}

/// A key revoked for compromise, kept in `verificationMethod` with `revoked`
/// for the identity's life (VTI-KEY-126, VTI-KEY-127; CONVENTIONS §9.1). A
/// retired key is not one of these: it leaves the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedKey {
    /// Its algorithm.
    pub key_type: KeyType,
    /// The raw public key, as for [`RoleKey::public_key`].
    pub public_key: Vec<u8>,
    /// `compromisedSince`, published as `revoked`.
    pub compromised_since: SystemTime,
}

/// The level to declare (VTI-KEY-197). Level 1 binds no role, so there is no
/// variant for it: a level-1 document is not rendered from roles.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Assurance {
    /// Level 2.
    RoleSeparated,
    /// Level 3, with the recovery commitment as the method writes it.
    Recoverable(RecoveryCommitment),
}

impl Assurance {
    /// The level declared.
    pub fn level(&self) -> KeyAssuranceLevel {
        match self {
            Self::RoleSeparated => KeyAssuranceLevel::RoleSeparated,
            Self::Recoverable(_) => KeyAssuranceLevel::Recoverable,
        }
    }
}

/// What the renderer refuses. Every case is a request whose result would break
/// CONVENTIONS §2; none is repaired.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RenderError {
    /// The document is not an object with a string `id`.
    #[error("the document is not an object with a string `id`")]
    NotADocument,
    /// A role this build does not register (VTI-KEY-074).
    #[error("role `{0}` is not registered")]
    UnregisteredRole(IdentityKeyRole),
    /// `update` is the method's change authority, never a verification method
    /// (VTI-KEY-093).
    #[error("role `{0}` is never a verification method")]
    NotAVerificationMethod(IdentityKeyRole),
    /// `authenticator` on a service identity (VTI-KEY-154; CONVENTIONS §16).
    #[error("role `{0}` is not permitted on a service identity")]
    NotOnServiceIdentity(IdentityKeyRole),
    /// An algorithm that does not suit the role (CONVENTIONS §2.2):
    /// `vta/dids:unsupportedKeyType`.
    #[error("key type `{key_type}` cannot serve role `{role}`")]
    UnsupportedKeyType {
        /// The role.
        role: IdentityKeyRole,
        /// The algorithm.
        key_type: KeyType,
    },
    /// A public key of the wrong length or form for its algorithm.
    #[error("the public key is not a valid `{0}` public key")]
    MalformedPublicKey(KeyType),
    /// The same public key twice — in two roles, twice in one, or both bound
    /// and revoked (VTI-KEY-071).
    #[error("a public key appears more than once")]
    KeyReused,
    /// A revoked key's `compromisedSince` that RFC 3339 cannot state (a year
    /// outside 0000–9999).
    #[error("a revoked key's compromise time is out of RFC 3339's range")]
    RevokedTimeOutOfRange,
    /// No key in any role that is a verification method.
    #[error("no role key to render")]
    NoKeys,
    /// A recovery commitment that is empty, or a threshold `t` with `t < 2` or
    /// `t ≥` the number of members (VTI-KEY-197, VTI-KEY-210).
    #[error("the recovery commitment is malformed")]
    BadRecoveryCommitment,
}

impl RenderError {
    /// The family error code, where the refusal has one of its own; the rest
    /// are the caller's request breaking CONVENTIONS §2.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::UnsupportedKeyType { .. } => Some(crate::UNSUPPORTED_KEY_TYPE),
            _ => None,
        }
    }
}

/// The SDK key type, and so its codec table, of a generated key type. `None` for a value this
/// build has no codec for, which is refused rather than encoded under a guess.
pub fn sdk_key_type(key_type: KeyType) -> Option<vta_sdk::keys::KeyType> {
    use vta_sdk::keys::KeyType as K;
    Some(match key_type {
        KeyType::Ed25519 => K::Ed25519,
        KeyType::X25519 => K::X25519,
        KeyType::P256 => K::P256,
        KeyType::Mldsa44 => K::MlDsa44,
        KeyType::Mldsa65 => K::MlDsa65,
        KeyType::Mldsa87 => K::MlDsa87,
        KeyType::Mlkem1024 => K::MlKem1024,
        KeyType::Mlkem768x25519 => K::MlKem768X25519,
        _ => return None,
    })
}

/// The generated key type a Multikey `publicKeyMultibase` declares, by its
/// multicodec; `None` when it is not multibase or its codec is not one of the
/// five.
pub fn key_type_of_multikey(public_key_multibase: &str) -> Option<KeyType> {
    use vta_sdk::keys::KeyType as K;
    Some(match K::from_public_multibase(public_key_multibase)? {
        K::Ed25519 => KeyType::Ed25519,
        K::X25519 => KeyType::X25519,
        K::P256 => KeyType::P256,
        K::MlDsa44 => KeyType::Mldsa44,
        K::MlDsa65 => KeyType::Mldsa65,
        K::MlDsa87 => KeyType::Mldsa87,
        K::MlKem1024 => KeyType::Mlkem1024,
        K::MlKem768X25519 => KeyType::Mlkem768x25519,
        _ => return None,
    })
}

fn well_formed(key_type: KeyType, key: &[u8]) -> bool {
    match key_type {
        KeyType::Ed25519 | KeyType::X25519 => key.len() == 32,
        KeyType::P256 => key.len() == 33 && matches!(key[0], 0x02 | 0x03),
        KeyType::Mldsa44 => key.len() == 1312,
        KeyType::Mldsa65 => key.len() == 1952,
        KeyType::Mldsa87 => key.len() == 2592,
        KeyType::Mlkem1024 => key.len() == 1568,
        // The ML-KEM-768 encapsulation key and the X25519 public key
        // (keys/_shared/0.5 §10.1).
        KeyType::Mlkem768x25519 => key.len() == 1216,
        _ => false,
    }
}

/// The multicodec-prefixed public key, the bytes a Multikey carries.
fn prefixed(key_type: KeyType, key: &[u8]) -> Result<Vec<u8>, RenderError> {
    let codec = sdk_key_type(key_type).ok_or(RenderError::MalformedPublicKey(key_type))?;
    if !well_formed(key_type, key) {
        return Err(RenderError::MalformedPublicKey(key_type));
    }
    let mut out = codec.multicodec_public().to_vec();
    out.extend_from_slice(key);
    Ok(out)
}

/// The `publicKeyMultibase` of a key: `z` + base58btc(multicodec ‖ key).
pub fn public_key_multibase(key_type: KeyType, key: &[u8]) -> Result<String, RenderError> {
    Ok(multibase::encode(Base::Base58Btc, prefixed(key_type, key)?))
}

/// The fragment of a key's verification method, derived from the key and
/// from nothing else (VTI-KEY-150): it names no role, position or deployment,
/// and cannot be reissued under other material.
///
/// A classical key's fragment is its `publicKeyMultibase`, as the VTI
/// specification's example shows. An ML-DSA key's multibase is 1 700 – 2 700
/// characters, too long for a DID URL many resolvers accept, so its fragment is
/// the base58btc multihash (SHA2-256) of the same multicodec-prefixed bytes —
/// still a function of the key alone.
pub fn fragment_for(key_type: KeyType, key: &[u8]) -> Result<String, RenderError> {
    let bytes = prefixed(key_type, key)?;
    let verbatim = multibase::encode(Base::Base58Btc, &bytes);
    if verbatim.len() <= MAX_VERBATIM_FRAGMENT {
        return Ok(verbatim);
    }
    let mut multihash = vec![0x12, 0x20];
    multihash.extend_from_slice(&Sha256::digest(&bytes));
    Ok(multibase::encode(Base::Base58Btc, multihash))
}

fn check_commitment(rc: &RecoveryCommitment) -> Result<(), RenderError> {
    let named = rc.commitments();
    if named.is_empty() || named.iter().any(|c| c.is_empty()) {
        return Err(RenderError::BadRecoveryCommitment);
    }
    let distinct: BTreeSet<&str> = named.iter().copied().collect();
    if distinct.len() != named.len() {
        return Err(RenderError::BadRecoveryCommitment);
    }
    if let RecoveryCommitment::Threshold { threshold, .. } = rc
        && (*threshold < 2 || *threshold >= named.len() as u64)
    {
        return Err(RenderError::BadRecoveryCommitment);
    }
    Ok(())
}

fn key_assurance_value(assurance: &Assurance) -> Result<Value, RenderError> {
    Ok(match assurance {
        Assurance::RoleSeparated => json!({ "level": 2 }),
        Assurance::Recoverable(rc) => {
            check_commitment(rc)?;
            let rc = match rc {
                RecoveryCommitment::Single(c) => json!(c),
                RecoveryCommitment::Threshold {
                    threshold,
                    commitments,
                } => json!({ "threshold": threshold, "commitments": commitments }),
            };
            json!({ "level": 3, "recoveryCommitment": rc })
        }
    })
}

/// `@context` with the Multikey context and the two VTI term definitions
/// (VTI-KEY-096, VTI-KEY-198), every other entry kept. A previous object
/// defining either term is replaced, so rendering twice adds nothing.
fn with_terms(context: Option<&Value>) -> Value {
    let mut entries: Vec<Value> = match context {
        None => vec![json!("https://www.w3.org/ns/did/v1")],
        Some(Value::Array(a)) => a.clone(),
        Some(other) => vec![other.clone()],
    };
    entries.retain(|e| {
        !e.as_object().is_some_and(|o| {
            o.contains_key("keyRoles")
                || o.contains_key("keyAssurance")
                || o.contains_key("cryptoPosture")
        })
    });
    if !entries.iter().any(|e| e.as_str() == Some(MULTIKEY_CONTEXT)) {
        entries.push(json!(MULTIKEY_CONTEXT));
    }
    entries.push(json!({
        "keyRoles": key_roles_term(),
        "keyAssurance": key_assurance_term(),
    }));
    Value::Array(entries)
}

/// Whether `key_type` is an ML-KEM key-agreement key (`vta/dids/_shared/0.4`
/// CONVENTIONS §2.2).
pub fn is_ml_kem(key_type: KeyType) -> bool {
    matches!(key_type, KeyType::Mlkem768 | KeyType::Mlkem1024)
}

/// Whether `t` names the DIDComm messaging service type.
fn is_didcomm_type(t: &Value) -> bool {
    match t {
        Value::String(s) => s == "DIDCommMessaging",
        Value::Array(a) => a.iter().any(|t| t.as_str() == Some("DIDCommMessaging")),
        _ => false,
    }
}

/// Remove [`vta_sdk::did_templates::PQ_HYBRID_ACCEPT`] from `holder`'s
/// `accept` list, if it has one; whether anything was removed.
fn drop_accept_entry(holder: &mut Value) -> bool {
    let Some(accept) = holder.get_mut("accept").and_then(Value::as_array_mut) else {
        return false;
    };
    let before = accept.len();
    accept.retain(|a| a.as_str() != Some(vta_sdk::did_templates::PQ_HYBRID_ACCEPT));
    accept.len() != before
}

/// Remove the post-quantum DIDComm `accept` profile
/// ([`vta_sdk::did_templates::PQ_HYBRID_ACCEPT`]) from every
/// `DIDCommMessaging` service of `document` — on the service itself and on
/// each endpoint object — leaving plain `didcomm/v2` and every other member as
/// they are. Whether anything was removed.
///
/// A change that removes an identity's last ML-KEM key calls this
/// (`vta/dids/_shared/0.4` CONVENTIONS §14 item 8): a sender following the
/// profile would find no key to encapsulate to, which `keys/_shared/0.4` §8.2
/// makes an error rather than a fallback to X25519.
pub fn drop_pq_hybrid_accept(document: &mut Value) -> bool {
    let services: Vec<&mut Value> = match document.get_mut("service") {
        Some(Value::Array(a)) => a.iter_mut().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => return false,
    };
    let mut dropped = false;
    for service in services {
        if !service.get("type").is_some_and(is_didcomm_type) {
            continue;
        }
        dropped |= drop_accept_entry(service);
        match service.get_mut("serviceEndpoint") {
            Some(Value::Array(endpoints)) => {
                for e in endpoints {
                    dropped |= drop_accept_entry(e);
                }
            }
            Some(e @ Value::Object(_)) => dropped |= drop_accept_entry(e),
            _ => {}
        }
    }
    dropped
}

/// [`drop_pq_hybrid_accept`] when a change removed an ML-KEM key (`removed`)
/// and `kept` — the role keys the document binds after it — holds none.
pub(crate) fn drop_pq_accept_if_last_ml_kem(
    document: &mut Value,
    removed: &[KeyType],
    kept: &[RoleKey],
) {
    if removed.iter().copied().any(is_ml_kem) && !kept.iter().any(|k| is_ml_kem(k.key_type)) {
        drop_pq_hybrid_accept(document);
    }
}

/// Render `keys` into `document` at `assurance`.
///
/// Replaces `verificationMethod`, all five verification relationships,
/// `keyRoles` and `keyAssurance`, and adds the terms to `@context`; keeps
/// every other member. Methods are listed by absolute identifier, in the order
/// `keys` gives them; the revoked follow, each with `revoked` and in no
/// relationship and not in `keyRoles` (CONVENTIONS §9.1).
pub fn render(
    document: &Value,
    keys: &[RoleKey],
    revoked: &[RevokedKey],
    assurance: &Assurance,
) -> Result<Value, RenderError> {
    let mut doc: Map<String, Value> = document
        .as_object()
        .cloned()
        .ok_or(RenderError::NotADocument)?;
    let did = doc
        .get("id")
        .and_then(Value::as_str)
        .ok_or(RenderError::NotADocument)?
        .to_string();

    let mut seen = BTreeSet::new();
    let mut methods = Vec::new();
    let mut relationships: Map<String, Value> = Map::new();
    let mut key_roles: Map<String, Value> = Map::new();

    // Roles in registry order, so the map reads the same whatever order the
    // caller held its keys in; methods in the caller's order.
    for key in keys {
        let reg =
            registry::registration(key.role).ok_or(RenderError::UnregisteredRole(key.role))?;
        if !reg.on_service_identity() {
            return Err(RenderError::NotOnServiceIdentity(key.role));
        }
        let relationship = reg
            .relationship_name()
            .ok_or(RenderError::NotAVerificationMethod(key.role))?;
        if !reg.accepts(key.key_type) {
            return Err(RenderError::UnsupportedKeyType {
                role: key.role,
                key_type: key.key_type,
            });
        }
        let pkmb = public_key_multibase(key.key_type, &key.public_key)?;
        if !seen.insert(pkmb.clone()) {
            return Err(RenderError::KeyReused);
        }
        let id = format!("{did}#{}", fragment_for(key.key_type, &key.public_key)?);
        methods.push(json!({
            "id": id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": pkmb,
        }));
        push(&mut relationships, relationship, &id);
        push(&mut key_roles, &key.role.to_string(), &id);
    }
    if methods.is_empty() {
        return Err(RenderError::NoKeys);
    }
    for key in revoked {
        let pkmb = public_key_multibase(key.key_type, &key.public_key)?;
        if !seen.insert(pkmb.clone()) {
            return Err(RenderError::KeyReused);
        }
        methods.push(json!({
            "id": format!("{did}#{}", fragment_for(key.key_type, &key.public_key)?),
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": pkmb,
            "revoked": crate::time_fmt::rfc3339_secs(key.compromised_since)
                .ok_or(RenderError::RevokedTimeOutOfRange)?,
        }));
    }

    let mut ordered_roles = Map::new();
    for role in registry::ROLES {
        let name = role.to_string();
        if let Some(ids) = key_roles.remove(&name) {
            ordered_roles.insert(name, ids);
        }
    }

    let key_assurance = key_assurance_value(assurance)?;
    let mut context = with_terms(doc.get("@context"));
    // A declared posture's term sits beside the key-role terms (CONVENTIONS
    // §21.1); only a document declaring one carries it, so every other
    // document renders as it did.
    if doc.contains_key("cryptoPosture")
        && let Some(terms) = context
            .as_array_mut()
            .and_then(|a| a.last_mut())
            .and_then(Value::as_object_mut)
    {
        terms.insert(
            "cryptoPosture".into(),
            crate::posture::crypto_posture_term(),
        );
    }
    doc.insert("@context".into(), context);
    doc.insert("verificationMethod".into(), Value::Array(methods));
    for rel in RELATIONSHIPS {
        doc.remove(rel);
    }
    for rel in RELATIONSHIPS {
        if let Some(ids) = relationships.remove(rel) {
            doc.insert(rel.into(), ids);
        }
    }
    doc.insert("keyRoles".into(), Value::Object(ordered_roles));
    doc.insert("keyAssurance".into(), key_assurance);
    Ok(Value::Object(doc))
}

fn push(map: &mut Map<String, Value>, key: &str, id: &str) {
    if let Value::Array(ids) = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        ids.push(json!(id));
    }
}
