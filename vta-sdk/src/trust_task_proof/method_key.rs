//! What key a verification method holds — the one reading of a method's
//! `publicKeyMultibase` or `publicKeyJwk` that the checks of a DID document's
//! key types in the VTA, the VTC and the VTN share.
//!
//! Two readers stay apart: `vta-key-roles`, whose documents must list their
//! keys as Multikeys, and `pnm health`, which describes a key and refuses none.
//!
//! Three answers, kept apart because a caller must treat them differently:
//!
//! - [`MethodKeyType::Known`]: a key type this build verifies or classifies.
//! - [`MethodKeyType::Unknown`]: a well-formed key of a type this build does
//!   not implement (`kty: RSA`, P-384, an unlisted multicodec). A DID may list
//!   one beside the keys it signs with, so it is no reason to refuse the DID;
//!   nothing verifies under it.
//! - [`UnreadableMethodKey`]: the method cannot be read, or it names an ML-DSA
//!   key in a form this build cannot read as one. What key it holds is not
//!   known, so it is never evidence that the DID lists *no* key of some type.

use affinidi_did_common::verification_method::VerificationMethod;
use affinidi_secrets_resolver::secrets::KeyType;
use serde_json::Value;

/// The key type a verification method holds. See the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MethodKeyType {
    /// A key type this build reads.
    Known(KeyType),
    /// A well-formed key of a type this build does not implement, described
    /// for a log line or an error.
    Unknown(String),
}

impl MethodKeyType {
    /// Whether this is a `key_type` key.
    #[must_use]
    pub fn is(&self, key_type: &crate::keys::KeyType) -> bool {
        matches!(self, Self::Known(known) if verifier_key_type(key_type).as_ref() == Some(known))
    }

    /// Whether this is an ML-DSA key, of any parameter set.
    #[must_use]
    pub fn is_ml_dsa(&self) -> bool {
        matches!(
            self,
            Self::Known(KeyType::MlDsa44 | KeyType::MlDsa65 | KeyType::MlDsa87)
        )
    }
}

/// A verification method whose key type cannot be established. See the
/// [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{reason}")]
#[non_exhaustive]
pub struct UnreadableMethodKey {
    /// Why, naming no method: the caller knows which one it asked about.
    pub reason: String,
}

fn unreadable(reason: impl Into<String>) -> UnreadableMethodKey {
    UnreadableMethodKey {
        reason: reason.into(),
    }
}

/// The key type `method` holds.
pub fn method_key_type(method: &VerificationMethod) -> Result<MethodKeyType, UnreadableMethodKey> {
    read(Some(&method.type_), |member| {
        method.property_set.get(member)
    })
}

/// [`method_key_type`] of a verification method as JSON.
pub fn method_key_type_of_json(method: &Value) -> Result<MethodKeyType, UnreadableMethodKey> {
    read(method.get("type").and_then(Value::as_str), |member| {
        method.get(member)
    })
}

/// The method types whose key is one of the two members read here. A method of
/// another type may publish its key in a member of its own
/// (`publicKeyBase58`, `blockchainAccountId`): it is of a type this build does
/// not implement. One of these without either member is broken.
const READ_TYPES: [&str; 3] = ["Multikey", "JsonWebKey", "JsonWebKey2020"];

fn read<'a>(
    method_type: Option<&str>,
    member: impl Fn(&str) -> Option<&'a Value>,
) -> Result<MethodKeyType, UnreadableMethodKey> {
    let jwk = member("publicKeyJwk");
    // `publicKeyMultibase` first, as the verifier reads the key.
    let key = if let Some(multibase) = member("publicKeyMultibase") {
        of_multibase(multibase)?
    } else if let Some(jwk) = jwk {
        of_jwk(jwk)?
    } else if let Some(other) = method_type.filter(|t| !READ_TYPES.contains(t)) {
        MethodKeyType::Unknown(format!("a method of type {}", quoted(other)))
    } else {
        return Err(unreadable(
            "the verificationMethod has neither `publicKeyMultibase` nor `publicKeyJwk`, so \
             its algorithm cannot be read",
        ));
    };
    if key.is_ml_dsa() {
        return Ok(key);
    }
    // Something in the method says ML-DSA and the key read is not one: the
    // two disagree, or the parameter set is not one this build reads.
    let jwk_text = |name: &str| jwk.and_then(|j| j.get(name)).and_then(Value::as_str);
    if [
        method_type,
        jwk_text("alg"),
        jwk_text("kty"),
        jwk_text("crv"),
    ]
    .into_iter()
    .flatten()
    .any(names_ml_dsa)
    {
        return Err(unreadable(
            "the verificationMethod names an ML-DSA key but does not hold one this build can read",
        ));
    }
    Ok(key)
}

/// Whether `text` names ML-DSA, in whatever spelling (`ML-DSA-65`,
/// `mldsa65-…`, `MlDsa65…`).
fn names_ml_dsa(text: &str) -> bool {
    let plain: String = text
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    plain.contains("mldsa")
}

/// `text` from someone else's document, bounded and escaped for a log line.
fn quoted(text: &str) -> String {
    format!("{:?}", text.chars().take(48).collect::<String>())
}

/// The local key types a public multicodec prefix selects. `MlKem1024P384`
/// has no multicodec, so it is never read by prefix.
const PREFIXED: [crate::keys::KeyType; 8] = [
    crate::keys::KeyType::Ed25519,
    crate::keys::KeyType::X25519,
    crate::keys::KeyType::P256,
    crate::keys::KeyType::MlDsa44,
    crate::keys::KeyType::MlDsa65,
    crate::keys::KeyType::MlDsa87,
    crate::keys::KeyType::MlKem1024,
    crate::keys::KeyType::MlKem768X25519,
];

/// The verifier's name for a local key type; `None` for one no verification
/// method is read as.
///
/// No wildcard: `#[non_exhaustive]` binds other crates, not the one that
/// defines the type, so adding a `KeyType` variant breaks this match on
/// purpose — whoever adds a key type is made to say how a verifier should read
/// it. The key-agreement types are classified so that the verifier refuses
/// them as keys that cannot sign.
fn verifier_key_type(key_type: &crate::keys::KeyType) -> Option<KeyType> {
    use crate::keys::KeyType as Local;
    match key_type {
        Local::Ed25519 => Some(KeyType::Ed25519),
        Local::X25519 => Some(KeyType::X25519),
        Local::P256 => Some(KeyType::P256),
        Local::MlDsa44 => Some(KeyType::MlDsa44),
        Local::MlDsa65 => Some(KeyType::MlDsa65),
        Local::MlDsa87 => Some(KeyType::MlDsa87),
        Local::MlKem1024 => Some(KeyType::MlKem1024),
        Local::MlKem768X25519 => Some(KeyType::MlKem768X25519),
        Local::MlKem1024P384 => None,
    }
}

/// The key type a Multikey's multicodec prefix names.
///
/// Matched against this workspace's own codec table rather than a second copy
/// of the prefixes: `multicodec_public()` is the one place those bytes are
/// written down, and `affinidi-tdk-rs#798` pins it against a named revision of
/// the multicodec registry.
fn of_multibase(value: &Value) -> Result<MethodKeyType, UnreadableMethodKey> {
    let text = value
        .as_str()
        .ok_or_else(|| unreadable("the verificationMethod's publicKeyMultibase is not text"))?;
    let (_base, bytes) = crate::bounded_multibase::decode(text).map_err(|e| {
        unreadable(format!(
            "the verificationMethod's public key is not valid multibase: {e}"
        ))
    })?;
    for candidate in &PREFIXED {
        if bytes.starts_with(candidate.multicodec_public())
            && let Some(known) = verifier_key_type(candidate)
        {
            return Ok(MethodKeyType::Known(known));
        }
    }
    // secp256k1 (`secp256k1-pub`, 0xe7) is verified but never minted here, so
    // it has no entry in the local `KeyType` table; ES256K SD-JWT-VC issuers
    // and holders use it (#1988).
    if bytes.starts_with(&[0xe7, 0x01]) {
        return Ok(MethodKeyType::Known(KeyType::Secp256k1));
    }
    match multicodec(&bytes) {
        // The ML-DSA private-key and seed codecs (0x1317-0x131c).
        Some((0x1317..=0x131c, _)) => Err(unreadable(
            "the verificationMethod's publicKeyMultibase carries an ML-DSA private-key codec",
        )),
        Some((code, key)) if !key.is_empty() => Ok(MethodKeyType::Unknown(format!(
            "a Multikey of multicodec {code:#x}"
        ))),
        _ => Err(unreadable(
            "the verificationMethod's publicKeyMultibase holds no multicodec prefix and key",
        )),
    }
}

/// The unsigned-varint multicodec `bytes` begin with, and what follows it.
/// At most nine bytes, as the unsigned-varint specification bounds it.
fn multicodec(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut code = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(9) {
        code |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((code, &bytes[i + 1..]));
        }
    }
    None
}

/// The key type of a `publicKeyJwk` — the form swiyu and EUDI issuers' DID
/// documents use for P-256 keys (#1988), and an RFC 9964 `AKP` key, whose
/// `alg` (`ML-DSA-44`, `-65`, `-87`) names its parameter set.
///
/// That an AKP key's `pub` has its set's length, and that the JWK carries no
/// `priv`, is checked when the key itself is decoded.
fn of_jwk(value: &Value) -> Result<MethodKeyType, UnreadableMethodKey> {
    let kty = value
        .get("kty")
        .and_then(Value::as_str)
        .filter(|kty| !kty.is_empty())
        .ok_or_else(|| unreadable("the verificationMethod's publicKeyJwk names no `kty`"))?;
    if !["EC", "OKP", "AKP"].contains(&kty) {
        // `kty` is case-sensitive (RFC 7517 §4.1).
        if ["EC", "OKP", "AKP"]
            .iter()
            .any(|known| known.eq_ignore_ascii_case(kty))
        {
            return Err(unreadable(format!(
                "the verificationMethod's publicKeyJwk misspells its `kty`: {}",
                quoted(kty)
            )));
        }
        return Ok(MethodKeyType::Unknown(format!(
            "a JWK of `kty` {}",
            quoted(kty)
        )));
    }
    let jwk: affinidi_crypto::JWK = serde_json::from_value(value.clone()).map_err(|e| {
        unreadable(format!(
            "the verificationMethod's publicKeyJwk is malformed: {e}"
        ))
    })?;
    let known = match jwk.key_type() {
        affinidi_crypto::KeyType::Ed25519 => KeyType::Ed25519,
        affinidi_crypto::KeyType::X25519 => KeyType::X25519,
        affinidi_crypto::KeyType::P256 => KeyType::P256,
        affinidi_crypto::KeyType::Secp256k1 => KeyType::Secp256k1,
        affinidi_crypto::KeyType::MlDsa44 => KeyType::MlDsa44,
        affinidi_crypto::KeyType::MlDsa65 => KeyType::MlDsa65,
        affinidi_crypto::KeyType::MlDsa87 => KeyType::MlDsa87,
        _ => {
            let named = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or_default();
            return Ok(MethodKeyType::Unknown(format!(
                "a JWK of `kty` {}, `crv` {}, `alg` {}",
                quoted(kty),
                quoted(named("crv")),
                quoted(named("alg"))
            )));
        }
    };
    Ok(MethodKeyType::Known(known))
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_crypto::ml_dsa::{ParameterSet, public_jwk};
    use serde_json::json;

    /// `members` as a method, read in both forms, which must agree.
    fn key_of(members: Value) -> Result<MethodKeyType, UnreadableMethodKey> {
        let mut method = json!({
            "id": "did:web:a.example#k",
            "type": "JsonWebKey",
            "controller": "did:web:a.example",
        });
        method
            .as_object_mut()
            .unwrap()
            .extend(members.as_object().unwrap().clone());
        let typed: VerificationMethod = serde_json::from_value(method.clone()).unwrap();
        let read = method_key_type_of_json(&method);
        assert_eq!(read, method_key_type(&typed), "{method}");
        read
    }

    fn multikey(bytes: &[u8]) -> Value {
        json!({ "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, bytes) })
    }

    fn ml_dsa_65_jwk() -> Value {
        let kp = ParameterSet::MlDsa65.generate(Some(&[0x5a; 32]));
        serde_json::to_value(public_jwk(ParameterSet::MlDsa65, &kp.public_bytes).unwrap()).unwrap()
    }

    /// `ml_dsa_65_jwk` with `edit` applied, as a method's members.
    fn jwk_with(edit: impl FnOnce(&mut Value)) -> Value {
        let mut jwk = ml_dsa_65_jwk();
        edit(&mut jwk);
        json!({ "publicKeyJwk": jwk })
    }

    #[test]
    fn every_prefixed_type_and_a_jwk_are_known() {
        use crate::keys::KeyType as Local;
        for local in &PREFIXED {
            let mut bytes = local.multicodec_public().to_vec();
            bytes.extend([7u8; 32]);
            let key = key_of(multikey(&bytes)).unwrap();
            for other in &PREFIXED {
                assert_eq!(key.is(other), other == local, "{local} read as {other}");
            }
            assert!(!key.is(&Local::MlKem1024P384));
        }
        let key = key_of(jwk_with(|_| {})).unwrap();
        assert!(key.is(&Local::MlDsa65) && key.is_ml_dsa());
        let ed = json!({ "kty": "OKP", "crv": "Ed25519", "x": "AA", "alg": "any" });
        assert!(
            key_of(json!({ "publicKeyJwk": ed }))
                .unwrap()
                .is(&Local::Ed25519)
        );
    }

    /// A key type this build does not implement is well-formed, so it is
    /// `Unknown`, never unreadable.
    #[test]
    fn a_well_formed_key_of_another_type_is_unknown() {
        for members in [
            json!({ "publicKeyJwk": { "kty": "RSA", "n": "AQAB", "e": "AQAB" } }),
            json!({ "publicKeyJwk": { "kty": "EC", "crv": "P-384", "x": "AA", "y": "AA" } }),
            json!({ "publicKeyJwk": { "kty": "OKP", "crv": "Ed448", "x": "AA" } }),
            json!({ "publicKeyJwk": { "kty": "AKP", "alg": "SLH-DSA-SHA2-128s", "pub": "AA" } }),
            json!({ "type": "Ed25519VerificationKey2018",
                    "publicKeyBase58": "4zvwRjXUKGfvwnParsHAS3HuSVzV5cA4McphgmoCtajS" }),
            json!({ "type": "PgpVerificationKey2021", "publicKeyGpg": "-----BEGIN" }),
            json!({ "type": "ConditionalProof2022", "threshold": 2 }),
            // p384-pub (0x1201).
            multikey(&[0x81, 0x24, 2, 2, 2]),
        ] {
            assert!(
                matches!(key_of(members.clone()), Ok(MethodKeyType::Unknown(_))),
                "{members}: {:?}",
                key_of(members.clone())
            );
        }
    }

    #[test]
    fn a_method_that_cannot_be_read_is_unreadable() {
        let ed = {
            let mut bytes = vec![0xed, 0x01];
            bytes.extend([7u8; 32]);
            multikey(&bytes)["publicKeyMultibase"].clone()
        };
        for members in [
            json!({}),
            json!({ "type": "Multikey", "publicKeyBase58": "4zvw" }),
            json!({ "type": "MlDsa65VerificationKey" }),
            json!({ "publicKeyMultibase": null }),
            json!({ "publicKeyMultibase": "" }),
            json!({ "publicKeyMultibase": "not multibase" }),
            // A prefix with no end, and one with no key after it.
            multikey(&[0xff, 0xff]),
            multikey(&[0x81, 0x24]),
            // An ML-DSA-65 seed codec (0x131b).
            multikey(&[0x9b, 0x26, 1, 1]),
            json!({ "publicKeyJwk": "{}" }),
            json!({ "publicKeyJwk": {} }),
            json!({ "publicKeyJwk": { "kty": "OKP", "crv": "Ed25519" } }),
            jwk_with(|j| drop(j.as_object_mut().unwrap().remove("pub"))),
            jwk_with(|j| drop(j.as_object_mut().unwrap().remove("alg"))),
            jwk_with(|j| j["pub"] = json!(1)),
            jwk_with(|j| j["kid"] = json!(1)),
            jwk_with(|j| j["alg"] = json!("ml-dsa-65")),
            jwk_with(|j| j["alg"] = json!("ML-DSA-128")),
            jwk_with(|j| j["kty"] = json!("akp")),
            jwk_with(|j| j["kty"] = json!("PQK")),
            // The method's own type, or a second key member, says ML-DSA.
            json!({ "type": "MlDsa65VerificationKey", "publicKeyMultibase": ed }),
            json!({ "publicKeyMultibase": ed, "publicKeyJwk": ml_dsa_65_jwk() }),
            json!({ "publicKeyMultibase": null, "publicKeyJwk": ml_dsa_65_jwk() }),
        ] {
            assert!(key_of(members.clone()).is_err(), "{members}");
        }
    }
}
