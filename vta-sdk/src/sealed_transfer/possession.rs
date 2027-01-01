//! Proof of possession of a new key, as `vta/contexts/secrets/changed/0.2`
//! asks for it and `vta/contexts/secrets/adopted/0.2` answers it (VTI-KEY-228).
//!
//! The key owner challenges the holder of record on every key a change adds,
//! before it publishes any of them:
//!
//! - a **signing key** gets a random nonce, and the holder signs
//!   [`signing_input`] with the new key;
//! - a **key-agreement key** gets a random value sealed to it
//!   ([`seal_value`]), and the holder returns the value ([`open_value`]).
//!
//! Both sides use this module, so they cannot disagree on a byte of either
//! form. The suites are the ones the key types fix; the info string is the
//! notice's own, so a sealed value is never a sealed transfer and the reverse.

use ::hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::{Aead, AesGcm256, ChaCha20Poly1305},
    kdf::{HkdfSha256, HkdfSha384, Kdf},
    kem::{MlKem1024, X25519HkdfSha256, XWing},
    single_shot_open, single_shot_seal,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use super::error::SealedTransferError;
use super::hpke::{MlKem1024Secret, XWingSecret};
use crate::keys::KeyType;

/// HPKE `info` of a sealed challenge.
const CHALLENGE_INFO: &[u8] = b"vta/contexts/secrets/changed/0.2";

/// The length of a sealed challenge's value.
pub const VALUE_LEN: usize = 32;

/// A challenge for a key-agreement key (`SealedChallenge`), without its
/// `keyId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedValue {
    /// `x25519`, `xwing` or `mlkem1024`.
    pub suite: &'static str,
    /// The encapsulated key, base64url without padding.
    pub enc: String,
    /// The sealed value, base64url without padding.
    pub ciphertext: String,
}

/// The private half a sealed challenge is opened with.
pub enum OpeningKey<'a> {
    X25519(&'a [u8; 32]),
    XWing(&'a XWingSecret),
    MlKem1024(&'a MlKem1024Secret),
}

/// Whether possession of a key of this type is proved by a signature; `None`
/// for a type the notice cannot challenge.
pub fn is_signing(key_type: &KeyType) -> Option<bool> {
    match key_type {
        KeyType::Ed25519
        | KeyType::P256
        | KeyType::MlDsa44
        | KeyType::MlDsa65
        | KeyType::MlDsa87 => Some(true),
        KeyType::X25519 | KeyType::MlKem768X25519 | KeyType::MlKem1024 => Some(false),
        _ => None,
    }
}

/// 32 random bytes from the operating system.
pub fn fresh_value() -> Zeroizing<[u8; VALUE_LEN]> {
    let mut value = Zeroizing::new([0u8; VALUE_LEN]);
    getrandom::fill(value.as_mut_slice())
        .expect("OS CSPRNG failed — see the randomness note in sealed_transfer::hpke");
    value
}

/// A signing key's nonce: 256 random bits, base64url without padding.
pub fn fresh_nonce() -> String {
    URL_SAFE_NO_PAD.encode(fresh_value().as_slice())
}

/// What the holder signs with a new signing key: the RFC 8785 form of
/// `{changeId, did, keyId, nonce}`.
pub fn signing_input(
    change_id: &str,
    did: &str,
    key_id: &str,
    nonce: &str,
) -> Result<Vec<u8>, SealedTransferError> {
    serde_json_canonicalizer::to_vec(&serde_json::json!({
        "changeId": change_id,
        "did": did,
        "keyId": key_id,
        "nonce": nonce,
    }))
    .map_err(|e| SealedTransferError::Wire(format!("the challenge has no canonical form: {e}")))
}

/// Whether `signature` (`z` + base58btc) over `message` was made with the
/// private half of `public_key_multibase`, a key of `key_type`. `false` for
/// anything that cannot be read.
pub fn signature_verifies(
    key_type: &KeyType,
    public_key_multibase: &str,
    message: &[u8],
    signature: &str,
) -> bool {
    if is_signing(key_type) != Some(true)
        || KeyType::from_public_multibase(public_key_multibase).as_ref() != Some(key_type)
        || !signature.starts_with('z')
    {
        return false;
    }
    let Ok((_, signature)) = crate::bounded_multibase::decode(signature) else {
        return false;
    };
    crate::jws::JwsKey::from_did_key(&format!("did:key:{public_key_multibase}"))
        .is_ok_and(|key| key.verify_signature(message, &signature).is_ok())
}

/// Seal `value` to the key-agreement key `public_key_multibase` of `key_type`,
/// bound to `change_id`.
pub fn seal_value(
    key_type: &KeyType,
    public_key_multibase: &str,
    change_id: &str,
    value: &[u8; VALUE_LEN],
) -> Result<SealedValue, SealedTransferError> {
    let raw = raw_public_key(key_type, public_key_multibase)?;
    let aad = change_id.as_bytes();
    match key_type {
        KeyType::X25519 => {
            seal::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>("x25519", &raw, value, aad)
        }
        KeyType::MlKem768X25519 => {
            seal::<ChaCha20Poly1305, HkdfSha256, XWing>("xwing", &raw, value, aad)
        }
        KeyType::MlKem1024 => {
            seal::<AesGcm256, HkdfSha384, MlKem1024>("mlkem1024", &raw, value, aad)
        }
        other => Err(SealedTransferError::Wire(format!(
            "nothing can be sealed to a {other} key to prove its possession"
        ))),
    }
}

/// Open a challenge sealed by [`seal_value`] for `change_id`. An error when
/// `suite` is not the key's, or the value is not [`VALUE_LEN`] bytes.
pub fn open_value(
    key: &OpeningKey<'_>,
    change_id: &str,
    suite: &str,
    enc: &str,
    ciphertext: &str,
) -> Result<Zeroizing<[u8; VALUE_LEN]>, SealedTransferError> {
    let (enc, ciphertext) = (unpadded(enc)?, unpadded(ciphertext)?);
    let aad = change_id.as_bytes();
    let opened = match (key, suite) {
        (OpeningKey::X25519(sk), "x25519") => {
            open::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(*sk, &enc, &ciphertext, aad)
        }
        (OpeningKey::XWing(sk), "xwing") => {
            open::<ChaCha20Poly1305, HkdfSha256, XWing>(sk.expose_bytes(), &enc, &ciphertext, aad)
        }
        (OpeningKey::MlKem1024(sk), "mlkem1024") => {
            open::<AesGcm256, HkdfSha384, MlKem1024>(sk.expose_bytes(), &enc, &ciphertext, aad)
        }
        _ => {
            return Err(SealedTransferError::Wire(format!(
                "a challenge sealed under {suite:?} is not one this key opens"
            )));
        }
    }?;
    let value: [u8; VALUE_LEN] = opened.as_slice().try_into().map_err(|_| {
        SealedTransferError::Wire(format!("a challenge's value is {VALUE_LEN} bytes"))
    })?;
    Ok(Zeroizing::new(value))
}

fn unpadded(text: &str) -> Result<Vec<u8>, SealedTransferError> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|e| SealedTransferError::Base64(e.to_string()))
}

/// The key's bytes without the multicodec of its type, which must be there.
fn raw_public_key(key_type: &KeyType, multikey: &str) -> Result<Vec<u8>, SealedTransferError> {
    if KeyType::from_public_multibase(multikey).as_ref() != Some(key_type) {
        return Err(SealedTransferError::Wire(format!(
            "the public key is not a {key_type} multikey"
        )));
    }
    let (_, bytes) = crate::bounded_multibase::decode(multikey)
        .map_err(|e| SealedTransferError::Wire(format!("the public key: {e}")))?;
    Ok(bytes[key_type.multicodec_public().len()..].to_vec())
}

fn seal<A: Aead, F: Kdf, K: KemTrait>(
    suite: &'static str,
    public_key: &[u8],
    value: &[u8],
    aad: &[u8],
) -> Result<SealedValue, SealedTransferError> {
    let pk = K::PublicKey::from_bytes(public_key).map_err(SealedTransferError::hpke)?;
    let (enc, ciphertext) =
        single_shot_seal::<A, F, K>(&OpModeS::Base, &pk, CHALLENGE_INFO, value, aad)
            .map_err(SealedTransferError::hpke)?;
    Ok(SealedValue {
        suite,
        enc: URL_SAFE_NO_PAD.encode(enc.to_bytes()),
        ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
    })
}

fn open<A: Aead, F: Kdf, K: KemTrait>(
    secret: &[u8],
    enc: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealedTransferError> {
    let sk = K::PrivateKey::from_bytes(secret).map_err(SealedTransferError::hpke)?;
    let enc = K::EncappedKey::from_bytes(enc).map_err(SealedTransferError::hpke)?;
    single_shot_open::<A, F, K>(&OpModeR::Base, &sk, &enc, CHALLENGE_INFO, ciphertext, aad)
        .map(Zeroizing::new)
        .map_err(SealedTransferError::hpke)
}

#[cfg(test)]
mod tests {
    use super::super::hpke::{
        generate_keypair, generate_mlkem1024_keypair, generate_xwing_keypair,
    };
    use super::*;

    const CHANGE: &str = "urn:uuid:5f0e7d21-6c3b-4a9e-9d10-2b3c4d5e6f70";

    fn multikey(key_type: &KeyType, raw: &[u8]) -> String {
        multibase::encode(
            multibase::Base::Base58Btc,
            [key_type.multicodec_public(), raw].concat(),
        )
    }

    /// Each suite opens with its own key, for its own change, and with nothing
    /// else.
    #[test]
    fn a_sealed_value_opens_only_with_its_key_and_change() {
        let (x_sk, x_pk) = generate_keypair();
        let (w_sk, w_pk) = generate_xwing_keypair();
        let (m_sk, m_pk) = generate_mlkem1024_keypair();
        let (other_x, _) = generate_keypair();
        let (other_w, _) = generate_xwing_keypair();
        let (other_m, _) = generate_mlkem1024_keypair();
        let cases = [
            (
                KeyType::X25519,
                x_pk.to_vec(),
                OpeningKey::X25519(&x_sk),
                OpeningKey::X25519(&other_x),
            ),
            (
                KeyType::MlKem768X25519,
                w_pk.as_bytes().to_vec(),
                OpeningKey::XWing(&w_sk),
                OpeningKey::XWing(&other_w),
            ),
            (
                KeyType::MlKem1024,
                m_pk.as_bytes().to_vec(),
                OpeningKey::MlKem1024(&m_sk),
                OpeningKey::MlKem1024(&other_m),
            ),
        ];
        for (key_type, pk, key, other) in cases {
            let value = fresh_value();
            let sealed = seal_value(&key_type, &multikey(&key_type, &pk), CHANGE, &value).unwrap();
            let open = |key: &OpeningKey<'_>, change: &str| {
                open_value(key, change, sealed.suite, &sealed.enc, &sealed.ciphertext)
            };
            assert_eq!(*open(&key, CHANGE).unwrap(), *value, "{key_type}");
            assert!(open(&other, CHANGE).is_err(), "{key_type}: another key");
            assert!(
                open(&key, "urn:other").is_err(),
                "{key_type}: another change"
            );
            assert!(sealed.enc.len() <= 4096 && sealed.ciphertext.len() <= 256);
        }
    }

    /// A public key of one type is never challenged as another's.
    #[test]
    fn a_key_is_sealed_to_as_its_own_type_only() {
        let (_, pk) = generate_keypair();
        let as_x = multikey(&KeyType::X25519, &pk);
        assert!(seal_value(&KeyType::MlKem1024, &as_x, CHANGE, &fresh_value()).is_err());
        let ed = multikey(&KeyType::Ed25519, &pk);
        assert!(seal_value(&KeyType::X25519, &ed, CHANGE, &fresh_value()).is_err());
        assert!(seal_value(&KeyType::Ed25519, &ed, CHANGE, &fresh_value()).is_err());
    }

    /// A signature is accepted from the named key over exactly the challenge.
    #[test]
    fn a_signature_verifies_for_its_key_and_challenge_alone() {
        use ed25519_dalek::Signer as _;
        let sk = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let pk = multikey(&KeyType::Ed25519, sk.verifying_key().as_bytes());
        let nonce = fresh_nonce();
        assert_eq!(nonce.len(), 43);
        let message = signing_input(CHANGE, "did:x", "did:x#k", &nonce).unwrap();
        assert_eq!(
            String::from_utf8(message.clone()).unwrap(),
            format!(
                r##"{{"changeId":"{CHANGE}","did":"did:x","keyId":"did:x#k","nonce":"{nonce}"}}"##
            )
        );
        let signature = multibase::encode(multibase::Base::Base58Btc, sk.sign(&message).to_bytes());
        let ok = |m: &[u8], k: &str, s: &str| signature_verifies(&KeyType::Ed25519, k, m, s);
        assert!(ok(&message, &pk, &signature));
        let elsewhere = signing_input("urn:other", "did:x", "did:x#k", &nonce).unwrap();
        assert!(!ok(&elsewhere, &pk, &signature));
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let other = multikey(&KeyType::Ed25519, other.verifying_key().as_bytes());
        assert!(!ok(&message, &other, &signature));
        assert!(!ok(&message, &pk, "z"));
        assert!(!signature_verifies(
            &KeyType::MlDsa65,
            &pk,
            &message,
            &signature
        ));
    }
}
