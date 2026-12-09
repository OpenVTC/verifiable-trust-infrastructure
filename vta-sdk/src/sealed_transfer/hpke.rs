//! HPKE (RFC 9180) wiring.
//!
//! Two suites, each a protocol of its own (a new suite is a new info string,
//! never a parameter):
//!
//! - **v1** — `0x0020, 0x0001, 0x0003`: DHKEM(X25519, HKDF-SHA256),
//!   HKDF-SHA256, ChaCha20-Poly1305; info `vta-sealed-transfer/v1`.
//! - **v2** — `0x647a, 0x0001, 0x0003`: X-Wing (MLKEM768-X25519), HKDF-SHA256,
//!   ChaCha20-Poly1305; info `vta-sealed-transfer/v2`. The hybrid KEM keeps a
//!   recorded bundle confidential against a later quantum computer while
//!   X25519 still stands if ML-KEM falls (post-quantum design note §5.3). It
//!   is byte-for-byte the TSP Rev 3 PQ suite.
//!
//! Single-shot, base mode (no PSK, no auth-mode KEM). The chunk header is
//! bound as AEAD AAD by the caller.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256, kem::XWing, single_shot_open, single_shot_seal,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::error::SealedTransferError;

/// HPKE `info` string. Binds the suite to its purpose so a ciphertext for one
/// purpose cannot be replayed against another.
const HPKE_INFO: &[u8] = b"vta-sealed-transfer/v1";

/// HPKE `info` string of the v2 (X-Wing) suite.
const HPKE_INFO_V2: &[u8] = b"vta-sealed-transfer/v2";

/// Length of an X-Wing encapsulation (public) key.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Length of an X-Wing encapsulated key, the KEM half of every v2 chunk.
pub const XWING_ENCAP_LEN: usize = 1120;

/// Domain separation for [`derive_xwing_keypair`]: the Ed25519 seed is never
/// fed to the KEM's derivation as it is.
const XWING_FROM_ED25519_TAG: &[u8] = b"vta-sealed-transfer/v2/kem-from-ed25519\0";

// Randomness note: the `single_shot_seal` / `gen_keypair` calls below are
// `hpke`'s OS-CSPRNG variants — internally `UnwrapErr(getrandom::SysRng)`.
//
// **On CSPRNG failure they panic**, which is the behaviour we want and the
// same posture the hand-rolled `OsCsprng` adapter had before hpke 0.14. The
// only alternatives on a `getrandom` error are (a) return zeros
// (catastrophic: attacker-predictable HPKE keys) or (b) silently degrade to
// a weaker source (worse). A panic propagates to the handler and bubbles up
// as a 500. In practice the OS CSPRNG only fails pre-init on broken
// platforms; in a TEE with proper boot it cannot fail after startup.
//
// hpke 0.14 moved to rand_core 0.10, so the adapter that used to bridge
// `getrandom` to hpke's rand_core 0.9 traits is no longer needed.

type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;
type Kem = X25519HkdfSha256;

/// Wire layout for one HPKE-sealed chunk. CBOR-encoded into the
/// `ArmoredChunk.sealed_bytes` field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HpkeSealed {
    /// X25519 ephemeral public key from the KEM encapsulation (32 bytes).
    pub kem_encap: [u8; 32],
    /// AEAD-sealed bytes (ciphertext || tag).
    pub aead_ciphertext: Vec<u8>,
}

/// Seal a plaintext to `recipient_pubkey` (32-byte X25519 public key), binding
/// `aad` as additional authenticated data.
pub fn seal(
    recipient_pubkey: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HpkeSealed, SealedTransferError> {
    let pk = <Kem as KemTrait>::PublicKey::from_bytes(recipient_pubkey)
        .map_err(SealedTransferError::hpke)?;
    let (encap, ciphertext) =
        single_shot_seal::<Aead, Kdf, Kem>(&OpModeS::Base, &pk, HPKE_INFO, plaintext, aad)
            .map_err(SealedTransferError::hpke)?;
    let encap_bytes = encap.to_bytes();
    let kem_encap: [u8; 32] = encap_bytes
        .as_slice()
        .try_into()
        .map_err(|_| SealedTransferError::Hpke("KEM encap not 32 bytes".into()))?;
    Ok(HpkeSealed {
        kem_encap,
        aead_ciphertext: ciphertext,
    })
}

/// Open an [`HpkeSealed`] using the recipient's 32-byte X25519 secret key.
pub fn open(
    recipient_secret: &[u8; 32],
    sealed: &HpkeSealed,
    aad: &[u8],
) -> Result<Vec<u8>, SealedTransferError> {
    let sk = <Kem as KemTrait>::PrivateKey::from_bytes(recipient_secret)
        .map_err(SealedTransferError::hpke)?;
    let encap = <Kem as KemTrait>::EncappedKey::from_bytes(&sealed.kem_encap)
        .map_err(SealedTransferError::hpke)?;
    single_shot_open::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &sk,
        &encap,
        HPKE_INFO,
        &sealed.aead_ciphertext,
        aad,
    )
    .map_err(SealedTransferError::hpke)
}

/// Generate a fresh X25519 keypair (secret, public). The secret is the
/// recipient's input to [`open`]; the public is what they advertise via a
/// [`crate::sealed_transfer::request::BootstrapRequest`].
///
/// The secret is returned in a [`Zeroizing`] wrapper so the bytes are
/// scrubbed from memory when the value is dropped. `Deref<Target = [u8; 32]>`
/// so call sites that pass `&[u8; 32]` (e.g. to [`open`] / [`crate::sealed_transfer::open_bundle`])
/// keep working unchanged via auto-deref.
pub fn generate_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let (sk, pk) = <Kem as KemTrait>::gen_keypair();
    let sk_bytes: [u8; 32] = sk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("X25519 secret is 32 bytes");
    let pk_bytes: [u8; 32] = pk
        .to_bytes()
        .as_slice()
        .try_into()
        .expect("X25519 public is 32 bytes");
    (Zeroizing::new(sk_bytes), pk_bytes)
}

/// A v2 recipient's X-Wing decapsulation key (its 32-byte seed).
///
/// Zeroized on drop; `Debug` never prints it.
#[derive(Clone)]
pub struct XWingSecret(Zeroizing<[u8; 32]>);

impl XWingSecret {
    /// The 32 secret bytes, for a consumer that persists the key itself.
    pub fn expose_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Rebuild from the 32 bytes [`Self::expose_bytes`] returned.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for XWingSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("XWingSecret(<redacted>)")
    }
}

/// A v2 recipient's X-Wing encapsulation key.
///
/// 1216 bytes, too large for a `did:key` under the 1,000-byte DID limit, so a
/// consumer sends it beside its Ed25519 `client_did`, bound to that DID by a
/// signature ([`crate::sealed_transfer::request::BootstrapRequest::new_v2`]).
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey(Box<[u8; XWING_PUBLIC_KEY_LEN]>);

impl XWingPublicKey {
    /// Parse and check the encoding of an encapsulation key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedTransferError> {
        let arr: [u8; XWING_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            SealedTransferError::Wire(format!(
                "X-Wing public key must be {XWING_PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        <XWing as KemTrait>::PublicKey::from_bytes(&arr).map_err(SealedTransferError::hpke)?;
        Ok(Self(Box::new(arr)))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; XWING_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// SHA-256 of the encoded key — what a signature binds rather than the
    /// whole key.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_slice()).into()
    }

    /// Parse the key as a Trust Task carries it (`kemKey`): base64url without
    /// padding, 1622 characters.
    pub fn from_wire(text: &str) -> Result<Self, SealedTransferError> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|e| SealedTransferError::Base64(format!("kemKey: {e}")))?;
        Self::from_bytes(&bytes)
    }

    /// The key as a Trust Task carries it (`kemKey`): base64url without
    /// padding.
    pub fn to_wire(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0.as_slice())
    }
}

impl std::fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "XWingPublicKey(sha256:{})",
            crate::hex::lower(&self.digest())
        )
    }
}

/// Wire layout for one v2 (X-Wing) sealed chunk, CBOR-encoded into
/// `ArmoredChunk.sealed_bytes`. Both fields are CBOR byte strings, unlike
/// [`HpkeSealed`]'s integer arrays: the 1120-byte encapsulation would
/// otherwise cost up to twice that.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HpkeSealedV2 {
    /// The X-Wing encapsulated key (1120 bytes).
    #[serde(with = "cbor_bytes")]
    pub kem_encap: Vec<u8>,
    /// AEAD-sealed bytes (ciphertext || tag).
    #[serde(with = "cbor_bytes")]
    pub aead_ciphertext: Vec<u8>,
}

/// Seal a plaintext to an X-Wing recipient under the v2 suite, binding `aad`.
pub fn seal_v2(
    recipient: &XWingPublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HpkeSealedV2, SealedTransferError> {
    let pk = <XWing as KemTrait>::PublicKey::from_bytes(recipient.as_bytes())
        .map_err(SealedTransferError::hpke)?;
    let (encap, ciphertext) =
        single_shot_seal::<Aead, Kdf, XWing>(&OpModeS::Base, &pk, HPKE_INFO_V2, plaintext, aad)
            .map_err(SealedTransferError::hpke)?;
    Ok(HpkeSealedV2 {
        kem_encap: encap.to_bytes().to_vec(),
        aead_ciphertext: ciphertext,
    })
}

/// Open an [`HpkeSealedV2`] with the recipient's X-Wing secret.
pub fn open_v2(
    recipient: &XWingSecret,
    sealed: &HpkeSealedV2,
    aad: &[u8],
) -> Result<Vec<u8>, SealedTransferError> {
    if sealed.kem_encap.len() != XWING_ENCAP_LEN {
        return Err(SealedTransferError::Hpke(format!(
            "X-Wing encapsulation must be {XWING_ENCAP_LEN} bytes, got {}",
            sealed.kem_encap.len()
        )));
    }
    let sk = <XWing as KemTrait>::PrivateKey::from_bytes(recipient.expose_bytes())
        .map_err(SealedTransferError::hpke)?;
    let encap = <XWing as KemTrait>::EncappedKey::from_bytes(&sealed.kem_encap)
        .map_err(SealedTransferError::hpke)?;
    single_shot_open::<Aead, Kdf, XWing>(
        &OpModeR::Base,
        &sk,
        &encap,
        HPKE_INFO_V2,
        &sealed.aead_ciphertext,
        aad,
    )
    .map_err(SealedTransferError::hpke)
}

/// Generate a fresh X-Wing keypair.
pub fn generate_xwing_keypair() -> (XWingSecret, XWingPublicKey) {
    xwing_pair(<XWing as KemTrait>::gen_keypair())
}

/// Derive the X-Wing keypair that pairs with a consumer's Ed25519 seed, so a
/// consumer keeps one secret for both suites exactly as v1 derives its X25519
/// key from the same seed.
///
/// The seed is domain-separated before the KEM's own labelled derivation, so
/// no other use of the seed can produce or reveal this key.
pub fn derive_xwing_keypair(ed25519_seed: &[u8; 32]) -> (XWingSecret, XWingPublicKey) {
    let mut ikm = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(XWING_FROM_ED25519_TAG);
    h.update(ed25519_seed);
    ikm.copy_from_slice(h.finalize().as_slice());
    xwing_pair(<XWing as KemTrait>::derive_keypair(ikm.as_slice()))
}

/// Domain tag for [`derive_xwing_keypair_for_key_agreement`]: an X-Wing key
/// derived from an X25519 key-agreement secret, as a DID's published
/// `XWingKeyAgreementKey2026` method is (keys/_shared/0.2 CONVENTIONS §7).
const XWING_FROM_X25519_KA_TAG: &[u8] = b"vta-sealed-transfer/v2/kem-from-x25519-ka\0";

/// Derive the X-Wing key pair a DID publishes beside its X25519 key-agreement
/// key, from that key's 32-byte secret.
///
/// Whoever holds the X25519 key-agreement secret holds the X-Wing one too, so
/// a DID that gains the post-quantum method needs no second secret delivered or
/// stored. The input is domain-separated (SHA-256 over a tag of its own), so
/// the X-Wing key — its X25519 half included — is independent of the classical
/// key it is derived from, and of the X-Wing key
/// [`derive_xwing_keypair`] makes from an Ed25519 seed.
pub fn derive_xwing_keypair_for_key_agreement(
    x25519_secret: &[u8; 32],
) -> (XWingSecret, XWingPublicKey) {
    let mut ikm = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(XWING_FROM_X25519_KA_TAG);
    h.update(x25519_secret);
    ikm.copy_from_slice(h.finalize().as_slice());
    xwing_pair(<XWing as KemTrait>::derive_keypair(ikm.as_slice()))
}

fn xwing_pair(
    (sk, pk): (
        <XWing as KemTrait>::PrivateKey,
        <XWing as KemTrait>::PublicKey,
    ),
) -> (XWingSecret, XWingPublicKey) {
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    sk_bytes.copy_from_slice(sk.to_bytes().as_slice());
    let mut pk_bytes = [0u8; XWING_PUBLIC_KEY_LEN];
    pk_bytes.copy_from_slice(pk.to_bytes().as_slice());
    (XWingSecret(sk_bytes), XWingPublicKey(Box::new(pk_bytes)))
}

/// `Vec<u8>` as a CBOR byte string (no `serde_bytes` in the tree).
mod cbor_bytes {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte string")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Vec<u8>, E> {
                Ok(v)
            }
        }
        // `deserialize_byte_buf`, not `deserialize_bytes`: ciborium's
        // `deserialize_bytes` reads only into its 4 KiB scratch buffer and
        // refuses a longer byte string ("invalid type: bytes, expected
        // bytes"), so a chunk carrying more than that would not open.
        d.deserialize_byte_buf(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round-trip: seal to a recipient, open with that recipient's
    /// secret. Confirms the HPKE pipeline is wired correctly before
    /// the negative-path tests below try to break it.
    #[test]
    fn seal_open_round_trip() {
        let (sk, pk) = generate_keypair();
        let plaintext = b"the quick brown fox";
        let aad = b"binding context";
        let sealed = seal(&pk, plaintext, aad).expect("seal");
        let opened = open(&sk, &sealed, aad).expect("open");
        assert_eq!(opened, plaintext);
    }

    /// Opening a bundle sealed to recipient A with a *different*
    /// recipient's X25519 secret must fail. This is the load-bearing
    /// confidentiality property of `sealed_transfer` — without it, any
    /// stray X25519 secret could decrypt any bundle. The reviewer
    /// flagged this case as missing from the test suite even though
    /// the AEAD-tamper paths were thorough.
    #[test]
    fn open_with_wrong_recipient_secret_rejected() {
        let (_sk_intended, pk_intended) = generate_keypair();
        let (sk_attacker, _pk_attacker) = generate_keypair();
        let sealed = seal(&pk_intended, b"secret content", b"aad").expect("seal");
        let err = open(&sk_attacker, &sealed, b"aad")
            .expect_err("opening with the wrong X25519 secret must fail");
        assert!(
            matches!(err, SealedTransferError::Hpke(_)),
            "expected Hpke variant, got {err:?}"
        );
    }

    /// AAD binding test: open with the wrong AAD must fail even when
    /// the recipient secret is correct. Confirms the AEAD's
    /// authenticated-data binding is wired through (the chunk header
    /// fields the workspace AADs into HPKE — see `bundle.rs`).
    #[test]
    fn open_with_wrong_aad_rejected() {
        let (sk, pk) = generate_keypair();
        let sealed = seal(&pk, b"payload", b"correct aad").expect("seal");
        let err = open(&sk, &sealed, b"different aad")
            .expect_err("AAD mismatch must fail authentication");
        assert!(matches!(err, SealedTransferError::Hpke(_)), "got {err:?}");
    }

    /// Tampering with the KEM encapsulation (i.e. swapping in a
    /// different sender's ephemeral pubkey) must fail to open. Pins
    /// that an attacker can't substitute their own KEM output and
    /// have the recipient still decrypt the original ciphertext.
    #[test]
    fn open_with_tampered_kem_encap_rejected() {
        let (sk, pk) = generate_keypair();
        let mut sealed = seal(&pk, b"payload", b"aad").expect("seal");
        // Flip a single byte of the encap. Almost certainly produces
        // either a malformed encap or a successful decap to wrong
        // shared secret → AEAD failure either way.
        sealed.kem_encap[0] ^= 0x01;
        let err = open(&sk, &sealed, b"aad").expect_err("KEM-encap tampering must fail to open");
        assert!(matches!(err, SealedTransferError::Hpke(_)), "got {err:?}");
    }

    #[test]
    fn v2_seal_open_round_trip() {
        let (sk, pk) = generate_xwing_keypair();
        let sealed = seal_v2(&pk, b"payload", b"aad").expect("seal");
        assert_eq!(sealed.kem_encap.len(), XWING_ENCAP_LEN);
        assert_eq!(open_v2(&sk, &sealed, b"aad").expect("open"), b"payload");
    }

    /// A chunk's ciphertext can be far larger than ciborium's 4 KiB scratch
    /// buffer (an admin-rotation bundle is); its CBOR byte string must still
    /// decode.
    #[test]
    fn v2_sealed_bytes_larger_than_the_cbor_scratch_buffer_round_trip() {
        let (sk, pk) = generate_xwing_keypair();
        let plaintext = vec![0x5a; 64 * 1024];
        let sealed = seal_v2(&pk, &plaintext, b"aad").expect("seal");
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(&sealed, &mut cbor).expect("encode");
        let decoded: HpkeSealedV2 = ciborium::de::from_reader(&cbor[..]).expect("decode");
        assert_eq!(open_v2(&sk, &decoded, b"aad").expect("open"), plaintext);
    }

    /// A v2 chunk's fields are CBOR byte strings on the wire, not arrays.
    #[test]
    fn v2_chunk_fields_are_byte_strings() {
        let sealed = HpkeSealedV2 {
            kem_encap: vec![1, 2, 3],
            aead_ciphertext: vec![4, 5],
        };
        let mut cbor = Vec::new();
        ciborium::ser::into_writer(&sealed, &mut cbor).unwrap();
        let value: ciborium::Value = ciborium::de::from_reader(&cbor[..]).unwrap();
        let map = value.as_map().unwrap();
        assert!(map.iter().all(|(_, v)| v.is_bytes()), "{value:?}");
    }

    #[test]
    fn v2_wrong_secret_wrong_aad_and_tampered_encap_rejected() {
        let (sk, pk) = generate_xwing_keypair();
        let (other, _) = generate_xwing_keypair();
        let sealed = seal_v2(&pk, b"payload", b"aad").expect("seal");
        assert!(open_v2(&other, &sealed, b"aad").is_err());
        assert!(open_v2(&sk, &sealed, b"other").is_err());
        let mut tampered = sealed.clone();
        tampered.kem_encap[0] ^= 1;
        assert!(open_v2(&sk, &tampered, b"aad").is_err());
        let mut short = sealed;
        short.kem_encap.pop();
        assert!(open_v2(&sk, &short, b"aad").is_err());
    }

    /// The same seed gives the same key, a different seed a different one,
    /// and the key is not the raw seed fed to the KEM.
    #[test]
    fn xwing_key_derives_from_the_ed25519_seed() {
        let (a1_sk, a1) = derive_xwing_keypair(&[7u8; 32]);
        let (_, a2) = derive_xwing_keypair(&[7u8; 32]);
        let (_, b) = derive_xwing_keypair(&[8u8; 32]);
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        assert_ne!(a1_sk.expose_bytes(), &[7u8; 32]);
        let (_, raw) = xwing_pair(<XWing as KemTrait>::derive_keypair(&[7u8; 32]));
        assert_ne!(a1, raw);
    }

    /// v2 is its own protocol, never v1 with a parameter changed.
    #[test]
    fn v2_is_domain_separated_from_v1() {
        assert_ne!(HPKE_INFO, HPKE_INFO_V2);
    }

    #[test]
    fn xwing_public_key_rejects_wrong_length() {
        assert!(XWingPublicKey::from_bytes(&[0u8; 32]).is_err());
        let (_, pk) = generate_xwing_keypair();
        assert_eq!(XWingPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
    }
}
