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
//! - **v3** — `0x0042, 0x0002, 0x0002`: ML-KEM-1024 (US NIST FIPS 203),
//!   HKDF-SHA384, AES-256-GCM; info `vta-sealed-transfer/v3`
//!   (draft-ietf-hpke-pq). It uses the CNSA 2.0 parameter sets throughout.
//!
//! Single-shot, base mode (no PSK, no auth-mode KEM). The chunk header is
//! bound as AEAD AAD by the caller.

use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::AesGcm256,
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kdf::HkdfSha384, kem::MlKem1024,
    kem::X25519HkdfSha256, kem::XWing, single_shot_open, single_shot_seal,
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

/// HPKE `info` string of the v3 (ML-KEM-1024) suite.
const HPKE_INFO_V3: &[u8] = b"vta-sealed-transfer/v3";

/// Length of an X-Wing encapsulation (public) key.
pub const XWING_PUBLIC_KEY_LEN: usize = 1216;

/// Length of an X-Wing encapsulated key, the KEM half of every v2 chunk.
pub const XWING_ENCAP_LEN: usize = 1120;

/// Length of an ML-KEM-1024 encapsulation (public) key.
pub const MLKEM1024_PUBLIC_KEY_LEN: usize = 1568;

/// Length of an ML-KEM-1024 ciphertext, the KEM half of every v3 chunk.
pub const MLKEM1024_ENCAP_LEN: usize = 1568;

/// Length of an ML-KEM-1024 decapsulation key in its seed form (`d || z`).
pub const MLKEM1024_SEED_LEN: usize = 64;

/// Domain separation for [`derive_mlkem1024_keypair`].
const MLKEM1024_FROM_ED25519_TAG: &[u8] = b"vta-sealed-transfer/v3/kem-from-ed25519\0";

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

/// Domain tag of the X-Wing key versions 1.2 and 1.3 of
/// `vta/webvh/dids/update` derived from a DID's X25519 key-agreement secret.
/// Kept only to recognise such a key: see
/// [`xwing_key_is_derived_from_key_agreement`].
const XWING_FROM_X25519_KA_TAG: &[u8] = b"vta-sealed-transfer/v2/kem-from-x25519-ka\0";

/// Whether `public` is the X-Wing key that `vta/webvh/dids/update` 1.2 and 1.3
/// derived from the X25519 key-agreement secret `x25519_secret`.
///
/// Such a key gives no post-quantum protection: its X25519 public key is
/// published beside it, a quantum adversary recovers the secret from that, and
/// the X-Wing key with it. Update 1.4 refuses to publish an entry that still
/// lists one (`derivedXWingKey`). This only recognises the key — nothing here
/// returns its secret, so nothing can seal or open with it.
pub fn xwing_key_is_derived_from_key_agreement(
    x25519_secret: &[u8; 32],
    public: &XWingPublicKey,
) -> bool {
    let mut ikm = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(XWING_FROM_X25519_KA_TAG);
    h.update(x25519_secret);
    ikm.copy_from_slice(h.finalize().as_slice());
    let (_, derived) = xwing_pair(<XWing as KemTrait>::derive_keypair(ikm.as_slice()));
    derived.as_bytes() == public.as_bytes()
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

/// A v3 recipient's ML-KEM-1024 decapsulation key, in its 64-byte seed form.
///
/// Zeroized on drop; `Debug` never prints it.
#[derive(Clone)]
pub struct MlKem1024Secret(Zeroizing<[u8; MLKEM1024_SEED_LEN]>);

impl MlKem1024Secret {
    /// The 64 secret bytes, for a consumer that persists the key itself.
    pub fn expose_bytes(&self) -> &[u8; MLKEM1024_SEED_LEN] {
        &self.0
    }

    /// Rebuild from the 64 bytes [`Self::expose_bytes`] returned.
    pub fn from_bytes(bytes: [u8; MLKEM1024_SEED_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

impl std::fmt::Debug for MlKem1024Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MlKem1024Secret(<redacted>)")
    }
}

/// A v3 recipient's ML-KEM-1024 encapsulation key (1568 bytes), carried beside
/// the Ed25519 `client_did` and bound to it, as v2's X-Wing key is.
#[derive(Clone, PartialEq, Eq)]
pub struct MlKem1024PublicKey(Box<[u8; MLKEM1024_PUBLIC_KEY_LEN]>);

impl MlKem1024PublicKey {
    /// Parse a key, applying the FIPS 203 §7.2 encapsulation-key check.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedTransferError> {
        let arr: [u8; MLKEM1024_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
            SealedTransferError::Wire(format!(
                "ML-KEM-1024 public key must be {MLKEM1024_PUBLIC_KEY_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        <MlKem1024 as KemTrait>::PublicKey::from_bytes(&arr).map_err(SealedTransferError::hpke)?;
        Ok(Self(Box::new(arr)))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; MLKEM1024_PUBLIC_KEY_LEN] {
        &self.0
    }

    /// SHA-256 of the encoded key — what a signature binds rather than the
    /// whole key.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0.as_slice()).into()
    }

    /// Parse the key as a Trust Task carries it (`mlKem1024Key`): base64url
    /// without padding, 2091 characters. A value that does not decode is an
    /// error, never a reason to seal under another suite.
    pub fn from_wire(text: &str) -> Result<Self, SealedTransferError> {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|e| SealedTransferError::Base64(format!("mlKem1024Key: {e}")))?;
        Self::from_bytes(&bytes)
    }

    /// The key as a Trust Task carries it: base64url without padding.
    pub fn to_wire(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.0.as_slice())
    }

    /// The key as `external/credentials/issue/0.5` carries it in `sealingKey`:
    /// `z` followed by the base58btc encoding of the raw 1568-byte key, with no
    /// multicodec prefix.
    pub fn to_multibase(&self) -> String {
        multibase::encode(multibase::Base::Base58Btc, self.0.as_slice())
    }

    /// Parse a key written by [`Self::to_multibase`]: base58btc (`z`), decoding
    /// to exactly 1568 bytes that pass the FIPS 203 §7.2 encapsulation-key
    /// check (`external/credentials/issue/0.5` Conformance item 0). Any other
    /// base, length or encoding is an error.
    pub fn from_multibase(text: &str) -> Result<Self, SealedTransferError> {
        if !text.starts_with('z') {
            return Err(SealedTransferError::Wire(
                "an ML-KEM-1024 key must be base58btc multibase (begin with `z`)".into(),
            ));
        }
        let (_, bytes) = crate::bounded_multibase::decode(text)
            .map_err(|e| SealedTransferError::Wire(format!("ML-KEM-1024 key: {e}")))?;
        Self::from_bytes(&bytes)
    }
}

impl std::fmt::Debug for MlKem1024PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKem1024PublicKey(sha256:{})",
            crate::hex::lower(&self.digest())
        )
    }
}

/// Wire layout of one v3 chunk: [`HpkeSealedV2`]'s, carrying a 1568-byte
/// ML-KEM-1024 ciphertext as `kem_encap`.
pub type HpkeSealedV3 = HpkeSealedV2;

/// Seal a plaintext to an ML-KEM-1024 recipient under the v3 suite, binding
/// `aad`.
pub fn seal_v3(
    recipient: &MlKem1024PublicKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<HpkeSealedV3, SealedTransferError> {
    let pk = <MlKem1024 as KemTrait>::PublicKey::from_bytes(recipient.as_bytes())
        .map_err(SealedTransferError::hpke)?;
    let (encap, ciphertext) = single_shot_seal::<AesGcm256, HkdfSha384, MlKem1024>(
        &OpModeS::Base,
        &pk,
        HPKE_INFO_V3,
        plaintext,
        aad,
    )
    .map_err(SealedTransferError::hpke)?;
    Ok(HpkeSealedV3 {
        kem_encap: encap.to_bytes().to_vec(),
        aead_ciphertext: ciphertext,
    })
}

/// Open an [`HpkeSealedV3`] with the recipient's ML-KEM-1024 secret.
pub fn open_v3(
    recipient: &MlKem1024Secret,
    sealed: &HpkeSealedV3,
    aad: &[u8],
) -> Result<Vec<u8>, SealedTransferError> {
    if sealed.kem_encap.len() != MLKEM1024_ENCAP_LEN {
        return Err(SealedTransferError::Hpke(format!(
            "ML-KEM-1024 encapsulation must be {MLKEM1024_ENCAP_LEN} bytes, got {}",
            sealed.kem_encap.len()
        )));
    }
    let sk = <MlKem1024 as KemTrait>::PrivateKey::from_bytes(recipient.expose_bytes())
        .map_err(SealedTransferError::hpke)?;
    let encap = <MlKem1024 as KemTrait>::EncappedKey::from_bytes(&sealed.kem_encap)
        .map_err(SealedTransferError::hpke)?;
    single_shot_open::<AesGcm256, HkdfSha384, MlKem1024>(
        &OpModeR::Base,
        &sk,
        &encap,
        HPKE_INFO_V3,
        &sealed.aead_ciphertext,
        aad,
    )
    .map_err(SealedTransferError::hpke)
}

/// Generate a fresh ML-KEM-1024 keypair.
pub fn generate_mlkem1024_keypair() -> (MlKem1024Secret, MlKem1024PublicKey) {
    mlkem1024_pair(<MlKem1024 as KemTrait>::gen_keypair())
}

/// Derive the ML-KEM-1024 keypair that pairs with a consumer's Ed25519 seed,
/// as [`derive_xwing_keypair`] does for v2: one persisted secret opens every
/// suite. Domain-separated by a tag of its own, so it is independent of the
/// X25519 and X-Wing keys of the same seed.
pub fn derive_mlkem1024_keypair(ed25519_seed: &[u8; 32]) -> (MlKem1024Secret, MlKem1024PublicKey) {
    let mut ikm = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(MLKEM1024_FROM_ED25519_TAG);
    h.update(ed25519_seed);
    ikm.copy_from_slice(h.finalize().as_slice());
    mlkem1024_pair(<MlKem1024 as KemTrait>::derive_keypair(ikm.as_slice()))
}

fn mlkem1024_pair(
    (sk, pk): (
        <MlKem1024 as KemTrait>::PrivateKey,
        <MlKem1024 as KemTrait>::PublicKey,
    ),
) -> (MlKem1024Secret, MlKem1024PublicKey) {
    let mut sk_bytes = Zeroizing::new([0u8; MLKEM1024_SEED_LEN]);
    sk_bytes.copy_from_slice(sk.to_bytes().as_slice());
    let mut pk_bytes = [0u8; MLKEM1024_PUBLIC_KEY_LEN];
    pk_bytes.copy_from_slice(pk.to_bytes().as_slice());
    (
        MlKem1024Secret(sk_bytes),
        MlKem1024PublicKey(Box::new(pk_bytes)),
    )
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
    fn v3_seal_open_round_trip() {
        let (sk, pk) = generate_mlkem1024_keypair();
        let sealed = seal_v3(&pk, b"payload", b"aad").expect("seal");
        assert_eq!(sealed.kem_encap.len(), MLKEM1024_ENCAP_LEN);
        assert_eq!(open_v3(&sk, &sealed, b"aad").expect("open"), b"payload");
    }

    #[test]
    fn v3_wrong_secret_wrong_aad_and_tampered_encap_rejected() {
        let (sk, pk) = generate_mlkem1024_keypair();
        let (other, _) = generate_mlkem1024_keypair();
        let sealed = seal_v3(&pk, b"payload", b"aad").expect("seal");
        assert!(open_v3(&other, &sealed, b"aad").is_err());
        assert!(open_v3(&sk, &sealed, b"other").is_err());
        let mut tampered = sealed.clone();
        tampered.kem_encap[0] ^= 1;
        assert!(open_v3(&sk, &tampered, b"aad").is_err());
        let mut short = sealed;
        short.kem_encap.pop();
        assert!(open_v3(&sk, &short, b"aad").is_err());
    }

    /// v3 is its own protocol and its key is independent of the seed's
    /// X-Wing key and of the raw seed fed to the KEM.
    #[test]
    fn v3_is_domain_separated_and_derives_from_the_seed() {
        assert_ne!(HPKE_INFO_V2, HPKE_INFO_V3);
        let (_, a1) = derive_mlkem1024_keypair(&[7u8; 32]);
        let (_, a2) = derive_mlkem1024_keypair(&[7u8; 32]);
        let (_, b) = derive_mlkem1024_keypair(&[8u8; 32]);
        assert_eq!(a1, a2);
        assert_ne!(a1, b);
        let (_, raw) = mlkem1024_pair(<MlKem1024 as KemTrait>::derive_keypair(&[7u8; 32]));
        assert_ne!(a1, raw);
        let (_, xwing) = derive_xwing_keypair(&[7u8; 32]);
        assert_ne!(&a1.as_bytes()[..XWING_PUBLIC_KEY_LEN], xwing.as_bytes());
    }

    /// The length is checked, and so is FIPS 203 §7.2's modulus check: an
    /// encoded coefficient of 0xfff is not below q.
    #[test]
    fn mlkem1024_public_key_rejects_wrong_length_and_bad_encoding() {
        assert!(MlKem1024PublicKey::from_bytes(&[0u8; XWING_PUBLIC_KEY_LEN]).is_err());
        assert!(MlKem1024PublicKey::from_bytes(&[0xffu8; MLKEM1024_PUBLIC_KEY_LEN]).is_err());
        let (_, pk) = generate_mlkem1024_keypair();
        assert_eq!(MlKem1024PublicKey::from_wire(&pk.to_wire()).unwrap(), pk);
        assert_eq!(pk.to_wire().len(), 2091);
        let (_, xwing) = generate_xwing_keypair();
        assert!(MlKem1024PublicKey::from_wire(&xwing.to_wire()).is_err());
        // `sealingKey` form: base58btc of the raw key, checked the same way.
        assert_eq!(
            MlKem1024PublicKey::from_multibase(&pk.to_multibase()).unwrap(),
            pk
        );
        assert!(pk.to_multibase().starts_with('z'));
        let b58 = |bytes: &[u8]| multibase::encode(multibase::Base::Base58Btc, bytes);
        assert!(MlKem1024PublicKey::from_multibase(&b58(&pk.as_bytes()[1..])).is_err());
        assert!(
            MlKem1024PublicKey::from_multibase(&b58(&[0xffu8; MLKEM1024_PUBLIC_KEY_LEN])).is_err()
        );
        let base64 = multibase::encode(multibase::Base::Base64Url, pk.as_bytes());
        assert!(MlKem1024PublicKey::from_multibase(&base64).is_err());
    }

    /// Golden vectors (`tests/fixtures/sealed_transfer_v3.json`): the key a fixed
    /// Ed25519 seed derives, and a chunk sealed to it, which must keep
    /// opening. Pins the suite (KEM, KDF, AEAD, info) and the derivation; a
    /// change to any of them fails here rather than in the field.
    #[test]
    fn v3_golden_vectors() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/sealed_transfer_v3.json"))
                .unwrap();
        let hex = |k: &str| {
            let t = v[k].as_str().unwrap();
            (0..t.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&t[i..i + 2], 16).unwrap())
                .collect::<Vec<u8>>()
        };
        let seed: [u8; 32] = hex("ed25519Seed").try_into().unwrap();
        let (sk, pk) = derive_mlkem1024_keypair(&seed);
        assert_eq!(crate::hex::lower(&pk.digest()), v["publicKeySha256"]);
        let sealed = HpkeSealedV3 {
            kem_encap: hex("kemEncap"),
            aead_ciphertext: hex("aeadCiphertext"),
        };
        assert_eq!(
            open_v3(&sk, &sealed, &hex("aad")).unwrap(),
            hex("plaintext")
        );
    }

    #[test]
    fn xwing_public_key_rejects_wrong_length() {
        assert!(XWingPublicKey::from_bytes(&[0u8; 32]).is_err());
        let (_, pk) = generate_xwing_keypair();
        assert_eq!(XWingPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
    }
}
