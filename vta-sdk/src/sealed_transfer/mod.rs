//! Sealed transfer — unified envelope for moving sensitive bundles between
//! workspace tools.
//!
//! See `docs/05-design-notes/sealed-bootstrap.md` for the full design. The short
//! version: every secret-bearing artifact (admin credentials, context
//! provisioning bundles, DID secret exports, raw key material) is encrypted
//! end-to-end to a recipient-chosen ephemeral X25519 public key using HPKE
//! (RFC 9180), framed in a PGP/SSH-style ASCII armor with strict integrity
//! checks. Producer authenticity is established via one of three assertion
//! types depending on the trust mode (DID-signed, attestation quote, or
//! pinned-pubkey + out-of-band digest).

pub mod armor;
pub mod bundle;
pub mod calendar;
pub mod chunk;
// The cleartext is the generated `vta/contexts/secrets` 2.0 payload, so it
// needs the `vta` spec family; a consumer without it never opens one.
#[cfg(feature = "specs-vta")]
pub mod context_secrets;
pub mod error;
pub mod external;
pub mod hpke;
pub mod nonce;
// A proof of possession is a compact JWS, whose reader is behind `proof-verify`.
#[cfg(feature = "proof-verify")]
pub mod possession;
pub mod request;
pub mod storage;
pub mod template_bootstrap;
pub mod verify;
pub mod xwing_vm;

pub use bundle::{
    ArmoredChunk, AssertionProof, AttestationQuoteAssertion, DidSignedAssertion,
    IssuedCredentialBundle, LabeledKey, MessagingBridgeCredentialsBundle, ProducerAssertion,
    RawPrivateKey, SealedBundle, SealedPayloadV1, SeedMnemonicBundle,
};
pub use calendar::{
    CalendarCredentialPayload, CalendarIcsAddressPayload, seal_calendar_credential,
    seal_calendar_ics_address,
};
pub use chunk::{ChunkPlaintext, MAX_PAYLOAD_FRAGMENT, VERSION, VERSION_V2, VERSION_V3};
#[cfg(feature = "specs-vta")]
pub use context_secrets::{
    BundleDigestError, ContextSecretsPayload, ContextSecretsSealed, SealedSecret,
};
pub use error::SealedTransferError;
pub use external::{ExternalCredentialPayload, ExternalSecretPayload, PresignedEntry};
pub use hpke::{
    HpkeSealed, HpkeSealedV2, HpkeSealedV3, MlKem1024PublicKey, MlKem1024Secret, XWingPublicKey,
    XWingSecret, derive_mlkem1024_keypair, derive_xwing_keypair, generate_keypair,
    generate_mlkem1024_keypair, generate_xwing_keypair, open as hpke_open, open_v2 as hpke_open_v2,
    open_v3 as hpke_open_v3, seal as hpke_seal, seal_v2 as hpke_seal_v2, seal_v3 as hpke_seal_v3,
    xwing_key_is_derived_from_key_agreement,
};
pub use nonce::{InMemoryNonceStore, NonceStore};
pub use request::{ACCEPTS_CONTEXT_ADMIN_GRANT, BootstrapRequest};
pub use storage::StorageCredentialPayload;
pub use template_bootstrap::{
    AdminRotationPayload, DidKeyMaterial, DidKeyMaterialV2, KeyPair, RoleKeyMaterial, RoleKeyPair,
    SealedPrivateKey, SlotKeyPair, TemplateBootstrapConfig, TemplateBootstrapKeyRolesPayload,
    TemplateBootstrapPayload, TemplateBootstrapPayloadV2, TemplateOutput, VtaTrustBundle,
};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Generate a fresh Ed25519 keypair for a consumer bootstrap request.
///
/// Returns `(seed, pubkey)`. The seed is the 32-byte Ed25519 private key that
/// the consumer persists (e.g. on disk under `bootstrap-secrets/`) to open the
/// eventual sealed bundle; the pubkey is what goes into
/// [`BootstrapRequest::new`] and is encoded as a `did:key` on the wire.
///
/// At open time the consumer passes the seed to
/// [`ed25519_seed_to_x25519_secret`] and hands the result to [`open_bundle`].
/// Keeping the seed (rather than pre-deriving the X25519 secret) means the
/// same identity can later be used for signing without regenerating.
pub fn generate_ed25519_keypair() -> (Zeroizing<[u8; 32]>, [u8; 32]) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .expect("OS CSPRNG failed — see the randomness note in sealed_transfer::hpke");
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pubkey = signing.verifying_key().to_bytes();
    (Zeroizing::new(seed), pubkey)
}

/// Derive the X25519 HPKE secret that pairs with an Ed25519 seed. Thin wrapper
/// around [`affinidi_crypto::ed25519::ed25519_private_to_x25519`] that keeps
/// the returned bytes in a [`Zeroizing`] wrapper so the call site doesn't
/// accidentally leave the derived scalar on the stack.
pub fn ed25519_seed_to_x25519_secret(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(affinidi_crypto::ed25519::ed25519_private_to_x25519(seed))
}

/// Default digest algorithm for new bundles.
pub const DEFAULT_DIGEST_ALGO: &str = "sha256";

/// Compute the canonical bundle digest used for out-of-band verification.
///
/// `sha256(sealed_bytes_chunk_0 || sealed_bytes_chunk_1 || ...)`. The chunks
/// are concatenated in chunk-index order; the digest is over the post-HPKE
/// ciphertexts, so any tamper to the armored bytes invalidates it. Returned as
/// lowercase hex.
pub fn bundle_digest(bundle: &SealedBundle) -> String {
    let mut chunks: Vec<&ArmoredChunk> = bundle.chunks.iter().collect();
    chunks.sort_by_key(|c| c.chunk_index);
    let mut hasher = Sha256::new();
    for c in chunks {
        hasher.update(&c.sealed_bytes);
    }
    // sha2 0.11's `finalize()` returns a hybrid-array `Array<u8, _>` which
    // doesn't implement `LowerHex`. Encode the bytes explicitly.
    crate::hex::lower(hasher.finalize().as_slice())
}

/// The same digest as [`bundle_digest`], in the form the wire now carries.
///
/// A multibase-encoded multihash — `0x12 0x20` (sha2-256, 32 bytes) followed by
/// the digest, base58btc with the `z` prefix. `provision/integration/0.3`
/// replaced the bare-hex `digest` with this, so that moving off SHA-256 later
/// is a change of value rather than another schema revision: multihash names
/// the algorithm in-band, where `^[0-9a-f]{64}$` hard-coded it into the
/// contract.
///
/// [`bundle_digest`] stays, and stays hex: it is what the open path compares
/// against and what operators read off a terminal, and neither of those is a
/// wire contract.
pub fn bundle_digest_multibase(bundle: &SealedBundle) -> String {
    let mut chunks: Vec<&ArmoredChunk> = bundle.chunks.iter().collect();
    chunks.sort_by_key(|c| c.chunk_index);
    let mut hasher = Sha256::new();
    for c in chunks {
        hasher.update(&c.sealed_bytes);
    }
    let mut mh = vec![0x12, 0x20];
    mh.extend_from_slice(hasher.finalize().as_slice());
    multibase::encode(multibase::Base::Base58Btc, mh)
}

/// Decode a wire `digestMultibase` back to the lowercase hex the open path
/// compares against.
///
/// Rejects anything that is not a sha2-256 multihash (`0x12 0x20` + 32 bytes):
/// the digest is an integrity pin, and silently accepting an algorithm this
/// build cannot compute would turn a mismatch into a pass.
pub fn multibase_digest_to_hex(value: &str) -> Result<String, SealedTransferError> {
    let (_base, bytes) = crate::bounded_multibase::decode(value).map_err(|e| {
        SealedTransferError::Armor(format!("digestMultibase is not multibase: {e}"))
    })?;
    match bytes.split_at_checked(2) {
        Some(([0x12, 0x20], digest)) if digest.len() == 32 => Ok(crate::hex::lower(digest)),
        _ => Err(SealedTransferError::Armor(
            "digestMultibase is not a sha2-256 multihash — this build cannot verify it".into(),
        )),
    }
}

/// Whom a bundle is sealed to. The suite — and so the wire version — follows
/// from the key: a producer seals v2 exactly when the consumer supplied a v2
/// key (post-quantum design note §5.3).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Recipient {
    /// v1: the X25519 key derived from the consumer's Ed25519 `did:key`.
    X25519([u8; 32]),
    /// v2: the X-Wing key the consumer bound to its `did:key`
    /// ([`BootstrapRequest::recipient`] checks the binding).
    XWing(XWingPublicKey),
    /// v3: the ML-KEM-1024 key the consumer bound to its `did:key`.
    MlKem1024(MlKem1024PublicKey),
}

impl Recipient {
    /// Whom to seal to for a published wrapping key: its `mlKem1024Key` under
    /// v3 when the publisher gave one (`keys/import-wrapping-key/0.3`,
    /// `vtc/storage/credentials/recipient/0.4`), else its `kemKey` under v2
    /// (`…/0.2`), otherwise the X25519 counterpart of its Ed25519 `did:key`
    /// under v1. The specifications say a producer that implements v3 SHOULD
    /// seal to `mlKem1024Key` rather than `kemKey`; the publisher chose to
    /// offer it, so this is no downgrade question. A key that does not decode
    /// is an error, never a reason to fall back to another suite.
    pub fn for_published_key(
        did_key: &str,
        kem_key: Option<&str>,
        mlkem1024_key: Option<&str>,
    ) -> Result<Self, SealedTransferError> {
        if let Some(key) = mlkem1024_key {
            return Ok(Self::MlKem1024(MlKem1024PublicKey::from_wire(key)?));
        }
        match kem_key {
            Some(kem) => Ok(Self::XWing(XWingPublicKey::from_wire(kem)?)),
            None => affinidi_crypto::did_key::did_key_to_ed25519_pub(did_key)
                .and_then(|ed| affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed))
                .map(Self::X25519)
                .map_err(|e| SealedTransferError::Wire(format!("not an Ed25519 did:key: {e}"))),
        }
    }

    /// The wire version a bundle sealed to this recipient carries.
    pub fn version(&self) -> u8 {
        match self {
            Self::X25519(_) => VERSION,
            Self::XWing(_) => VERSION_V2,
            Self::MlKem1024(_) => VERSION_V3,
        }
    }

    /// Refuse this recipient when its suite is below `minimum`, the
    /// producer's floor ([`minimum_version`]).
    pub fn require_at_least(&self, minimum: u8) -> Result<(), SealedTransferError> {
        let got = self.version();
        if got < minimum {
            return Err(SealedTransferError::BelowMinimumVersion { minimum, got });
        }
        Ok(())
    }
}

/// The lowest wire version this process seals to; `1` (no floor) until
/// [`set_minimum_version`] raises it.
static MINIMUM_VERSION: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(VERSION);

/// Set the producer's floor: [`seal_payload_to`] refuses a recipient whose
/// suite is below `version` rather than sealing under it. `3` admits only
/// ML-KEM-1024. Called once at boot from the `[crypto]` policy.
pub fn set_minimum_version(version: u8) -> Result<(), SealedTransferError> {
    if !(VERSION..=VERSION_V3).contains(&version) {
        return Err(SealedTransferError::UnsupportedVersion(version));
    }
    MINIMUM_VERSION.store(version, std::sync::atomic::Ordering::Relaxed);
    Ok(())
}

/// The floor [`set_minimum_version`] set.
pub fn minimum_version() -> u8 {
    MINIMUM_VERSION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Seal a [`SealedPayloadV1`] for delivery to `recipient_pubkey` under the v1
/// (X25519) suite. [`seal_payload_to`] seals to either suite.
///
/// `bundle_id` should be the consumer's request nonce. The producer's
/// [`NonceStore`] is consulted to enforce single-use semantics: re-sealing the
/// same `bundle_id` returns [`SealedTransferError::NonceReplay`].
pub async fn seal_payload(
    recipient_pubkey: &[u8; 32],
    bundle_id: [u8; 16],
    producer: ProducerAssertion,
    payload: &SealedPayloadV1,
    nonce_store: &dyn NonceStore,
) -> Result<SealedBundle, SealedTransferError> {
    seal_payload_to(
        &Recipient::X25519(*recipient_pubkey),
        bundle_id,
        producer,
        payload,
        nonce_store,
    )
    .await
}

/// Seal a [`SealedPayloadV1`] to `recipient`, under the suite its key names.
///
/// Single-use per `bundle_id`, as [`seal_payload`].
pub async fn seal_payload_to(
    recipient: &Recipient,
    bundle_id: [u8; 16],
    producer: ProducerAssertion,
    payload: &SealedPayloadV1,
    nonce_store: &dyn NonceStore,
) -> Result<SealedBundle, SealedTransferError> {
    recipient.require_at_least(minimum_version())?;
    nonce_store.check_and_record(&bundle_id).await?;

    let version = recipient.version();
    let mut chunks = Vec::new();
    for plaintext in chunk_plaintexts(version, payload, bundle_id, &producer)? {
        let aad = plaintext.aad(DEFAULT_DIGEST_ALGO);
        let pt_cbor = cbor_zeroizing(&plaintext)?;
        let mut sealed_cbor = Vec::new();
        match recipient {
            Recipient::X25519(pk) => {
                ciborium::ser::into_writer(&hpke_seal(pk, &pt_cbor, &aad)?, &mut sealed_cbor)
            }
            Recipient::XWing(pk) => {
                ciborium::ser::into_writer(&hpke_seal_v2(pk, &pt_cbor, &aad)?, &mut sealed_cbor)
            }
            Recipient::MlKem1024(pk) => {
                ciborium::ser::into_writer(&hpke_seal_v3(pk, &pt_cbor, &aad)?, &mut sealed_cbor)
            }
        }
        .map_err(|e| SealedTransferError::CborEncode(e.to_string()))?;
        chunks.push(ArmoredChunk {
            chunk_index: plaintext.chunk_index,
            total_chunks: plaintext.total_chunks,
            sealed_bytes: sealed_cbor,
        });
    }

    Ok(SealedBundle {
        version,
        bundle_id,
        digest_algo: DEFAULT_DIGEST_ALGO.to_string(),
        chunks,
    })
}

/// `value`'s CBOR encoding in a buffer zeroized on drop and sized exactly,
/// by a counting pass first, so no reallocation leaves a copy of a
/// key-bearing cleartext behind.
fn cbor_zeroizing<T: serde::Serialize>(
    value: &T,
) -> Result<zeroize::Zeroizing<Vec<u8>>, SealedTransferError> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let encode =
        |e: ciborium::ser::Error<std::io::Error>| SealedTransferError::CborEncode(e.to_string());
    let mut count = Count(0);
    ciborium::ser::into_writer(value, &mut count).map_err(encode)?;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(count.0));
    ciborium::ser::into_writer(value, &mut *out).map_err(encode)?;
    Ok(out)
}

/// Split `payload`'s CBOR encoding into the chunk plaintexts [`seal_payload`]
/// seals, one HPKE call each; chunk 0 carries the producer.
fn chunk_plaintexts(
    version: u8,
    payload: &SealedPayloadV1,
    bundle_id: [u8; 16],
    producer: &ProducerAssertion,
) -> Result<Vec<ChunkPlaintext>, SealedTransferError> {
    let payload_bytes = cbor_zeroizing(payload)?;

    let total_chunks_usize = payload_bytes.len().div_ceil(MAX_PAYLOAD_FRAGMENT).max(1);
    let total_chunks: u16 = total_chunks_usize
        .try_into()
        .map_err(|_| SealedTransferError::Wire("payload too large for u16 chunk count".into()))?;

    Ok((0..total_chunks_usize)
        .map(|i| {
            let start = i * MAX_PAYLOAD_FRAGMENT;
            let end = (start + MAX_PAYLOAD_FRAGMENT).min(payload_bytes.len());
            ChunkPlaintext {
                version,
                bundle_id,
                chunk_index: i as u16,
                total_chunks,
                producer_did: (i == 0).then(|| producer.producer_did.clone()),
                producer_assertion: (i == 0).then(|| producer.clone()),
                payload_fragment: payload_bytes[start..end].to_vec(),
            }
        })
        .collect())
}

/// The longest armored text [`seal_payload`] can produce for `payload` from
/// `producer`, computed without sealing anything.
///
/// The length of a sealed bundle is not a function of its payload's length
/// alone: each chunk's HPKE ciphertext — random bytes — is carried as a CBOR
/// array of integers, one byte for a value below 24 and two for any other, and
/// the bundle id is carried the same way inside the plaintext. This takes every
/// such byte at its widest (and the AEAD tag at its fixed 16 bytes), so the
/// armor of every bundle `seal_payload` makes of this payload is at most this
/// long, whatever the randomness. A producer that must keep its answer under a
/// bound (`external/credentials/issue/0.3` item 7) can tell from it how much of
/// a payload is certain to fit.
pub fn sealed_armor_len_bound(
    payload: &SealedPayloadV1,
    producer: &ProducerAssertion,
) -> Result<usize, SealedTransferError> {
    sealed_armor_len_bound_for(VERSION, payload, producer)
}

/// [`sealed_armor_len_bound`] for a bundle of wire version `version`
/// ([`Recipient::version`]). A v2 chunk carries a 1120-byte encapsulation, and
/// a v3 chunk a 1568-byte one, as a byte string, so their bound is fixed by
/// length rather than by value.
pub fn sealed_armor_len_bound_for(
    version: u8,
    payload: &SealedPayloadV1,
    producer: &ProducerAssertion,
) -> Result<usize, SealedTransferError> {
    /// The AEAD tag (ChaCha20-Poly1305 and AES-256-GCM alike), appended to every HPKE ciphertext.
    const AEAD_TAG_LEN: usize = 16;
    let pq_encap_len = match version {
        VERSION => None,
        VERSION_V2 => Some(hpke::XWING_ENCAP_LEN),
        VERSION_V3 => Some(hpke::MLKEM1024_ENCAP_LEN),
        _ => return Err(SealedTransferError::UnsupportedVersion(version)),
    };
    let widest_id = [0xff; 16];
    let mut chunks = Vec::new();
    for plaintext in chunk_plaintexts(version, payload, widest_id, producer)? {
        let pt_cbor = cbor_zeroizing(&plaintext)?;
        let mut sealed_cbor = Vec::new();
        if let Some(encap_len) = pq_encap_len {
            let widest = HpkeSealedV2 {
                kem_encap: vec![0xff; encap_len],
                aead_ciphertext: vec![0xff; pt_cbor.len() + AEAD_TAG_LEN],
            };
            ciborium::ser::into_writer(&widest, &mut sealed_cbor)
        } else {
            let widest = HpkeSealed {
                kem_encap: [0xff; 32],
                aead_ciphertext: vec![0xff; pt_cbor.len() + AEAD_TAG_LEN],
            };
            ciborium::ser::into_writer(&widest, &mut sealed_cbor)
        }
        .map_err(|e| SealedTransferError::CborEncode(e.to_string()))?;
        chunks.push(ArmoredChunk {
            chunk_index: plaintext.chunk_index,
            total_chunks: plaintext.total_chunks,
            sealed_bytes: sealed_cbor,
        });
    }
    Ok(armor::encode(&SealedBundle {
        version,
        bundle_id: widest_id,
        digest_algo: DEFAULT_DIGEST_ALGO.to_string(),
        chunks,
    })
    .len())
}

/// The result of opening a sealed bundle: the payload, plus the producer
/// assertion the caller must verify against its trust policy.
#[derive(Debug)]
pub struct OpenedBundle {
    /// The bundle's wire version: which suite sealed it, and so which
    /// `DidSigned` domain tag its producer assertion verifies under.
    pub version: u8,
    pub payload: SealedPayloadV1,
    pub producer: ProducerAssertion,
    pub bundle_id: [u8; 16],
}

/// Policy for opening a bundle whose producer uses the `PinnedOnly`
/// assertion (no in-band integrity anchor).
///
/// PinnedOnly tells the opener "the bundle itself carries no proof of
/// who produced it — rely on something outside the bundle for that".
/// If that "something outside" is missing, opening the bundle means
/// trusting anyone who happened to know the recipient's X25519 public
/// key. The enum forces the caller to name what the outside trust
/// anchor is.
#[derive(Debug, Clone, Copy)]
pub enum PinnedOnlyPolicy {
    /// Require the caller to supply `expect_digest` to
    /// [`open_bundle_with_policy`]. The OOB digest is the integrity
    /// anchor. This is the safe default and what `open_bundle` uses.
    RequireOobDigest,
    /// The caller has an independent trust anchor — e.g. the bundle
    /// arrived over an authenticated HTTP session, or is consumed
    /// inside a single-process key-import handshake where the peer is
    /// the same authenticated caller. Document the anchor at the call
    /// site. Using this variant without a real anchor is equivalent to
    /// accepting bundles from anyone who knows the recipient pubkey.
    CallerHasIndependentTrustAnchor,
}

/// Open a [`SealedBundle`] with the recipient's secret. Performs:
///
/// 1. Optional canonical-digest verification when `expect_digest` is `Some`.
/// 2. Per-chunk HPKE open with header AAD binding.
/// 3. Chunk header consistency + reassembly.
/// 4. Extraction of the chunk-0 producer assertion.
/// 5. Coupling check: if the producer's assertion is `PinnedOnly`,
///    `expect_digest` **must** have been supplied. PinnedOnly carries
///    no in-band integrity anchor, so the out-of-band digest is the
///    only thing preventing a party with the recipient's X25519 public
///    key from forging a bundle. See
///    [`SealedTransferError::PinnedOnlyRequiresDigest`].
///
/// The caller is then responsible for verifying the producer assertion against
/// its trust policy via
/// [`crate::sealed_transfer::verify::verify_producer_assertion_with_pubkey`].
///
/// For flows where the trust anchor is elsewhere (HTTP session auth on
/// a key-import endpoint, in-process handoff, etc.), use
/// [`open_bundle_with_policy`] with
/// [`PinnedOnlyPolicy::CallerHasIndependentTrustAnchor`].
pub fn open_bundle(
    recipient_secret: &[u8; 32],
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
) -> Result<OpenedBundle, SealedTransferError> {
    open_bundle_with_policy(
        recipient_secret,
        bundle,
        expect_digest,
        PinnedOnlyPolicy::RequireOobDigest,
    )
}

/// Variant of [`open_bundle`] that accepts an explicit policy for
/// PinnedOnly producer assertions. Prefer `open_bundle` unless the
/// trust anchor is explicitly elsewhere.
pub fn open_bundle_with_policy(
    recipient_secret: &[u8; 32],
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    match bundle.version {
        VERSION => {}
        VERSION_V2 => return Err(SealedTransferError::PostQuantumBundle),
        VERSION_V3 => return Err(SealedTransferError::MlKem1024Bundle),
        other => return Err(SealedTransferError::UnsupportedVersion(other)),
    }
    open_inner(
        Opener::X25519(recipient_secret),
        bundle,
        expect_digest,
        pinned_policy,
    )
}

/// Open a v2 (X-Wing) bundle with the consumer's X-Wing secret.
///
/// **Refuses a v1 bundle** ([`SealedTransferError::Downgrade`]): a consumer
/// that asked for v2 and accepted v1 would let whoever relays the request
/// strip the post-quantum key and have the producer seal under X25519 alone
/// (post-quantum design note §5.3). Otherwise as [`open_bundle_with_policy`].
pub fn open_bundle_v2(
    recipient_secret: &XWingSecret,
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    if bundle.version != VERSION_V2 {
        return Err(SealedTransferError::Downgrade {
            asked: VERSION_V2,
            got: bundle.version,
        });
    }
    open_inner(
        Opener::XWing(recipient_secret),
        bundle,
        expect_digest,
        pinned_policy,
    )
}

/// Open a v3 (ML-KEM-1024) bundle with the consumer's ML-KEM-1024 secret.
///
/// **Refuses every other version** ([`SealedTransferError::Downgrade`]), v2
/// included: a consumer that asked for ML-KEM-1024 asked for exactly that
/// suite. Otherwise as [`open_bundle_with_policy`].
pub fn open_bundle_v3(
    recipient_secret: &MlKem1024Secret,
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    if bundle.version != VERSION_V3 {
        return Err(SealedTransferError::Downgrade {
            asked: VERSION_V3,
            got: bundle.version,
        });
    }
    open_inner(
        Opener::MlKem1024(recipient_secret),
        bundle,
        expect_digest,
        pinned_policy,
    )
}

/// Open a bundle of any version, by the version its armor names: v1 with
/// `x25519_secret`, v2 with `xwing_secret`, v3 with `mlkem1024_secret`.
///
/// For a recipient that **published** both keys and takes either — a VTA's
/// import wrapping key (`keys/import-wrapping-key/0.2`), a community's storage
/// key (`vtc/storage/credentials/recipient/0.2`) — where the producer chooses
/// the suite. A consumer that **asked** for v2 must use [`open_bundle_v2`]
/// instead, which refuses v1: here a v1 bundle is not a downgrade, because the
/// recipient never asked for anything. A v2 bundle with no `xwing_secret` is
/// refused as [`SealedTransferError::PostQuantumBundle`], as the v1 opener
/// refuses it, and a v3 bundle with no `mlkem1024_secret` as
/// [`SealedTransferError::MlKem1024Bundle`]; any other version as
/// [`SealedTransferError::UnsupportedVersion`].
pub fn open_bundle_by_version(
    x25519_secret: &[u8; 32],
    xwing_secret: Option<&XWingSecret>,
    mlkem1024_secret: Option<&MlKem1024Secret>,
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    match bundle.version {
        VERSION => open_bundle_with_policy(x25519_secret, bundle, expect_digest, pinned_policy),
        VERSION_V2 => match xwing_secret {
            Some(sk) => open_bundle_v2(sk, bundle, expect_digest, pinned_policy),
            None => Err(SealedTransferError::PostQuantumBundle),
        },
        VERSION_V3 => match mlkem1024_secret {
            Some(sk) => open_bundle_v3(sk, bundle, expect_digest, pinned_policy),
            None => Err(SealedTransferError::MlKem1024Bundle),
        },
        other => Err(SealedTransferError::UnsupportedVersion(other)),
    }
}

/// The suite a consumer's own request asked the producer to seal under.
///
/// A consumer keeps only the 32-byte Ed25519 seed between writing a request
/// and opening the bundle that answers it; persist this beside the seed (it
/// serialises as `"v1"` / `"v2"` / `"v3"`) and hand both to [`open_requested_bundle`],
/// so the open cannot pick the wrong suite. The request itself also says:
/// [`BootstrapRequest::requested_suite`],
/// [`crate::provision_integration::BootstrapRequest::requested_suite`],
/// [`crate::provision_integration::SignedEphemeralRequest::requested_suite`].
///
/// **When no suite was persisted** (a seed stored before the suite was, or a
/// lost record), never default to [`RequestedSuite::V1`]: that reopens the
/// downgrade a v2 request exists to refuse. Recover the suite only from the
/// signed request itself, and only after its proof verifies, its holder is the
/// seed's own `did:key`, and any `kemKey` / `mlKem1024Key` it carries equals
/// the seed's X-Wing / ML-KEM-1024 key ([`derive_xwing_keypair`],
/// [`derive_mlkem1024_keypair`]); a request that fails any of these, or is
/// missing, refuses the open. Never read a KEM key from an unverified copy.
///
/// Deserialising refuses any name but `"v1"` / `"v2"` / `"v3"` — a name
/// persisted by a newer build fails closed here. Never add a
/// `#[serde(other)]` fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum RequestedSuite {
    /// v1: X25519, the key derived from the seed's `did:key`
    /// ([`ed25519_seed_to_x25519_secret`]). The request carried no KEM key.
    V1,
    /// v2: X-Wing (ML-KEM-768 + X25519), the key derived from the seed
    /// ([`derive_xwing_keypair`]). The request carried it as its KEM key.
    V2,
    /// v3: ML-KEM-1024, the key derived from the seed
    /// ([`derive_mlkem1024_keypair`]). The request carried it as its
    /// ML-KEM-1024 key.
    V3,
}

impl RequestedSuite {
    /// The wire version a bundle answering this request must carry.
    pub fn version(self) -> u8 {
        match self {
            Self::V1 => VERSION,
            Self::V2 => VERSION_V2,
            Self::V3 => VERSION_V3,
        }
    }

    /// The suite for a wire version; any other version is refused.
    pub fn from_version(version: u8) -> Result<Self, SealedTransferError> {
        match version {
            VERSION => Ok(Self::V1),
            VERSION_V2 => Ok(Self::V2),
            VERSION_V3 => Ok(Self::V3),
            other => Err(SealedTransferError::UnsupportedVersion(other)),
        }
    }
}

/// Open the bundle that answers a consumer's own request, with the suite that
/// request asked for, from the seed the consumer kept.
///
/// Derives the opening secret from `ed25519_seed` for `suite` — the X25519
/// secret for [`RequestedSuite::V1`], the X-Wing secret for
/// [`RequestedSuite::V2`], the ML-KEM-1024 secret for [`RequestedSuite::V3`]
/// — and opens as [`open_bundle_with_policy`] / [`open_bundle_v2`] /
/// [`open_bundle_v3`] do. A v2 or v3 request **refuses every other version**
/// ([`SealedTransferError::Downgrade`]): a relay could have stripped or
/// swapped the request's KEM key. A v1 request refuses a v2 or v3 bundle
/// ([`SealedTransferError::PostQuantumBundle`],
/// [`SealedTransferError::MlKem1024Bundle`]).
///
/// This is the open for a consumer that **asked**. A recipient that published
/// both keys and takes either uses [`open_bundle_by_version`].
///
/// `suite` must be the one persisted beside the seed. If none was, do not
/// default it to [`RequestedSuite::V1`]; see [`RequestedSuite`] for the only
/// way to recover it (from the verified signed request).
pub fn open_requested_bundle(
    ed25519_seed: &[u8; 32],
    suite: RequestedSuite,
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    match suite {
        RequestedSuite::V1 => {
            let secret = ed25519_seed_to_x25519_secret(ed25519_seed);
            open_bundle_with_policy(&secret, bundle, expect_digest, pinned_policy)
        }
        RequestedSuite::V2 => {
            let (secret, _) = derive_xwing_keypair(ed25519_seed);
            open_bundle_v2(&secret, bundle, expect_digest, pinned_policy)
        }
        RequestedSuite::V3 => {
            let (secret, _) = derive_mlkem1024_keypair(ed25519_seed);
            open_bundle_v3(&secret, bundle, expect_digest, pinned_policy)
        }
    }
}

/// The secret a bundle is opened with; its suite must be the bundle's.
enum Opener<'a> {
    X25519(&'a [u8; 32]),
    XWing(&'a XWingSecret),
    MlKem1024(&'a MlKem1024Secret),
}

fn open_inner(
    opener: Opener<'_>,
    bundle: &SealedBundle,
    expect_digest: Option<&str>,
    pinned_policy: PinnedOnlyPolicy,
) -> Result<OpenedBundle, SealedTransferError> {
    if let Some(expected) = expect_digest {
        let got = bundle_digest(bundle);
        if !constant_time_eq(expected.as_bytes(), got.as_bytes()) {
            return Err(SealedTransferError::DigestMismatch {
                expected: expected.to_string(),
                got,
            });
        }
    }

    let mut plaintexts: Vec<ChunkPlaintext> = Vec::with_capacity(bundle.chunks.len());
    for chunk in &bundle.chunks {
        // Build the AAD from the *armor-declared* chunk header. If the AEAD
        // open succeeds, the inner header matches the outer (the inner header
        // was the AAD at seal time).
        let header_for_aad = ChunkPlaintext {
            version: bundle.version,
            bundle_id: bundle.bundle_id,
            chunk_index: chunk.chunk_index,
            total_chunks: chunk.total_chunks,
            producer_did: None,
            producer_assertion: None,
            payload_fragment: Vec::new(),
        };
        let aad = header_for_aad.aad(&bundle.digest_algo);
        // The chunk's cleartext, zeroized on drop: for a key-bearing bundle it
        // holds private keys.
        let pt_bytes = zeroize::Zeroizing::new(match opener {
            Opener::X25519(sk) => {
                let sealed: HpkeSealed = ciborium::de::from_reader(&chunk.sealed_bytes[..])
                    .map_err(|e| SealedTransferError::CborDecode(e.to_string()))?;
                hpke_open(sk, &sealed, &aad)?
            }
            Opener::XWing(sk) => {
                let sealed: HpkeSealedV2 = ciborium::de::from_reader(&chunk.sealed_bytes[..])
                    .map_err(|e| SealedTransferError::CborDecode(e.to_string()))?;
                hpke_open_v2(sk, &sealed, &aad)?
            }
            Opener::MlKem1024(sk) => {
                let sealed: HpkeSealedV3 = ciborium::de::from_reader(&chunk.sealed_bytes[..])
                    .map_err(|e| SealedTransferError::CborDecode(e.to_string()))?;
                hpke_open_v3(sk, &sealed, &aad)?
            }
        });
        let pt: ChunkPlaintext = ciborium::de::from_reader(&pt_bytes[..])
            .map_err(|e| SealedTransferError::CborDecode(e.to_string()))?;
        if pt.version != bundle.version
            || pt.bundle_id != bundle.bundle_id
            || pt.chunk_index != chunk.chunk_index
            || pt.total_chunks != chunk.total_chunks
        {
            return Err(SealedTransferError::ChunkMismatch(
                "inner header != armor header".into(),
            ));
        }
        plaintexts.push(pt);
    }

    // Extract chunk-0 assertion before consuming the vec for reassembly.
    let chunk0 = plaintexts
        .iter()
        .find(|p| p.chunk_index == 0)
        .ok_or(SealedTransferError::MissingAssertion)?;
    let producer = chunk0
        .producer_assertion
        .clone()
        .ok_or(SealedTransferError::MissingAssertion)?;
    let declared_did = chunk0
        .producer_did
        .clone()
        .ok_or(SealedTransferError::MissingAssertion)?;
    if declared_did != producer.producer_did {
        return Err(SealedTransferError::ProducerMismatch {
            declared: declared_did,
            expected: producer.producer_did.clone(),
        });
    }

    let payload_bytes = zeroize::Zeroizing::new(chunk::reassemble(plaintexts)?);
    let payload: SealedPayloadV1 = ciborium::de::from_reader(&payload_bytes[..])
        .map_err(|e| SealedTransferError::CborDecode(e.to_string()))?;

    // PinnedOnly + no OOB digest = no integrity anchor unless the
    // caller has named an out-of-band trust anchor (e.g. HTTP session
    // auth). DidSigned verifies via crypto in the caller; Attested via
    // nitro quote verification.
    if matches!(producer.proof, AssertionProof::PinnedOnly)
        && expect_digest.is_none()
        && matches!(pinned_policy, PinnedOnlyPolicy::RequireOobDigest)
    {
        return Err(SealedTransferError::PinnedOnlyRequiresDigest);
    }

    Ok(OpenedBundle {
        version: bundle.version,
        payload,
        producer,
        bundle_id: bundle.bundle_id,
    })
}

/// Constant-time byte-slice equality. Returns `false` for different-length
/// inputs without short-circuiting on content.
///
/// Exported so other crates can use a single, audited implementation for
/// secret-dependent comparisons (challenge matching, DID equality on
/// authenticate, etc.). Do not use `==` for anything derived from a
/// challenge, token, or other secret-adjacent material.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        acc |= x ^ y;
    }
    acc == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::CredentialBundle;

    fn sample_payload() -> SealedPayloadV1 {
        SealedPayloadV1::AdminCredential(Box::new(CredentialBundle::new(
            "did:key:z6Mk123",
            "z1234567890",
            "did:key:z6MkVTA",
        )))
    }

    fn sample_assertion(producer_did: String) -> ProducerAssertion {
        ProducerAssertion {
            producer_did,
            proof: AssertionProof::PinnedOnly,
        }
    }

    /// The bound holds for every seal, single- and multi-chunk, and is close:
    /// a producer refusing on it gives up little.
    #[tokio::test]
    async fn no_seal_is_longer_than_the_armor_bound() {
        use super::external::{ExternalCredentialPayload, PresignedEntry};
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let producer = sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        for n in [1usize, 8, 64] {
            let entry = |i: usize| PresignedEntry {
                index: i as u32,
                operation: "upload-part".into(),
                method: "PUT".into(),
                url: format!("https://s3.example/b/{}?partNumber={i}", "k".repeat(1024)),
                headers: [("Content-Length".to_string(), "5242880".to_string())].into(),
                expires_at: "2026-10-10T10:05:00Z".into(),
            };
            let payload = SealedPayloadV1::ExternalCredential(Box::new(
                ExternalCredentialPayload::PresignedRequests {
                    requests: (0..n).map(entry).collect(),
                    expires_at: "2026-10-10T10:05:00Z".into(),
                },
            ));
            let bound = sealed_armor_len_bound(&payload, &producer).unwrap();
            for _ in 0..16 {
                let (_sk, pk) = generate_keypair();
                let mut id = [0u8; 16];
                getrandom::fill(&mut id).unwrap();
                let bundle = seal_payload(&pk, id, producer.clone(), &payload, &store)
                    .await
                    .unwrap();
                let len = armor::encode(&bundle).len();
                assert!(len <= bound, "{n} entries: sealed {len} > bound {bound}");
                assert!(
                    bound - len < bound / 10,
                    "{n} entries: bound {bound} is far above sealed {len}"
                );
            }
        }
    }

    #[tokio::test]
    async fn round_trip_single_chunk() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let bundle_id = [7u8; 16];

        let bundle = seal_payload(&recip_pk, bundle_id, assertion, &sample_payload(), &store)
            .await
            .unwrap();

        assert_eq!(bundle.chunks.len(), 1);

        // PinnedOnly assertion requires an OOB digest — the bundle has
        // no in-band integrity anchor otherwise.
        let digest = bundle_digest(&bundle);
        let opened = open_bundle(&recip_sk, &bundle, Some(&digest)).unwrap();
        assert_eq!(opened.bundle_id, bundle_id);
        match opened.payload {
            SealedPayloadV1::AdminCredential(c) => assert_eq!(c.did, "did:key:z6Mk123"),
            _ => panic!("wrong payload variant"),
        }
    }

    #[tokio::test]
    async fn round_trip_multi_chunk() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let bundle_id = [9u8; 16];

        // Force multi-chunk by stuffing a large LabeledKey set.
        let big_keys: Vec<LabeledKey> = (0..2048)
            .map(|i| LabeledKey {
                label: format!("k-{i}"),
                key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                key_type: Some("ed25519".to_string()),
            })
            .collect();
        let payload = SealedPayloadV1::AdminKeySet(big_keys);

        let bundle = seal_payload(&recip_pk, bundle_id, assertion, &payload, &store)
            .await
            .unwrap();
        assert!(bundle.chunks.len() > 1, "expected multi-chunk bundle");

        let digest = bundle_digest(&bundle);
        let opened = open_bundle(&recip_sk, &bundle, Some(&digest)).unwrap();
        match opened.payload {
            SealedPayloadV1::AdminKeySet(keys) => assert_eq!(keys.len(), 2048),
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn round_trip_messaging_bridge_credentials() {
        // Issue #512: a connector's platform secrets seal/open through the
        // additive `MessagingBridgeCredentials` variant with no change to the
        // framing or existing variants.
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let bundle_id = [12u8; 16];

        let mut fields = serde_json::Map::new();
        fields.insert("botToken".into(), serde_json::json!("123:abc"));
        fields.insert(
            "registration".into(),
            serde_json::json!({ "number": "+15551234", "captcha": "tok" }),
        );
        let payload = SealedPayloadV1::MessagingBridgeCredentials(Box::new(
            MessagingBridgeCredentialsBundle {
                platform: "telegram".to_string(),
                fields: fields.clone(),
            },
        ));

        let bundle = seal_payload(&recip_pk, bundle_id, assertion, &payload, &store)
            .await
            .unwrap();
        let digest = bundle_digest(&bundle);
        let opened = open_bundle(&recip_sk, &bundle, Some(&digest)).unwrap();
        match opened.payload {
            SealedPayloadV1::MessagingBridgeCredentials(b) => {
                assert_eq!(b.platform, "telegram");
                assert_eq!(b.fields, fields);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    /// The seed-mnemonic payload round-trips, and its `Debug` never prints
    /// the words — the one property a root-seed type must not lose.
    #[tokio::test]
    async fn seed_mnemonic_roundtrips_and_redacts() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let words = "abandon ability able about above absent absorb abstract";
        let payload = SealedPayloadV1::SeedMnemonic(Box::new(SeedMnemonicBundle {
            mnemonic: words.to_string(),
            vta_did: Some("did:webvh:scid:vta.example".into()),
        }));
        assert!(!format!("{payload:?}").contains("abandon"));

        let bundle = seal_payload(&recip_pk, [13u8; 16], assertion, &payload, &store)
            .await
            .unwrap();
        let digest = bundle_digest(&bundle);
        match open_bundle(&recip_sk, &bundle, Some(&digest))
            .unwrap()
            .payload
        {
            SealedPayloadV1::SeedMnemonic(m) => assert_eq!(m.mnemonic, words),
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[tokio::test]
    async fn replay_rejected_by_nonce_store() {
        let (_recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let bundle_id = [1u8; 16];

        seal_payload(
            &recip_pk,
            bundle_id,
            assertion.clone(),
            &sample_payload(),
            &store,
        )
        .await
        .unwrap();
        let err = seal_payload(&recip_pk, bundle_id, assertion, &sample_payload(), &store)
            .await
            .unwrap_err();
        assert!(matches!(err, SealedTransferError::NonceReplay));
    }

    #[tokio::test]
    async fn digest_mismatch_rejected() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [2u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();
        let err = open_bundle(&recip_sk, &bundle, Some("deadbeef")).unwrap_err();
        assert!(matches!(err, SealedTransferError::DigestMismatch { .. }));
    }

    #[tokio::test]
    async fn digest_match_accepted() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [3u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();
        let digest = bundle_digest(&bundle);
        open_bundle(&recip_sk, &bundle, Some(&digest)).unwrap();
    }

    #[tokio::test]
    async fn armor_round_trip() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [4u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();
        let armored = armor::encode(&bundle);
        assert!(armored.contains("BEGIN VTA SEALED BUNDLE"));
        let parsed = armor::decode(&armored).unwrap();
        assert_eq!(parsed.len(), 1);
        let digest = bundle_digest(&parsed[0]);
        let opened = open_bundle(&recip_sk, &parsed[0], Some(&digest)).unwrap();
        match opened.payload {
            SealedPayloadV1::AdminCredential(c) => assert_eq!(c.did, "did:key:z6Mk123"),
            _ => panic!("wrong variant"),
        }
    }

    #[tokio::test]
    async fn pinned_only_without_digest_rejected() {
        // The S-10 coupling: a bundle that uses PinnedOnly has no
        // in-band integrity anchor, so opening without supplying an
        // OOB digest must fail closed rather than silently succeed.
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [11u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();

        let err = open_bundle(&recip_sk, &bundle, None)
            .expect_err("PinnedOnly without OOB digest must be rejected");
        assert!(
            matches!(err, SealedTransferError::PinnedOnlyRequiresDigest),
            "expected PinnedOnlyRequiresDigest, got {err:?}"
        );
    }

    #[tokio::test]
    async fn armor_corruption_caught_by_crc24() {
        let (_recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [5u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();
        let mut armored = armor::encode(&bundle);
        // Flip one base64 character somewhere in the middle of the body.
        let body_offset = armored.find("\n\n").unwrap() + 2;
        let flipped = if armored.as_bytes()[body_offset] == b'A' {
            "B"
        } else {
            "A"
        };
        armored.replace_range(body_offset..body_offset + 1, flipped);
        let err = armor::decode(&armored).unwrap_err();
        assert!(
            matches!(err, SealedTransferError::Crc24Mismatch { .. }),
            "expected Crc24Mismatch, got {err:?}"
        );
    }

    #[tokio::test]
    async fn aad_tamper_caught_by_aead() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [6u8; 16], assertion, &sample_payload(), &store)
            .await
            .unwrap();
        // Tamper: rewrite the bundle.bundle_id without re-sealing. The inner
        // chunk's AAD will use the new bundle_id, which will not match the AAD
        // used at seal time.
        let mut tampered = bundle.clone();
        tampered.bundle_id = [0xff; 16];
        let err = open_bundle(&recip_sk, &tampered, None).unwrap_err();
        assert!(matches!(err, SealedTransferError::Hpke(_)));
    }

    /// Helper: round-trip a SealedBundle through armor → mutate text →
    /// decode → open. Returns the open error.
    async fn roundtrip_with_armor_mutation(
        mutate: impl FnOnce(&mut String),
    ) -> SealedTransferError {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();

        let bundle = seal_payload(&recip_pk, [7u8; 16], assertion, &sample_payload(), &store)
            .await
            .expect("seal");

        let mut armored = armor::encode(&bundle);
        mutate(&mut armored);

        // Some mutations cause armor::decode to fail (e.g. Bundle-Id hex
        // invalidation); others land at AEAD-open. Either is acceptable —
        // the test asserts the open path NEVER returns an OpenedBundle for
        // mutated armor.
        match armor::decode(&armored) {
            Ok(bundles) => {
                let merged = bundles.into_iter().next().expect("at least one bundle");
                open_bundle(&recip_sk, &merged, None).expect_err("open must fail")
            }
            Err(e) => e,
        }
    }

    #[tokio::test]
    async fn armor_bundle_id_tamper_caught() {
        // Flip a hex char in the Bundle-Id header. Either the parser
        // rejects (still valid hex but different bytes) or AEAD fails on
        // open because AAD is built from the (tampered) armor header.
        let err = roundtrip_with_armor_mutation(|s| {
            let line = s.find("Bundle-Id: ").expect("Bundle-Id present");
            let hex_start = line + "Bundle-Id: ".len();
            // Flip one hex nibble. Valid hex → parser accepts → AEAD rejects.
            let flipped = if s.as_bytes()[hex_start] == b'0' {
                "1"
            } else {
                "0"
            };
            s.replace_range(hex_start..hex_start + 1, flipped);
        })
        .await;
        // Could be Hpke (AEAD AAD mismatch) or Armor (less likely path).
        // Both are acceptable — the test asserts open does not succeed.
        assert!(matches!(
            err,
            SealedTransferError::Hpke(_) | SealedTransferError::Armor(_)
        ));
    }

    #[tokio::test]
    async fn armor_chunk_count_tamper_caught() {
        // Mutate the Chunk header's total to claim more chunks than were
        // produced. Triggers either an "out of range" armor error (1/2 with
        // only one block) or chunk-mismatch on reassembly.
        let err = roundtrip_with_armor_mutation(|s| {
            let line = s.find("Chunk: 1/1").expect("Chunk: 1/1 present");
            // Rewrite "Chunk: 1/1" → "Chunk: 1/9" (claim 9 total chunks
            // when only 1 was sealed). AAD includes total_chunks → AEAD
            // open fails on the AAD mismatch.
            let at = line + "Chunk: 1/".len();
            s.replace_range(at..at + 1, "9");
        })
        .await;
        assert!(
            matches!(
                err,
                SealedTransferError::Hpke(_)
                    | SealedTransferError::ChunkMismatch(_)
                    | SealedTransferError::MissingChunks { .. }
                    | SealedTransferError::Armor(_)
            ),
            "expected Hpke / ChunkMismatch / MissingChunks / Armor, got {err:?}"
        );
    }

    #[tokio::test]
    async fn armor_digest_algo_tamper_caught() {
        // Swap "Digest-Algo: sha256" for a different (but plausible) algo.
        // AAD includes digest_algo → AEAD open fails on AAD mismatch.
        let err = roundtrip_with_armor_mutation(|s| {
            *s = s.replace("Digest-Algo: sha256", "Digest-Algo: sha512");
        })
        .await;
        assert!(matches!(err, SealedTransferError::Hpke(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn armor_unknown_header_rejected() {
        // Forward-compat hazard: prior to this guard, unknown headers were
        // silently dropped by the parser. A future header that participates
        // in AAD would be ignored on older parsers; an attacker could also
        // inject a header today with no covering AEAD. Reject at parse.
        let err = roundtrip_with_armor_mutation(|s| {
            // Insert a bogus header right after Version.
            *s = s.replace("Version: 1\n", "Version: 1\nX-Trust-Me: yes\n");
        })
        .await;
        match err {
            SealedTransferError::Armor(msg) => {
                assert!(
                    msg.contains("X-Trust-Me") || msg.contains("unknown header"),
                    "got {msg}"
                );
            }
            other => panic!("expected Armor(unknown header), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn missing_chunk_rejected() {
        let (recip_sk, recip_pk) = generate_keypair();
        let (_prod_sk, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let big_keys: Vec<LabeledKey> = (0..2048)
            .map(|i| LabeledKey {
                label: format!("k-{i}"),
                key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                key_type: None,
            })
            .collect();
        let payload = SealedPayloadV1::AdminKeySet(big_keys);
        let mut bundle = seal_payload(&recip_pk, [10u8; 16], assertion, &payload, &store)
            .await
            .unwrap();
        assert!(bundle.chunks.len() > 1);
        // Drop the last chunk.
        bundle.chunks.pop();
        let err = open_bundle(&recip_sk, &bundle, None).unwrap_err();
        assert!(
            matches!(err, SealedTransferError::MissingChunks { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn bootstrap_request_round_trip() {
        let (_seed, ed_pub) = generate_ed25519_keypair();
        let req = BootstrapRequest::new(ed_pub, [42u8; 16], Some("test".into()));
        // Wire field is a did:key string, not a raw pubkey.
        assert!(req.client_did.starts_with("did:key:z6Mk"));
        let json = serde_json::to_string(&req).unwrap();
        let back: BootstrapRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.decode_client_ed25519_pub().unwrap(), ed_pub);
        assert_eq!(back.decode_nonce().unwrap(), [42u8; 16]);
    }

    #[test]
    fn bootstrap_request_derives_x25519_pub_from_did_key() {
        // The producer only ever sees the did:key; it must derive the same
        // X25519 pubkey that would pair with the consumer-side X25519 secret
        // derived from the same Ed25519 seed.
        let (seed, ed_pub) = generate_ed25519_keypair();
        let req = BootstrapRequest::new(ed_pub, [1u8; 16], None);

        let producer_x25519 = req.decode_client_x25519_pub().unwrap();
        let consumer_x25519 = ed25519_seed_to_x25519_secret(&seed);

        // Round-trip through HPKE's own primitives to confirm the pair agrees.
        let sealed = hpke_seal(&producer_x25519, b"payload", b"aad").unwrap();
        let opened = hpke_open(&consumer_x25519, &sealed, b"aad").unwrap();
        assert_eq!(&opened, b"payload");
    }

    #[test]
    fn bootstrap_request_rejects_unknown_fields() {
        let json = r#"{
            "version": 1,
            "client_did": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "nonce": "AA",
            "requested_role": "Admin"
        }"#;
        assert!(serde_json::from_str::<BootstrapRequest>(json).is_err());
    }

    /// A v2 request seals to the X-Wing key, the armor says `Version: 2`, and
    /// the consumer opens it with the key derived from its seed.
    #[tokio::test]
    async fn v2_round_trip_through_the_request_and_armor() {
        let (seed, _) = generate_ed25519_keypair();
        let req = BootstrapRequest::new_v2(&seed, [3u8; 16], None);
        let recipient = req.recipient().unwrap();
        assert_eq!(recipient.version(), VERSION_V2);
        let (_p, prod_pk) = generate_ed25519_keypair();
        let assertion =
            sample_assertion(affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_pk));
        let store = InMemoryNonceStore::new();
        let bundle = seal_payload_to(
            &recipient,
            req.decode_nonce().unwrap(),
            assertion.clone(),
            &sample_payload(),
            &store,
        )
        .await
        .unwrap();
        let text = armor::encode(&bundle);
        assert!(text.contains("Version: 2\n"));
        assert!(
            text.len()
                <= sealed_armor_len_bound_for(VERSION_V2, &sample_payload(), &assertion).unwrap()
        );
        let decoded = armor::decode(&text).unwrap().remove(0);
        let digest = bundle_digest(&decoded);
        let (sk, _) = derive_xwing_keypair(&seed);
        let opened = open_bundle_v2(
            &sk,
            &decoded,
            Some(&digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .unwrap();
        assert_eq!(opened.version, VERSION_V2);
        assert_eq!(opened.bundle_id, [3u8; 16]);
        // The v1 opener has no key for it.
        assert!(matches!(
            open_bundle(
                &ed25519_seed_to_x25519_secret(&seed),
                &decoded,
                Some(&digest)
            ),
            Err(SealedTransferError::PostQuantumBundle)
        ));
    }

    /// A consumer that asked for v2 refuses a v1 bundle, even one it could
    /// open: accepting it would let a relay strip the post-quantum key.
    #[tokio::test]
    async fn v2_opener_refuses_a_v1_bundle() {
        let (seed, ed_pub) = generate_ed25519_keypair();
        let x_pub = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub).unwrap();
        let store = InMemoryNonceStore::new();
        let bundle = seal_payload(
            &x_pub,
            [4u8; 16],
            sample_assertion("did:key:zP".into()),
            &sample_payload(),
            &store,
        )
        .await
        .unwrap();
        let digest = bundle_digest(&bundle);
        let (sk, _) = derive_xwing_keypair(&seed);
        assert!(matches!(
            open_bundle_v2(
                &sk,
                &bundle,
                Some(&digest),
                PinnedOnlyPolicy::RequireOobDigest
            ),
            Err(SealedTransferError::Downgrade { asked: 2, got: 1 })
        ));
    }

    /// Relabelling a v2 bundle's armor as version 1 (or the reverse) fails:
    /// the version is in every chunk's AAD.
    #[tokio::test]
    async fn the_version_is_bound_into_the_aad() {
        let (seed, _) = generate_ed25519_keypair();
        let (sk, pk) = derive_xwing_keypair(&seed);
        let store = InMemoryNonceStore::new();
        let mut bundle = seal_payload_to(
            &Recipient::XWing(pk),
            [5u8; 16],
            sample_assertion("did:key:zP".into()),
            &sample_payload(),
            &store,
        )
        .await
        .unwrap();
        bundle.version = 4;
        assert!(
            open_bundle_v2(
                &sk,
                &bundle,
                None,
                PinnedOnlyPolicy::CallerHasIndependentTrustAnchor
            )
            .is_err()
        );
        let text = armor::encode(&bundle);
        assert!(matches!(
            armor::decode(&text),
            Err(SealedTransferError::UnsupportedVersion(4))
        ));
    }

    /// A consumer that asked for v3 refuses a v2 bundle, as a v2 consumer
    /// refuses v1; and a v3 bundle relabelled as v2 does not open.
    #[tokio::test]
    async fn v3_opener_refuses_v2_and_v2_opener_refuses_v3() {
        let (seed, _) = generate_ed25519_keypair();
        let (xw_sk, xw_pk) = derive_xwing_keypair(&seed);
        let (ml_sk, ml_pk) = derive_mlkem1024_keypair(&seed);
        let store = InMemoryNonceStore::new();
        let seal = |r: Recipient, id: u8| {
            let store = &store;
            async move {
                seal_payload_to(
                    &r,
                    [id; 16],
                    sample_assertion("did:key:zP".into()),
                    &sample_payload(),
                    store,
                )
                .await
                .unwrap()
            }
        };
        let any = PinnedOnlyPolicy::CallerHasIndependentTrustAnchor;
        let v2 = seal(Recipient::XWing(xw_pk), 1).await;
        assert!(matches!(
            open_bundle_v3(&ml_sk, &v2, None, any),
            Err(SealedTransferError::Downgrade { asked: 3, got: 2 })
        ));
        let mut v3 = seal(Recipient::MlKem1024(ml_pk), 2).await;
        assert!(matches!(
            open_bundle_v2(&xw_sk, &v3, None, any),
            Err(SealedTransferError::Downgrade { asked: 2, got: 3 })
        ));
        assert!(open_bundle_v3(&ml_sk, &v3, None, any).is_ok());
        v3.version = VERSION_V2;
        assert!(open_bundle_v2(&xw_sk, &v3, None, any).is_err());
    }

    /// A producer's floor refuses every suite below it; the default floor
    /// admits all three.
    #[test]
    fn the_minimum_version_refuses_older_suites() {
        let (_, xw) = generate_xwing_keypair();
        let (_, ml) = generate_mlkem1024_keypair();
        let recipients = [
            Recipient::X25519([9u8; 32]),
            Recipient::XWing(xw),
            Recipient::MlKem1024(ml),
        ];
        for r in &recipients {
            assert!(r.require_at_least(VERSION).is_ok());
        }
        for r in &recipients[..2] {
            assert!(matches!(
                r.require_at_least(VERSION_V3),
                Err(SealedTransferError::BelowMinimumVersion { minimum: 3, .. })
            ));
        }
        assert!(recipients[2].require_at_least(VERSION_V3).is_ok());
        assert!(set_minimum_version(0).is_err());
        assert!(set_minimum_version(4).is_err());
        assert_eq!(minimum_version(), VERSION);
    }

    /// Every suite opens what it seals at every payload size, not just the
    /// one-line credential the other tests use: below and above ciborium's
    /// 4 KiB reader scratch buffer, at a full 32 KiB fragment, and across
    /// several chunks. Every v2 bundle over about 4 KiB once failed to open
    /// (`invalid type: bytes, expected bytes`) because only tiny payloads were
    /// ever sealed under v2 here.
    #[tokio::test]
    async fn both_suites_round_trip_every_payload_size() {
        let (seed, ed_pub) = generate_ed25519_keypair();
        let x_pub = affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed_pub).unwrap();
        let x_sk = ed25519_seed_to_x25519_secret(&seed);
        let (kem_sk, kem_pk) = derive_xwing_keypair(&seed);
        let (ml_sk, ml_pk) = derive_mlkem1024_keypair(&seed);
        let store = InMemoryNonceStore::new();
        let producer = sample_assertion("did:key:zP".into());
        for n in [0usize, 16, 64, 120, 400, 1200] {
            let keys: Vec<LabeledKey> = (0..n)
                .map(|i| LabeledKey {
                    label: format!("k-{i}"),
                    key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    key_type: Some("ed25519".to_string()),
                })
                .collect();
            let payload = SealedPayloadV1::AdminKeySet(keys);
            for recipient in [
                Recipient::X25519(x_pub),
                Recipient::XWing(kem_pk.clone()),
                Recipient::MlKem1024(ml_pk.clone()),
            ] {
                let version = recipient.version();
                let mut id = [0u8; 16];
                getrandom::fill(&mut id).unwrap();
                let bundle = seal_payload_to(&recipient, id, producer.clone(), &payload, &store)
                    .await
                    .unwrap();
                let text = armor::encode(&bundle);
                let bound = sealed_armor_len_bound_for(version, &payload, &producer).unwrap();
                assert!(text.len() <= bound, "v{version}: {} > {bound}", text.len());
                let decoded = armor::decode(&text).unwrap().remove(0);
                let digest = bundle_digest(&decoded);
                let pinned = PinnedOnlyPolicy::RequireOobDigest;
                let opened = match version {
                    VERSION_V2 => open_bundle_v2(&kem_sk, &decoded, Some(&digest), pinned),
                    VERSION_V3 => open_bundle_v3(&ml_sk, &decoded, Some(&digest), pinned),
                    _ => open_bundle(&x_sk, &decoded, Some(&digest)),
                }
                .unwrap_or_else(|e| {
                    panic!(
                        "v{version}, {n} keys, {} chunk(s): {e}",
                        decoded.chunks.len()
                    )
                });
                match opened.payload {
                    SealedPayloadV1::AdminKeySet(keys) => assert_eq!(keys.len(), n),
                    _ => panic!("wrong variant"),
                }
            }
        }
    }

    /// Seal `sample_payload` to what `req` asks for, as a producer does.
    async fn seal_for(req: &BootstrapRequest) -> SealedBundle {
        let store = InMemoryNonceStore::new();
        seal_payload_to(
            &req.recipient().unwrap(),
            req.decode_nonce().unwrap(),
            sample_assertion("did:key:zP".into()),
            &sample_payload(),
            &store,
        )
        .await
        .unwrap()
    }

    /// A v1 request's bundle opens from the seed and the persisted suite.
    #[tokio::test]
    async fn a_v1_request_opens_its_v1_bundle_by_suite() {
        let (seed, ed_pub) = generate_ed25519_keypair();
        let req = BootstrapRequest::new(ed_pub, [6u8; 16], None);
        let suite = req.requested_suite().unwrap();
        assert_eq!(suite, RequestedSuite::V1);
        let bundle = seal_for(&req).await;
        let digest = bundle_digest(&bundle);
        let opened = open_requested_bundle(
            &seed,
            suite,
            &bundle,
            Some(&digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .unwrap();
        assert_eq!(opened.version, VERSION);
        assert_eq!(opened.bundle_id, [6u8; 16]);
    }

    /// A v2 request's bundle opens from the seed and the persisted suite: the
    /// X-Wing secret is derived from the seed, not supplied by the caller.
    #[tokio::test]
    async fn a_v2_request_opens_its_v2_bundle_by_suite() {
        let (seed, _) = generate_ed25519_keypair();
        let req = BootstrapRequest::new_v2(&seed, [7u8; 16], None);
        let suite = req.requested_suite().unwrap();
        assert_eq!(suite, RequestedSuite::V2);
        let bundle = seal_for(&req).await;
        let digest = bundle_digest(&bundle);
        let opened = open_requested_bundle(
            &seed,
            suite,
            &bundle,
            Some(&digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .unwrap();
        assert_eq!(opened.version, VERSION_V2);
        assert_eq!(opened.bundle_id, [7u8; 16]);
    }

    /// A v2 request refuses a v1 bundle sealed to the same seed's X25519 key,
    /// which it could open: a relay that stripped the KEM key must not
    /// downgrade the transfer (post-quantum design note §5.3).
    #[tokio::test]
    async fn a_v2_request_refuses_a_v1_bundle_by_suite() {
        let (seed, ed_pub) = generate_ed25519_keypair();
        let stripped = BootstrapRequest::new(ed_pub, [8u8; 16], None);
        let bundle = seal_for(&stripped).await;
        let digest = bundle_digest(&bundle);
        assert!(matches!(
            open_requested_bundle(
                &seed,
                RequestedSuite::V2,
                &bundle,
                Some(&digest),
                PinnedOnlyPolicy::RequireOobDigest,
            ),
            Err(SealedTransferError::Downgrade { asked: 2, got: 1 })
        ));
    }

    /// The v1 open of a v2 bundle names the suite and the way to open it.
    #[tokio::test]
    async fn a_v1_open_of_a_v2_bundle_says_how_to_open_it() {
        let (seed, _) = generate_ed25519_keypair();
        let bundle = seal_for(&BootstrapRequest::new_v2(&seed, [9u8; 16], None)).await;
        let digest = bundle_digest(&bundle);
        let err = open_bundle(
            &ed25519_seed_to_x25519_secret(&seed),
            &bundle,
            Some(&digest),
        )
        .unwrap_err();
        assert!(matches!(err, SealedTransferError::PostQuantumBundle));
        let text = err.to_string();
        for want in [
            "version 2",
            "post-quantum",
            "sealed with the post-quantum suite (version 2, X-Wing)",
            "open_bundle_v2",
            "open_requested_bundle",
            "SignedEphemeralRequest::open_bundle",
        ] {
            assert!(text.contains(want), "{want:?} missing from: {text}");
        }
        assert!(matches!(
            open_requested_bundle(
                &seed,
                RequestedSuite::V1,
                &bundle,
                Some(&digest),
                PinnedOnlyPolicy::RequireOobDigest,
            ),
            Err(SealedTransferError::PostQuantumBundle)
        ));
    }

    /// The message says what the bundle is, not what a request asked for: a
    /// published-key recipient made no request.
    #[test]
    fn the_post_quantum_message_claims_nothing_about_a_request() {
        let text = SealedTransferError::PostQuantumBundle.to_string();
        assert!(!text.contains("asked for post-quantum"), "{text}");
        assert!(!text.contains("the request it answers"), "{text}");
    }

    /// A recipient opening by version without an X-Wing secret gets the same
    /// refusal for a v2 bundle as the v1 opener does.
    #[tokio::test]
    async fn open_by_version_without_an_xwing_secret_names_the_suite() {
        let (seed, _) = generate_ed25519_keypair();
        let bundle = seal_for(&BootstrapRequest::new_v2(&seed, [10u8; 16], None)).await;
        let digest = bundle_digest(&bundle);
        assert!(matches!(
            open_bundle_by_version(
                &ed25519_seed_to_x25519_secret(&seed),
                None,
                None,
                &bundle,
                Some(&digest),
                PinnedOnlyPolicy::RequireOobDigest,
            ),
            Err(SealedTransferError::PostQuantumBundle)
        ));
    }

    /// A v3 request's bundle opens from the seed and the persisted suite, and
    /// that suite refuses a v2 bundle the same seed could open: a relay that
    /// swapped the request's ML-KEM-1024 key for an X-Wing one must not
    /// downgrade the transfer.
    #[tokio::test]
    async fn a_v3_request_opens_its_bundle_and_refuses_v2_by_suite() {
        let (seed, _) = generate_ed25519_keypair();
        let req = BootstrapRequest::new_v3(&seed, [11u8; 16], None);
        let suite = req.requested_suite().unwrap();
        assert_eq!(suite, RequestedSuite::V3);
        let bundle = seal_for(&req).await;
        let digest = bundle_digest(&bundle);
        let opened = open_requested_bundle(
            &seed,
            suite,
            &bundle,
            Some(&digest),
            PinnedOnlyPolicy::RequireOobDigest,
        )
        .unwrap();
        assert_eq!(opened.version, VERSION_V3);

        let v2 = seal_for(&BootstrapRequest::new_v2(&seed, [12u8; 16], None)).await;
        let digest = bundle_digest(&v2);
        assert!(matches!(
            open_requested_bundle(
                &seed,
                RequestedSuite::V3,
                &v2,
                Some(&digest),
                PinnedOnlyPolicy::RequireOobDigest,
            ),
            Err(SealedTransferError::Downgrade { asked: 3, got: 2 })
        ));
    }

    /// The v1 open of a v3 bundle names the suite and the way to open it; so
    /// does opening by version without an ML-KEM-1024 secret, which opens it
    /// with one.
    #[tokio::test]
    async fn a_v3_bundle_opens_by_version_only_with_its_secret() {
        let (seed, _) = generate_ed25519_keypair();
        let bundle = seal_for(&BootstrapRequest::new_v3(&seed, [13u8; 16], None)).await;
        let digest = bundle_digest(&bundle);
        let x = ed25519_seed_to_x25519_secret(&seed);
        let err = open_bundle(&x, &bundle, Some(&digest)).unwrap_err();
        assert!(matches!(err, SealedTransferError::MlKem1024Bundle));
        let text = err.to_string();
        for want in [
            "version 3",
            "ML-KEM-1024",
            "open_bundle_v3",
            "RequestedSuite::V3",
        ] {
            assert!(text.contains(want), "{want:?} missing from: {text}");
        }
        let (xw, _) = derive_xwing_keypair(&seed);
        let pinned = PinnedOnlyPolicy::RequireOobDigest;
        assert!(matches!(
            open_bundle_by_version(&x, Some(&xw), None, &bundle, Some(&digest), pinned),
            Err(SealedTransferError::MlKem1024Bundle)
        ));
        let (ml, _) = derive_mlkem1024_keypair(&seed);
        let opened =
            open_bundle_by_version(&x, None, Some(&ml), &bundle, Some(&digest), pinned).unwrap();
        assert_eq!(opened.version, VERSION_V3);
    }

    /// A published ML-KEM-1024 key is sealed to before an X-Wing one, which
    /// is sealed to before the did:key's X25519 key; a key that does not
    /// decode is an error, never a fallback.
    #[test]
    fn a_published_mlkem1024_key_is_preferred_and_never_fallen_back_from() {
        let (seed, ed_pub) = generate_ed25519_keypair();
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&ed_pub);
        let xw = derive_xwing_keypair(&seed).1.to_wire();
        let ml = derive_mlkem1024_keypair(&seed).1.to_wire();
        let version = |kem: Option<&str>, mlkem: Option<&str>| {
            Recipient::for_published_key(&did, kem, mlkem).map(|r| r.version())
        };
        assert_eq!(version(Some(&xw), Some(&ml)).unwrap(), VERSION_V3);
        assert_eq!(version(None, Some(&ml)).unwrap(), VERSION_V3);
        assert_eq!(version(Some(&xw), None).unwrap(), VERSION_V2);
        assert_eq!(version(None, None).unwrap(), VERSION);
        assert!(version(Some(&xw), Some(&xw)).is_err());
        assert!(version(Some(&xw), Some("not-base64!")).is_err());
    }

    /// A suite name this build does not know — a `"v4"` persisted by a newer
    /// build — fails to deserialise: it never falls back to V1.
    #[test]
    fn an_unknown_persisted_suite_fails_closed() {
        for name in [r#""v4""#, r#""V1""#, r#""V3""#, r#""""#, "3", "null"] {
            assert!(
                serde_json::from_str::<RequestedSuite>(name).is_err(),
                "{name} deserialised"
            );
        }
    }

    /// The suite persists beside the seed as `"v1"` / `"v2"` / `"v3"`, and maps to and
    /// from the wire version.
    #[test]
    fn the_requested_suite_persists_as_its_version_name() {
        for (suite, name, version) in [
            (RequestedSuite::V1, r#""v1""#, VERSION),
            (RequestedSuite::V2, r#""v2""#, VERSION_V2),
            (RequestedSuite::V3, r#""v3""#, VERSION_V3),
        ] {
            assert_eq!(serde_json::to_string(&suite).unwrap(), name);
            assert_eq!(serde_json::from_str::<RequestedSuite>(name).unwrap(), suite);
            assert_eq!(suite.version(), version);
            assert_eq!(RequestedSuite::from_version(version).unwrap(), suite);
        }
        assert!(matches!(
            RequestedSuite::from_version(4),
            Err(SealedTransferError::UnsupportedVersion(4))
        ));
    }
}
