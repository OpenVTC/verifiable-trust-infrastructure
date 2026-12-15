//! Ephemeral wrapping keys for key import — `keys/import-wrapping-key/0.1`
//! and `0.2`.
//!
//! Each wrapping key is single-use with a 60-second TTL, held only in memory.
//! The VTA generates an ephemeral **Ed25519** keypair and returns the public
//! half as a `did:key` — the addressing every sealed-transfer recipient in this
//! workspace uses. Only the X25519 counterpart of the private half is kept
//! (derived by the RFC 7748 §4.1 birational map); the Ed25519 seed is zeroized
//! at once, since the key never signs anything. Producers seal to the X25519
//! counterpart of the `did:key`, and the two openers below use the kept X25519
//! secret:
//!
//! - **Sealed transfer (preferred)** — client seals a
//!   [`SealedPayloadV1::RawPrivateKey`](vta_sdk::sealed_transfer::SealedPayloadV1)
//!   to the wrapping key's X25519 counterpart using HPKE via
//!   `vta_sdk::sealed_transfer`, sends the armored bundle. Server opens it with
//!   [`WrappingKeyCache::unwrap_sealed`].
//! - **Sealed transfer v2 (post-quantum)** — with each wrapping key the cache
//!   generates an X-Wing (ML-KEM-768 + X25519) key pair, returned as `kemKey`
//!   (`keys/import-wrapping-key/0.2`) and held exactly like the wrapping key's
//!   private half: in memory, single-use, gone with it. A producer that seals
//!   v2 seals to it; the openers open v1 or v2 by the bundle's armor version,
//!   with the one entry's two secrets.
//! - **Sealed transfer v3 (post-quantum, ML-KEM-1024)** — likewise an
//!   ML-KEM-1024 key pair, returned as `mlKem1024Key`
//!   (`keys/import-wrapping-key/0.3`) and held the same way. The openers open
//!   v1, v2 or v3 by the bundle's armor version.
//! - **Legacy JWE** — historical compact ECDH-ES + AES-GCM format, keyed by the
//!   wrapping key's `keyId`. Retained only so in-flight clients keep working;
//!   new code should use the sealed-transfer path.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::sync::Mutex;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use vta_sdk::sealed_transfer::{MlKem1024PublicKey, MlKem1024Secret, XWingPublicKey, XWingSecret};
use vti_common::error::AppError;

const TTL: Duration = Duration::from_secs(60);
const NONCE_LEN: usize = 12;

struct WrappingEntry {
    private_key: StaticSecret,
    public_key: PublicKey,
    /// The X-Wing decapsulation key generated with this wrapping key, opening
    /// the v2 bundles sealed to [`GeneratedWrappingKey::kem_key`].
    kem_secret: XWingSecret,
    kem_public: XWingPublicKey,
    /// The ML-KEM-1024 decapsulation key generated with this wrapping key,
    /// opening the v3 bundles sealed to
    /// [`GeneratedWrappingKey::ml_kem_1024_key`].
    mlkem_secret: MlKem1024Secret,
    mlkem_public: MlKem1024PublicKey,
    created_at: Instant,
    used: bool,
}

/// A wrapping key [`WrappingKeyCache::generate`] has just minted.
#[derive(Debug, Clone)]
pub struct GeneratedWrappingKey {
    /// The cache's opaque handle — the `kid` a legacy JWE carrier names.
    pub kid: String,
    /// The public half, as an Ed25519 `did:key`. Seal to its X25519
    /// counterpart.
    pub public_did: String,
    /// The instant after which the cache no longer opens anything sealed to it.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// The X-Wing encapsulation key generated with this wrapping key, as
    /// `keys/import-wrapping-key/0.2` carries it (base64url without padding).
    /// A producer sealing under the post-quantum sealed transfer v2 seals to
    /// it.
    pub kem_key: String,
    /// The ML-KEM-1024 encapsulation key generated with this wrapping key, as
    /// `keys/import-wrapping-key/0.3` carries it (base64url without padding).
    /// A producer sealing under the post-quantum sealed transfer v3 seals to
    /// it.
    pub ml_kem_1024_key: String,
}

/// The public halves of the wrapping key a bundle opened under: what a
/// `DidSigned` producer assertion commits to.
#[derive(Debug, Clone)]
pub struct WrappingRecipient {
    /// The X25519 public half (the `did:key`'s counterpart).
    pub x25519: [u8; 32],
    /// The X-Wing encapsulation key; a v2 assertion binds it too.
    pub kem_key: XWingPublicKey,
    /// The ML-KEM-1024 encapsulation key; a v3 assertion binds it too.
    pub ml_kem_1024_key: MlKem1024PublicKey,
}

impl WrappingEntry {
    fn recipient(&self) -> WrappingRecipient {
        WrappingRecipient {
            x25519: self.public_key.to_bytes(),
            kem_key: self.kem_public.clone(),
            ml_kem_1024_key: self.mlkem_public.clone(),
        }
    }
}

/// In-memory cache of ephemeral wrapping keys.
#[derive(Clone)]
pub struct WrappingKeyCache {
    entries: Arc<Mutex<HashMap<String, WrappingEntry>>>,
}

impl Default for WrappingKeyCache {
    fn default() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl WrappingKeyCache {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Generate a new ephemeral wrapping key.
    ///
    /// Returns the key's opaque handle, its public half as an Ed25519
    /// `did:key`, and the instant it stops being accepted. A fresh key pair
    /// every call, from the OS CSPRNG, so the same key is never returned twice.
    pub async fn generate(&self) -> GeneratedWrappingKey {
        let kid = Uuid::new_v4().to_string();

        let mut seed = [0u8; 32];
        rand::fill(&mut seed);
        let verifying = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let did_key = affinidi_crypto::did_key::ed25519_pub_to_did_key(verifying.as_bytes());
        // The X25519 counterpart is the only half that is ever used; the
        // Ed25519 seed signs nothing, so it does not outlive this call.
        let mut x_secret = affinidi_crypto::ed25519::ed25519_private_to_x25519(&seed);
        seed.zeroize();
        // StaticSecret so it can be stored (EphemeralSecret is consumed on DH).
        let secret = StaticSecret::from(x_secret);
        x_secret.zeroize();
        let public = PublicKey::from(&secret);
        let (kem_secret, kem_public) = vta_sdk::sealed_transfer::generate_xwing_keypair();
        let kem_key = kem_public.to_wire();
        let (mlkem_secret, mlkem_public) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let ml_kem_1024_key = mlkem_public.to_wire();

        let entry = WrappingEntry {
            private_key: secret,
            public_key: public,
            kem_secret,
            kem_public,
            mlkem_secret,
            mlkem_public,
            created_at: Instant::now(),
            used: false,
        };

        self.entries.lock().await.insert(kid.clone(), entry);

        GeneratedWrappingKey {
            kid,
            public_did: did_key,
            expires_at: chrono::Utc::now()
                + chrono::TimeDelta::from_std(TTL).unwrap_or(chrono::TimeDelta::seconds(60)),
            kem_key,
            ml_kem_1024_key,
        }
    }

    /// Consume a wrapping key and decrypt a JWE-like payload.
    ///
    /// Expected format: `{kid}.{ephemeral_pub_b64}.{nonce_b64}.{ciphertext_b64}`
    /// where ciphertext was encrypted with AES-256-GCM using a key derived from
    /// ECDH(ephemeral_client_secret, vta_wrapping_pub) via HKDF.
    pub async fn unwrap_jwe(&self, jwe: &str) -> Result<Vec<u8>, AppError> {
        let parts: Vec<&str> = jwe.split('.').collect();
        if parts.len() != 4 {
            return Err(AppError::Validation(
                "invalid JWE format: expected kid.ephemeral_pub.nonce.ciphertext".into(),
            ));
        }

        let kid = parts[0];
        let ephemeral_pub_bytes = BASE64
            .decode(parts[1])
            .map_err(|e| AppError::Validation(format!("invalid ephemeral public key: {e}")))?;
        let nonce_bytes = BASE64
            .decode(parts[2])
            .map_err(|e| AppError::Validation(format!("invalid nonce: {e}")))?;
        let ciphertext = BASE64
            .decode(parts[3])
            .map_err(|e| AppError::Validation(format!("invalid ciphertext: {e}")))?;

        if ephemeral_pub_bytes.len() != 32 {
            return Err(AppError::Validation(
                "ephemeral public key must be 32 bytes".into(),
            ));
        }
        if nonce_bytes.len() != NONCE_LEN {
            return Err(AppError::Validation(format!(
                "nonce must be {NONCE_LEN} bytes"
            )));
        }

        // Look up and consume the wrapping key
        let mut entries = self.entries.lock().await;
        let entry = entries
            .get_mut(kid)
            .ok_or_else(|| AppError::NotFound("wrapping key not found or expired".into()))?;

        if entry.used {
            entries.remove(kid);
            return Err(AppError::Validation("wrapping key already used".into()));
        }
        if entry.created_at.elapsed() > TTL {
            entries.remove(kid);
            return Err(AppError::Validation("wrapping key expired".into()));
        }

        // Perform ECDH
        let ephemeral_pub: [u8; 32] = ephemeral_pub_bytes
            .try_into()
            .map_err(|_| AppError::Internal("public key conversion failed".into()))?;
        let ephemeral_pub = PublicKey::from(ephemeral_pub);
        let shared_secret = entry.private_key.diffie_hellman(&ephemeral_pub);

        // Mark as used and remove
        entry.used = true;
        entries.remove(kid);
        drop(entries);

        // Derive AES key from shared secret via HKDF
        let hkdf = Hkdf::<Sha256>::new(None, shared_secret.as_bytes());
        let mut aes_key = [0u8; 32];
        hkdf.expand(b"vta-key-import-wrapping", &mut aes_key)
            .map_err(|e| AppError::Internal(format!("hkdf expand: {e}")))?;

        // Decrypt
        let cipher = Aes256Gcm::new_from_slice(&aes_key)
            .map_err(|e| AppError::Internal(format!("aes key: {e}")))?;
        // Genuinely fallible, unlike the fixed-array sites: `nonce_bytes` is
        // decoded from the wire, so its length is attacker-controlled. The
        // deprecated `from_slice` panicked here.
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| {
            AppError::Validation(format!("wrapped-key nonce must be {NONCE_LEN} bytes"))
        })?;
        let mut plaintext = cipher.decrypt(&nonce, ciphertext.as_ref()).map_err(|_| {
            AppError::Authentication("failed to unwrap key (ECDH mismatch or tampering)".into())
        })?;

        aes_key.zeroize();

        Ok(std::mem::take(&mut plaintext))
    }

    /// Consume a wrapping key and open a sealed-transfer armored bundle,
    /// returning the raw private key bytes and its declared `key_type` tag.
    /// The caller must cross-check the tag against the outer request's
    /// declared `key_type` to reject mismatches.
    pub async fn unwrap_sealed(&self, armored: &str) -> Result<(String, Vec<u8>), AppError> {
        use vta_sdk::sealed_transfer::SealedPayloadV1;

        match self.open_sealed(armored).await?.0.payload {
            SealedPayloadV1::RawPrivateKey(raw) => {
                let key_bytes = BASE64
                    .decode(raw.key_bytes_b64.as_bytes())
                    .map_err(|e| AppError::Validation(format!("key bytes base64: {e}")))?;
                Ok((raw.key_type, key_bytes))
            }
            other => Err(AppError::Validation(format!(
                "sealed payload is not RawPrivateKey (got {:?})",
                std::mem::discriminant(&other)
            ))),
        }
    }

    /// Consume a wrapping key and open a sealed-transfer armored bundle sealed
    /// to it, whatever its payload, under any version: v1 to its X25519
    /// half, v2 to its X-Wing key, v3 to its ML-KEM-1024 key. Returns the opened bundle and the wrapping
    /// key's public halves, which a `DidSigned` producer assertion commits to. The caller matches the variant it expects and checks the producer
    /// assertion against its own trust policy.
    ///
    /// The trust anchor for a `PinnedOnly` producer is the authenticated
    /// request that carried the bundle: the wrapping key is single-use,
    /// ephemeral, and was handed out to an authenticated caller seconds before,
    /// so only that exchange could have sealed to it.
    pub async fn open_sealed(
        &self,
        armored: &str,
    ) -> Result<(vta_sdk::sealed_transfer::OpenedBundle, WrappingRecipient), AppError> {
        use vta_sdk::sealed_transfer::{PinnedOnlyPolicy, armor, open_bundle_by_version};

        let bundles = armor::decode(armored)
            .map_err(|e| AppError::Validation(format!("sealed bundle armor: {e}")))?;
        if bundles.len() != 1 {
            return Err(AppError::Validation(format!(
                "expected exactly one sealed bundle, got {}",
                bundles.len()
            )));
        }
        let bundle = &bundles[0];

        // Sealed-transfer doesn't expose the recipient pubkey in the
        // ciphertext (that would defeat sender-anonymity), so we attempt
        // open against each unexpired, unused entry.
        let mut entries = self.entries.lock().await;
        let now = Instant::now();
        entries.retain(|_, e| now.duration_since(e.created_at) < TTL && !e.used);

        let mut last_err: Option<AppError> = None;
        for (kid, entry) in entries.iter() {
            let secret_bytes = zeroize::Zeroizing::new(entry.private_key.to_bytes());
            match open_bundle_by_version(
                &secret_bytes,
                Some(&entry.kem_secret),
                Some(&entry.mlkem_secret),
                bundle,
                None,
                PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
            ) {
                Ok(opened) => {
                    let kid = kid.clone();
                    let recipient = entry.recipient();
                    entries.remove(&kid);
                    return Ok((opened, recipient));
                }
                Err(e) => {
                    last_err = Some(AppError::Authentication(format!(
                        "sealed bundle open failed: {e}"
                    )));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            AppError::NotFound(
                "no wrapping key could open this sealed bundle (expired or mismatched)".into(),
            )
        }))
    }

    /// Consume the wrapping key `kid` and open a sealed-transfer armored
    /// bundle with it, and only it. The key is discarded whether or not the
    /// bundle opens, so a failed attempt cannot be retried against it; an
    /// unknown, used or expired `kid` opens nothing. Opens v1, v2 or v3 by the
    /// bundle's version. Returns the opened bundle and the key's public
    /// halves, which a `DidSigned` producer assertion commits to.
    pub async fn open_sealed_with(
        &self,
        kid: &str,
        armored: &str,
    ) -> Result<(vta_sdk::sealed_transfer::OpenedBundle, WrappingRecipient), AppError> {
        use vta_sdk::sealed_transfer::{PinnedOnlyPolicy, armor, open_bundle_by_version};

        // Taken out before anything is checked: consumed on every path.
        let entry = self
            .entries
            .lock()
            .await
            .remove(kid)
            .ok_or_else(|| AppError::NotFound("wrapping key not found or expired".into()))?;
        if entry.used || entry.created_at.elapsed() > TTL {
            return Err(AppError::Validation("wrapping key used or expired".into()));
        }
        let bundles = armor::decode(armored)
            .map_err(|e| AppError::Validation(format!("sealed bundle armor: {e}")))?;
        let [bundle] = bundles.as_slice() else {
            return Err(AppError::Validation(format!(
                "expected exactly one sealed bundle, got {}",
                bundles.len()
            )));
        };
        let opened = open_bundle_by_version(
            &zeroize::Zeroizing::new(entry.private_key.to_bytes()),
            Some(&entry.kem_secret),
            Some(&entry.mlkem_secret),
            bundle,
            None,
            PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
        )
        .map_err(|e| AppError::Authentication(format!("sealed bundle open failed: {e}")))?;
        Ok((opened, entry.recipient()))
    }

    /// Remove expired entries. Call periodically.
    pub async fn reap_expired(&self) {
        let mut entries = self.entries.lock().await;
        entries.retain(|_, entry| entry.created_at.elapsed() < TTL && !entry.used);
    }

    /// Spawn a background task that reaps expired wrapping keys every 30 seconds.
    pub fn spawn_reaper(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                self.reap_expired().await;
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The X25519 counterpart of a wrapping key's `did:key` — what a producer
    /// seals to.
    fn x25519_of(did_key: &str) -> [u8; 32] {
        let ed =
            affinidi_crypto::did_key::did_key_to_ed25519_pub(did_key).expect("an Ed25519 did:key");
        affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed).expect("a valid Ed25519 key")
    }

    /// Two calls never return the same key, and the key is an Ed25519
    /// `did:key` expiring about a minute out (keys/import-wrapping-key/0.1).
    #[tokio::test]
    async fn every_wrapping_key_is_a_fresh_ed25519_did_key() {
        let cache = WrappingKeyCache::new();
        let a = cache.generate().await;
        let b = cache.generate().await;
        assert!(a.public_did.starts_with("did:key:z6Mk"), "{}", a.public_did);
        assert_ne!(a.public_did, b.public_did);
        assert_ne!(a.kid, b.kid);
        let ttl = a.expires_at - chrono::Utc::now();
        assert!(ttl > chrono::TimeDelta::seconds(50) && ttl <= chrono::TimeDelta::seconds(60));
    }

    /// Client-side wrapping helper for tests.
    fn wrap_for_test(vta_pub_bytes: &[u8; 32], kid: &str, plaintext: &[u8]) -> String {
        let vta_pub = PublicKey::from(*vta_pub_bytes);
        let client_secret = StaticSecret::random_from_rng(&mut rand::rng());
        let client_pub = PublicKey::from(&client_secret);

        let shared = client_secret.diffie_hellman(&vta_pub);
        let hkdf = Hkdf::<Sha256>::new(None, shared.as_bytes());
        let mut aes_key = [0u8; 32];
        hkdf.expand(b"vta-key-import-wrapping", &mut aes_key)
            .unwrap();

        let cipher = Aes256Gcm::new_from_slice(&aes_key).unwrap();
        use rand::Rng;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce: &Nonce<_> = (&nonce_bytes).into();
        let ciphertext = cipher.encrypt(nonce, plaintext).unwrap();

        format!(
            "{}.{}.{}.{}",
            kid,
            BASE64.encode(client_pub.as_bytes()),
            BASE64.encode(nonce_bytes),
            BASE64.encode(ciphertext),
        )
    }

    #[tokio::test]
    async fn test_generate_and_unwrap() {
        let cache = WrappingKeyCache::new();
        let GeneratedWrappingKey {
            kid,
            public_did: did_key,
            ..
        } = cache.generate().await;
        let pub_bytes = x25519_of(&did_key);

        let secret = b"test-private-key-32-bytes!!!!!!";
        let jwe = wrap_for_test(&pub_bytes, &kid, secret);

        let unwrapped = cache.unwrap_jwe(&jwe).await.unwrap();
        assert_eq!(unwrapped, secret);
    }

    #[tokio::test]
    async fn test_single_use() {
        let cache = WrappingKeyCache::new();
        let GeneratedWrappingKey {
            kid,
            public_did: did_key,
            ..
        } = cache.generate().await;
        let pub_bytes = x25519_of(&did_key);

        let jwe = wrap_for_test(&pub_bytes, &kid, b"secret");
        cache.unwrap_jwe(&jwe).await.unwrap();

        // Second use should fail
        let jwe2 = wrap_for_test(&pub_bytes, &kid, b"secret2");
        assert!(cache.unwrap_jwe(&jwe2).await.is_err());
    }

    #[tokio::test]
    async fn test_unwrap_sealed_round_trip() {
        use vta_sdk::sealed_transfer::{
            AssertionProof, InMemoryNonceStore, ProducerAssertion, RawPrivateKey, SealedPayloadV1,
            armor, generate_ed25519_keypair, seal_payload,
        };

        let cache = WrappingKeyCache::new();
        let pub_bytes = x25519_of(&cache.generate().await.public_did);

        let secret_key = b"deadbeef-private-key-material-32";
        let payload = SealedPayloadV1::RawPrivateKey(RawPrivateKey {
            key_type: "ed25519".into(),
            key_bytes_b64: BASE64.encode(secret_key),
        });
        let (_prod_seed, prod_ed_pub) = generate_ed25519_keypair();
        let producer = ProducerAssertion {
            producer_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&prod_ed_pub),
            proof: AssertionProof::PinnedOnly,
        };
        let store = InMemoryNonceStore::new();
        let bundle = seal_payload(&pub_bytes, [7u8; 16], producer, &payload, &store)
            .await
            .unwrap();
        let armored = armor::encode(&bundle);

        let (key_type, bytes) = cache.unwrap_sealed(&armored).await.unwrap();
        assert_eq!(key_type, "ed25519");
        assert_eq!(bytes, secret_key);

        // Second attempt must fail — the wrapping key is consumed.
        assert!(cache.unwrap_sealed(&armored).await.is_err());
    }

    /// `keys/import-wrapping-key/0.2`: every wrapping key comes with its own
    /// X-Wing key, a bundle sealed v2 to it opens — once — and a bundle sealed
    /// v1 to the same wrapping key still opens. The armor's version chooses.
    #[tokio::test]
    async fn a_wrapping_key_opens_bundles_of_every_version() {
        use vta_sdk::sealed_transfer::{
            AssertionProof, InMemoryNonceStore, ProducerAssertion, RawPrivateKey, Recipient,
            SealedPayloadV1, VERSION, VERSION_V2, VERSION_V3, armor, seal_payload_to,
        };

        let payload = SealedPayloadV1::RawPrivateKey(RawPrivateKey {
            key_type: "ed25519".into(),
            key_bytes_b64: BASE64.encode([5u8; 32]),
        });
        let producer = ProducerAssertion {
            producer_did: "did:key:z6MkProducer".into(),
            proof: AssertionProof::PinnedOnly,
        };
        let cache = WrappingKeyCache::new();
        for version in [VERSION_V3, VERSION_V2, VERSION] {
            let key = cache.generate().await;
            let kem = XWingPublicKey::from_wire(&key.kem_key).expect("a valid kemKey");
            assert_eq!(key.kem_key.len(), 1622);
            let mlkem =
                MlKem1024PublicKey::from_wire(&key.ml_kem_1024_key).expect("a valid mlKem1024Key");
            assert_eq!(key.ml_kem_1024_key.len(), 2091);
            let recipient = match version {
                VERSION_V3 => Recipient::MlKem1024(mlkem.clone()),
                VERSION_V2 => Recipient::XWing(kem.clone()),
                _ => Recipient::X25519(x25519_of(&key.public_did)),
            };
            let bundle = seal_payload_to(
                &recipient,
                [version; 16],
                producer.clone(),
                &payload,
                &InMemoryNonceStore::new(),
            )
            .await
            .unwrap();
            assert_eq!(bundle.version, version);
            let armored = armor::encode(&bundle);
            let (opened, by) = cache.open_sealed_with(&key.kid, &armored).await.unwrap();
            assert_eq!(opened.version, version);
            assert_eq!(by.kem_key, kem);
            assert_eq!(by.ml_kem_1024_key, mlkem);
            assert_eq!(by.x25519, x25519_of(&key.public_did));
            assert!(
                cache.open_sealed_with(&key.kid, &armored).await.is_err(),
                "single-use"
            );
        }

        // Without the kid too: v2 opens against whichever entry holds the key.
        let key = cache.generate().await;
        let kem = XWingPublicKey::from_wire(&key.kem_key).unwrap();
        let bundle = seal_payload_to(
            &Recipient::XWing(kem),
            [9u8; 16],
            producer,
            &payload,
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        let (kind, bytes) = cache.unwrap_sealed(&armor::encode(&bundle)).await.unwrap();
        assert_eq!(
            (kind.as_str(), bytes.as_slice()),
            ("ed25519", [5u8; 32].as_slice())
        );
    }
}
