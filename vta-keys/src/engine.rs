//! The key engine: the one owner of the seed that network-reachable code
//! derives through (post-quantum design note §5.8.1).
//!
//! Every key the VTA holds is a function of the seed and a derivation path,
//! so whatever can read the seed can reach every key. The custody doors
//! ([`crate::custody`]) decide *which* derivation a caller may have; the
//! engine is the only thing they can derive *with*, and it hands the seed to
//! nothing outside this crate — `KeyEngine::load_seed` is crate-private.
//! A handler holding an `Arc<KeyEngine>` can ask a door for an authorized
//! key; it cannot ask the engine for the root secret.
//!
//! The custody doors derive through it, and so does minting: a fresh key
//! allocated under a base the caller already authorized
//! ([`KeyEngine::entity_keys`], [`KeyEngine::pre_rotation_keys`],
//! [`KeyEngine::did_key`], …) comes back from the engine, never the seed it
//! was derived from. So does an imported key, wrapped and unwrapped under the
//! seed's KEK ([`KeyEngine::store_imported_secret`],
//! [`KeyEngine::imported_secret`]). `AppState` carries it as `key_engine`.
//!
//! What is *not* here: which base or path a caller may mint under. That is
//! the operation's question (the context ACL, `authorize_explicit_key_path`),
//! asked before it calls the engine, exactly as before.
//!
//! Boot, setup, rotation, backup and the offline CLIs still read the seed
//! through the `SeedStore` directly, each site pinned by `vta-service`'s
//! `key_custody_census`; moving them is the rest of §5.8.1.

use std::sync::Arc;

use p256::elliptic_curve::sec1::ToSec1Point;
use vta_sdk::keys::KeyType;
use zeroize::Zeroizing;

use crate::derivation::Bip32Extension;
use crate::seed_store::SeedStore;
use crate::seeds::{get_active_seed_id, load_seed_bytes};
use crate::{
    DerivedEntityKeys, DerivedSealedTransferKey, DerivedSlotKey, PreRotationKeyData,
    encode_public_multibase,
};
use vti_common::error::{AppError, key_derivation_error};
use vti_common::slip10::ExtendedSigningKey;
use vti_common::store::KeyspaceHandle;

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(format!("{e}"))
}

/// Owns the seed for derivation through the custody doors.
///
/// Built once at boot over the node's (caching) `SeedStore`. Deliberately not
/// `Clone` (share it as `Arc<KeyEngine>`), and its `Debug` prints nothing of
/// the store.
pub struct KeyEngine {
    seeds: Arc<dyn SeedStore>,
}

impl std::fmt::Debug for KeyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyEngine")
    }
}

/// A seed generation that did not load, as an [`AppError`]: a generation whose archive does
/// not decrypt ([`UndecryptableSeedGeneration`](crate::seeds::UndecryptableSeedGeneration))
/// is a key derivation error — deterministic, no retry ends it — and anything else (a store
/// or seed-store read) is internal.
pub(crate) fn seed_load_error(e: Box<dyn std::error::Error>) -> AppError {
    match e.downcast_ref::<crate::seeds::UndecryptableSeedGeneration>() {
        Some(u) => key_derivation_error(u.to_string()),
        None => AppError::Internal(format!("{e}")),
    }
}

impl KeyEngine {
    /// The engine over `seeds`, the node's seed store.
    pub fn new(seeds: Arc<dyn SeedStore>) -> Self {
        Self { seeds }
    }

    /// The seed store itself, for the few instance-wide operations whose
    /// purpose is the seed: rotating it, exporting it in a sealed backup or as
    /// the mnemonic, and restoring it. Each is gated on instance authority
    /// where it runs and is listed in the key-custody census. Nothing that
    /// derives, signs or unwraps takes this: use an operation above.
    pub fn instance_seed_store(&self) -> &Arc<dyn SeedStore> {
        &self.seeds
    }

    /// The seed generation `seed_id` (the active one for `None`), for a
    /// custody door in this crate. Never public: no caller outside the doors
    /// receives the root secret from the engine.
    pub(crate) async fn load_seed(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: Option<u32>,
    ) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
        load_seed_bytes(keys_ks, &*self.seeds, seed_id).await
    }

    /// The active seed, which imported secrets are sealed under. Never
    /// `load_seed(None)`: that is generation 0, as a record without a
    /// generation means, and is the active one only until the first rotation.
    async fn active_seed(&self, keys_ks: &KeyspaceHandle) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let seed_id = self.active_seed_id(keys_ks).await?;
        self.load_seed(keys_ks, Some(seed_id))
            .await
            .map_err(internal)
    }

    /// An imported key's secret, decrypted under the active seed's KEK.
    ///
    /// Returns that one key's secret, never the seed. Which imported key a
    /// caller may have is the operation's question (its ACL or internal
    /// authority over the record), asked before this; the engine only unwraps,
    /// and refuses a secret that is not the key the record of `key_id` names.
    pub async fn imported_secret(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        key_id: &str,
        key_type: &str,
    ) -> Result<Zeroizing<Vec<u8>>, vti_common::error::AppError> {
        let record: crate::KeyRecord = keys_ks
            .get(crate::store_key(key_id))
            .await?
            .ok_or_else(|| AppError::NotFound(format!("key {key_id} not found")))?;
        if record.key_type.to_string() != key_type {
            return Err(AppError::Conflict(format!(
                "key {key_id} is recorded as {}, not {key_type}",
                record.key_type
            )));
        }
        let seed = self.active_seed(keys_ks).await?;
        crate::stored_secret::load_imported(imported_ks, keys_ks, &seed, &record).await
    }

    /// Sign `message` with an imported key, unwrapped under the active seed's
    /// KEK: EdDSA for an Ed25519 key, ES256 for a P-256 key. The secret is
    /// zeroized here; only the signature leaves. Which key a caller may sign
    /// with is the operation's question, asked before this.
    pub async fn sign_with_imported(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        key_id: &str,
        key_type: &crate::KeyType,
        message: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        let secret_bytes = self
            .imported_secret(imported_ks, keys_ks, key_id, &key_type.to_string())
            .await?;
        let secret = match key_type {
            crate::KeyType::Ed25519 => {
                vta_signing::SigningSecret::ed25519_from_slice(&secret_bytes)
                    .map_err(|e| AppError::Internal(format!("invalid Ed25519 key: {e}")))?
            }
            crate::KeyType::P256 => vta_signing::SigningSecret::p256_from_slice(&secret_bytes)
                .map_err(|e| AppError::Internal(format!("invalid P-256 key: {e}")))?,
            other => {
                return Err(AppError::Validation(format!(
                    "signing with a {other} key is not supported"
                )));
            }
        };
        Ok(secret.sign_message(message))
    }

    /// The seed generation new keys are minted from.
    pub async fn active_seed_id(&self, keys_ks: &KeyspaceHandle) -> Result<u32, AppError> {
        get_active_seed_id(keys_ks).await.map_err(internal)
    }

    /// The seed generation `seed_id`, for a mint below.
    async fn seed(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        self.load_seed(keys_ks, Some(seed_id))
            .await
            .map_err(seed_load_error)
    }

    /// Wrap an imported key's secret under the active seed's KEK and store it,
    /// where none is stored as `key_id` or the one there is the same
    /// ([`crate::stored_secret::store_imported`]).
    pub async fn store_imported_secret(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        key_id: &str,
        key_type: &str,
        secret: &[u8],
    ) -> Result<(), AppError> {
        let seed_id = self.active_seed_id(keys_ks).await?;
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::stored_secret::store_imported(imported_ks, keys_ks, &seed, key_id, key_type, secret)
            .await
    }

    /// [`crate::stored_secret::stored_as`] under the active seed.
    pub async fn secret_stored_as(
        &self,
        imported_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        record: &crate::KeyRecord,
    ) -> Result<Option<String>, AppError> {
        let seed = self.active_seed(keys_ks).await?;
        crate::stored_secret::stored_as(imported_ks, internal_ks, keys_ks, &seed, record).await
    }

    /// [`crate::stored_secret::destroy`] under the active seed.
    pub async fn destroy_secret(
        &self,
        imported_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        record: &crate::KeyRecord,
    ) -> Result<bool, AppError> {
        let seed = self.active_seed(keys_ks).await?;
        crate::stored_secret::destroy(imported_ks, internal_ks, keys_ks, &seed, record).await
    }

    /// [`crate::stored_secret::check`] under the active seed.
    pub async fn check_secrets(
        &self,
        imported_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
    ) -> Result<Vec<crate::stored_secret::SecretFinding>, AppError> {
        let seed = self.active_seed(keys_ks).await?;
        crate::stored_secret::check(imported_ks, internal_ks, keys_ks, &seed).await
    }

    /// An imported or sealed secret, decrypted under seed generation
    /// `seed_id`'s KEK: the generation that sealed it, which a record keeps so
    /// the secret still opens after a seed rotation.
    ///
    /// Returns that one secret, never the seed. Whether the caller may have it
    /// is the operation's question, asked before this.
    pub async fn imported_secret_under(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        key_id: &str,
        key_type: &str,
    ) -> Result<Zeroizing<Vec<u8>>, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::imported::load_secret(imported_ks, keys_ks, &seed, key_id, key_type)
            .await
            .map(Zeroizing::new)
    }

    /// Wrap a secret under seed generation `seed_id`'s KEK and store it.
    pub async fn store_imported_secret_under(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        key_id: &str,
        key_type: &str,
        secret: &[u8],
    ) -> Result<(), AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::imported::store_secret(imported_ks, keys_ks, &seed, key_id, key_type, secret).await
    }

    /// The public key (multibase) of a `key_type` key at `path`, from seed
    /// generation `seed_id`. The path is the caller's to have authorized; only
    /// the public key leaves the engine.
    pub async fn public_key_at(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        path: &str,
        key_type: &KeyType,
    ) -> Result<String, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        let root = ExtendedSigningKey::from_seed(&seed)
            .map_err(|e| key_derivation_error(format!("failed to create BIP-32 root key: {e}")))?;
        let mb = |r: Result<String, _>| r.map_err(|e| internal(format!("{e}")));
        match key_type {
            KeyType::Ed25519 => mb(root.derive_ed25519(path)?.get_public_keymultibase()),
            KeyType::X25519 => mb(root.derive_x25519(path)?.get_public_keymultibase()),
            KeyType::P256 => {
                // Multicodec-prefixed (`p256-pub`), as key custody encodes the
                // same key on export, so the record, the export and any DID
                // document publish one form (VTI-KEY-012).
                let secret = root.derive_p256(path)?;
                let point = secret.secret_key.public_key().to_sec1_point(true);
                Ok(encode_public_multibase(&KeyType::P256, point.as_bytes()))
            }
            KeyType::MlDsa44 => mb(root.derive_ml_dsa_44(path)?.get_public_keymultibase()),
            KeyType::MlDsa65 => mb(root.derive_ml_dsa_65(path)?.get_public_keymultibase()),
            KeyType::MlDsa87 => mb(root.derive_ml_dsa_87(path)?.get_public_keymultibase()),
            KeyType::MlKem1024 => mb(root.derive_ml_kem_1024(path)?.get_public_keymultibase()),
            KeyType::MlKem768X25519 => {
                mb(root.derive_mlkem768_x25519(path)?.get_public_keymultibase())
            }
            // `KeyType` is `#[non_exhaustive]`: refuse rather than mint a key
            // of some other algorithm wearing this label.
            other => Err(AppError::Validation(format!(
                "key derivation does not support {other} yet"
            ))),
        }
    }

    /// A signing and a key-agreement key at paths allocated under `base`.
    pub async fn entity_keys(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        signing_label: &str,
        ka_label: &str,
    ) -> Result<DerivedEntityKeys, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_entity_keys(&seed, base, signing_label, ka_label, keys_ks)
            .await
            .map_err(internal)
    }

    /// [`Self::entity_keys`], the signing key of the first algorithm in
    /// `signing_preference` this build can mint.
    pub async fn entity_keys_with_preference(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        signing_label: &str,
        ka_label: &str,
        signing_preference: &[KeyType],
    ) -> Result<DerivedEntityKeys, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_entity_keys_with_preference(
            &seed,
            base,
            signing_label,
            ka_label,
            keys_ks,
            signing_preference,
        )
        .await
        .map_err(internal)
    }

    /// One more signing key for `slot`, at a path allocated under `base`.
    pub async fn additional_signing_key(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        slot: &str,
        label: &str,
        preference: &[KeyType],
    ) -> Result<DerivedSlotKey, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_additional_signing_key(&seed, base, slot, label, keys_ks, preference)
            .await
            .map_err(internal)
    }

    /// An ML-KEM-1024 key-agreement key for `slot`, at a path allocated under
    /// `base`.
    pub async fn ml_kem_1024_slot_key(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        slot: &str,
        label: &str,
    ) -> Result<DerivedSlotKey, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_ml_kem_1024_slot_key(&seed, base, slot, label, keys_ks)
            .await
            .map_err(internal)
    }

    /// `count` pre-rotation keys at paths allocated under `base`, and their
    /// hashes.
    pub async fn pre_rotation_keys(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        label: &str,
        count: u32,
    ) -> Result<(Vec<String>, Vec<PreRotationKeyData>), AppError> {
        if count == 0 {
            return Ok((vec![], vec![]));
        }
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derivation::derive_pre_rotation_keys(&seed, base, label, keys_ks, count).await
    }

    /// A sealed-transfer producer-assertion key at a path allocated under
    /// `base`.
    pub async fn sealed_transfer_key(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        label: &str,
    ) -> Result<DerivedSealedTransferKey, AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_sealed_transfer_key(&seed, base, label, keys_ks)
            .await
            .map_err(internal)
    }

    /// A `did:key` at a path allocated under `base`, its record stored with
    /// `purpose` (an administrator's credential, or an identity of its own):
    /// the DID and its private key multibase.
    pub async fn did_key(
        &self,
        keys_ks: &KeyspaceHandle,
        seed_id: u32,
        base: &str,
        context_id: &str,
        label: &str,
        purpose: crate::KeyPurpose,
    ) -> Result<(String, String), AppError> {
        let seed = self.seed(keys_ks, seed_id).await?;
        crate::derive_and_store_did_key(
            &seed,
            base,
            context_id,
            label,
            keys_ks,
            Some(seed_id),
            purpose,
        )
        .await
        .map_err(internal)
    }
}
