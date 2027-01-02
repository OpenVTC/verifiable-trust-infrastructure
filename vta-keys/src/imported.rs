//! Encrypted storage for imported (non-BIP32-derived) secrets.
//!
//! Imported secrets are encrypted at rest using AES-256-GCM with a KEK
//! derived from the BIP-32 master seed via HKDF-SHA256 with a random salt.
//! Each secret's ciphertext is bound to its `key_id:key_type` via AAD.

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

const KEK_SALT_KEY: &str = "imported_kek_salt";
pub(crate) const SECRET_PREFIX: &str = "secret:";
const NONCE_LEN: usize = 12;

/// Derive the KEK for imported secret encryption from the master seed and salt.
fn derive_kek(seed: &[u8], salt: &[u8]) -> [u8; 32] {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), seed);
    let mut kek = [0u8; 32];
    hkdf.expand(b"vta-imported-secret-encryption", &mut kek)
        .expect("32-byte output is valid for HKDF-SHA256");
    kek
}

/// Build the AAD string for a given key_id and key_type.
fn build_aad(key_id: &str, key_type: &str) -> Vec<u8> {
    format!("{key_id}:{key_type}").into_bytes()
}

/// Get or create the KEK salt. Returns the 32-byte salt.
///
/// The first-ever creation is claimed via `insert_raw_if_absent`: two
/// concurrent first imports must converge on ONE salt. The loser of
/// the race reads the winner's salt back — a plain insert here would
/// overwrite the winner's salt and leave its just-encrypted secret
/// permanently undecryptable.
pub async fn get_or_create_salt(keys_ks: &KeyspaceHandle) -> Result<Vec<u8>, AppError> {
    if let Some(existing) = keys_ks.get_raw(KEK_SALT_KEY).await? {
        return Ok(existing);
    }
    // Generate a new random salt and try to claim the slot.
    use rand::Rng;
    let mut salt = vec![0u8; 32];
    rand::rng().fill_bytes(&mut salt);
    if keys_ks
        .insert_raw_if_absent(KEK_SALT_KEY, salt.clone())
        .await?
    {
        return Ok(salt);
    }
    keys_ks
        .get_raw(KEK_SALT_KEY)
        .await?
        .ok_or_else(|| AppError::Internal("KEK salt vanished after losing creation race".into()))
}

/// Store the KEK salt (used during backup restore).
pub async fn set_salt(keys_ks: &KeyspaceHandle, salt: &[u8]) -> Result<(), AppError> {
    keys_ks.insert_raw(KEK_SALT_KEY, salt.to_vec()).await?;
    Ok(())
}

/// Get the KEK salt if it exists (for backup export).
pub async fn get_salt(keys_ks: &KeyspaceHandle) -> Result<Option<Vec<u8>>, AppError> {
    keys_ks.get_raw(KEK_SALT_KEY).await
}

/// Seals secrets under one seed's KEK, derived once, and opens those sealed
/// under it or, for the active seed, under a retired generation's.
pub(crate) struct Opener {
    cipher: Aes256Gcm,
    /// The KEKs of the retired generations, the newest first.
    retired: Vec<Aes256Gcm>,
}

impl Opener {
    pub(crate) async fn new(keys_ks: &KeyspaceHandle, seed: &[u8]) -> Result<Self, AppError> {
        let salt = get_or_create_salt(keys_ks).await?;
        Self::with_salt(seed, &salt)
    }

    /// [`Self::new`], which also opens what a seed rotation left under a
    /// retired generation: the offline one did not seal the secrets again, and
    /// an interrupted one may not have come to all of them. Only a generation
    /// whose archive opens under `seed` counts, so none does where `seed` is
    /// not the active one.
    pub(crate) async fn across_generations(
        keys_ks: &KeyspaceHandle,
        seed: &[u8],
    ) -> Result<Self, AppError> {
        let salt = get_or_create_salt(keys_ks).await?;
        let mut opener = Self::with_salt(seed, &salt)?;
        for retired in crate::seeds::retired_seeds(keys_ks, seed, &salt).await? {
            opener
                .retired
                .push(Self::with_salt(&retired, &salt)?.cipher);
        }
        Ok(opener)
    }

    fn with_salt(seed: &[u8], salt: &[u8]) -> Result<Self, AppError> {
        let mut kek = derive_kek(seed, salt);
        let cipher = Aes256Gcm::new_from_slice(&kek)
            .map_err(|e| AppError::Internal(format!("aes key: {e}")));
        kek.zeroize();
        Ok(Self {
            cipher: cipher?,
            retired: Vec::new(),
        })
    }

    /// The secret in `blob`, `None` where it is not one sealed under a KEK of
    /// this opener for a key of that name and type: the cipher authenticates
    /// both with the secret.
    pub(crate) fn open(
        &self,
        key_id: &str,
        key_type: &str,
        blob: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        // At least one byte of ciphertext after the nonce.
        let (nonce, sealed) = blob
            .split_at_checked(NONCE_LEN)
            .filter(|(_, sealed)| !sealed.is_empty())?;
        let nonce = Nonce::try_from(nonce).ok()?;
        let aad = build_aad(key_id, key_type);
        std::iter::once(&self.cipher)
            .chain(&self.retired)
            .find_map(|cipher| {
                let sealed = aes_gcm::aead::Payload {
                    msg: sealed,
                    aad: &aad,
                };
                cipher.decrypt(&nonce, sealed).ok()
            })
            .map(Zeroizing::new)
    }

    /// `secret` as stored: the nonce, then the ciphertext.
    fn stored_form(
        &self,
        key_id: &str,
        key_type: &str,
        secret: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        use rand::Rng;
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher
            .encrypt(
                (&nonce_bytes).into(),
                aes_gcm::aead::Payload {
                    msg: secret,
                    aad: &build_aad(key_id, key_type),
                },
            )
            .map_err(|e| AppError::Internal(format!("encrypt imported secret: {e}")))?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);
        Ok(blob)
    }
}

/// Encrypt and store a secret as `key_id`, in place of what is there.
///
/// For a secret whose keyspace and names are its owner's own. A key record's
/// secret is stored with [`crate::stored_secret::store_imported`].
pub async fn store_secret(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    key_id: &str,
    key_type: &str,
    secret_bytes: &[u8],
) -> Result<(), AppError> {
    let blob = Opener::new(keys_ks, seed)
        .await?
        .stored_form(key_id, key_type, secret_bytes)?;
    imported_ks
        .insert_raw(format!("{SECRET_PREFIX}{key_id}"), blob)
        .await?;
    Ok(())
}

/// [`store_secret`] only where none is stored as `key_id`, in one step. `false`
/// when one is, which stays.
pub(crate) async fn store_new_secret(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    key_id: &str,
    key_type: &str,
    secret_bytes: &[u8],
) -> Result<bool, AppError> {
    let blob = Opener::new(keys_ks, seed)
        .await?
        .stored_form(key_id, key_type, secret_bytes)?;
    imported_ks
        .insert_raw_if_absent(format!("{SECRET_PREFIX}{key_id}"), blob)
        .await
}

/// Load and decrypt the secret stored as `key_id`, whichever key it is.
///
/// Where a key record names the key, load it with
/// [`crate::stored_secret::load_imported`]: it refuses a secret that is not the
/// record's.
pub async fn load_secret(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    key_id: &str,
    key_type: &str,
) -> Result<Vec<u8>, AppError> {
    let blob = imported_ks
        .get_raw(format!("{SECRET_PREFIX}{key_id}"))
        .await?
        .ok_or_else(|| AppError::NotFound(format!("imported secret not found: {key_id}")))?;
    let mut opened = Opener::new(keys_ks, seed)
        .await?
        .open(key_id, key_type, &blob);
    if opened.is_none() {
        opened = Opener::across_generations(keys_ks, seed)
            .await?
            .open(key_id, key_type, &blob);
    }
    opened
        .map(|mut secret| std::mem::take(&mut *secret))
        .ok_or_else(|| {
            AppError::Internal(
                "imported secret decryption failed: no seed generation of this VTA opens it".into(),
            )
        })
}

/// Delete an imported secret.
///
/// Note on erasure: the store is an LSM tree (fjall), so a `remove` writes a
/// tombstone and the original value's bytes persist in immutable SSTables /
/// the journal until compaction — an in-place "overwrite with zeros" before
/// removing does NOT erase them (it just appends another version) and was
/// removed as ineffective theater (P0.7). This is acceptable because the
/// stored value is *ciphertext* (AES-256-GCM under the seed-derived KEK), not
/// plaintext: a forensic read of un-compacted SSTables yields encrypted bytes,
/// not the secret. True at-rest erasure of the keyspace is the storage layer's
/// job (compaction / encrypted volume), not this function's.
pub async fn delete_secret(imported_ks: &KeyspaceHandle, key_id: &str) -> Result<(), AppError> {
    let store_key = format!("{SECRET_PREFIX}{key_id}");
    imported_ks.remove(store_key).await?;
    Ok(())
}

/// Re-encrypt all imported secrets with a new KEK (used during seed rotation).
///
/// `key_records` are the keys the rotation must not lose. Every other stored
/// secret is re-encrypted too where the old KEK opens it: one an earlier
/// version left under a key's old name can then still be put right. Returns how
/// many were.
pub async fn reencrypt_all(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    old_seed: &[u8],
    new_seed: &[u8],
    key_records: &[(String, String)], // (key_id, key_type) for AAD
) -> Result<u32, AppError> {
    let salt = get_or_create_salt(keys_ks).await?;
    let old = Opener::with_salt(old_seed, &salt)?;
    let new = Opener::with_salt(new_seed, &salt)?;
    let types: std::collections::HashMap<&str, &str> = key_records
        .iter()
        .map(|(id, key_type)| (id.as_str(), key_type.as_str()))
        .collect();

    let mut count = 0u32;
    for (row, blob) in imported_ks.prefix_iter_raw(SECRET_PREFIX).await? {
        let Some(key_id) = std::str::from_utf8(&row)
            .ok()
            .and_then(|row| row.strip_prefix(SECRET_PREFIX))
        else {
            continue;
        };
        // Under another key's record, the secret may be of another type.
        let recorded = types.get(key_id).copied();
        let opened = recorded
            .into_iter()
            .chain(["ed25519", "x25519", "p256"])
            .find_map(|t| old.open(key_id, t, &blob).map(|secret| (t, secret)));
        let Some((key_type, secret)) = opened else {
            if recorded.is_some() && blob.len() > NONCE_LEN {
                return Err(AppError::Internal(format!(
                    "failed to decrypt imported secret {key_id} during re-encryption"
                )));
            }
            tracing::warn!(
                key_id,
                "a stored secret no active key names cannot be read; left as it is"
            );
            continue;
        };
        imported_ks
            .insert_raw(row.clone(), new.stored_form(key_id, key_type, &secret)?)
            .await?;
        count += 1;
    }
    Ok(count)
}

/// List all imported secret key IDs (for backup export).
pub async fn list_secret_ids(imported_ks: &KeyspaceHandle) -> Result<Vec<String>, AppError> {
    let raw = imported_ks.prefix_iter_raw(SECRET_PREFIX).await?;
    Ok(raw
        .into_iter()
        .filter_map(|(k, _)| {
            String::from_utf8(k)
                .ok()?
                .strip_prefix(SECRET_PREFIX)
                .map(String::from)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    fn temp_store() -> (Store, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = Store::open(&config)
            .unwrap()
            .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        (store, dir)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn get_or_create_salt_converges_on_one_salt_under_concurrency() {
        // Two concurrent first imports must agree on a single KEK salt:
        // a lost overwrite here makes the winner's just-encrypted secret
        // permanently undecryptable.
        let (store, _dir) = temp_store();

        let mut handles = Vec::new();
        for _ in 0..16 {
            let ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
            handles.push(tokio::spawn(async move {
                get_or_create_salt(&ks).await.expect("salt")
            }));
        }
        let mut salts = Vec::new();
        for h in handles {
            salts.push(h.await.expect("join"));
        }
        let persisted = get_salt(&store.keyspace(vta_keyspaces::KEYS).unwrap())
            .await
            .unwrap()
            .expect("salt persisted");
        for s in &salts {
            assert_eq!(
                s, &persisted,
                "every concurrent caller must observe the persisted salt"
            );
        }
    }

    #[tokio::test]
    async fn test_store_and_load_secret() {
        let (store, _dir) = temp_store();
        let imported_ks = store.keyspace(vta_keyspaces::IMPORTED_SECRETS).unwrap();
        let keys_ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let seed = [42u8; 32];
        let secret = b"my-secret-key-bytes-32-chars!!!!";

        store_secret(&imported_ks, &keys_ks, &seed, "test-key", "ed25519", secret)
            .await
            .unwrap();

        let loaded = load_secret(&imported_ks, &keys_ks, &seed, "test-key", "ed25519")
            .await
            .unwrap();

        assert_eq!(loaded, secret);
    }

    #[tokio::test]
    async fn test_wrong_aad_fails() {
        let (store, _dir) = temp_store();
        let imported_ks = store.keyspace(vta_keyspaces::IMPORTED_SECRETS).unwrap();
        let keys_ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let seed = [42u8; 32];
        let secret = b"my-secret-key-bytes-32-chars!!!!";

        store_secret(&imported_ks, &keys_ks, &seed, "test-key", "ed25519", secret)
            .await
            .unwrap();

        // Try to load with wrong key_type (wrong AAD)
        let result = load_secret(&imported_ks, &keys_ks, &seed, "test-key", "x25519").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_delete_secret_removes_value() {
        let (store, _dir) = temp_store();
        let imported_ks = store.keyspace(vta_keyspaces::IMPORTED_SECRETS).unwrap();
        let keys_ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let seed = [42u8; 32];

        store_secret(
            &imported_ks,
            &keys_ks,
            &seed,
            "del-key",
            "ed25519",
            b"secret",
        )
        .await
        .unwrap();

        delete_secret(&imported_ks, "del-key").await.unwrap();

        let result = load_secret(&imported_ks, &keys_ks, &seed, "del-key", "ed25519").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_reencrypt_all() {
        let (store, _dir) = temp_store();
        let imported_ks = store.keyspace(vta_keyspaces::IMPORTED_SECRETS).unwrap();
        let keys_ks = store.keyspace(vta_keyspaces::KEYS).unwrap();
        let old_seed = [42u8; 32];
        let new_seed = [99u8; 32];
        let secret = b"my-secret-key-bytes-32-chars!!!!";

        store_secret(&imported_ks, &keys_ks, &old_seed, "rk-1", "ed25519", secret)
            .await
            .unwrap();

        let key_records = vec![("rk-1".to_string(), "ed25519".to_string())];
        let count = reencrypt_all(&imported_ks, &keys_ks, &old_seed, &new_seed, &key_records)
            .await
            .unwrap();
        assert_eq!(count, 1);

        // Old seed can no longer decrypt
        let result = load_secret(&imported_ks, &keys_ks, &old_seed, "rk-1", "ed25519").await;
        assert!(result.is_err());

        // New seed can decrypt
        let loaded = load_secret(&imported_ks, &keys_ks, &new_seed, "rk-1", "ed25519")
            .await
            .unwrap();
        assert_eq!(loaded, secret);
    }
}
