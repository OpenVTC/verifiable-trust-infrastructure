//! AES-256-GCM encryption for keyspace values, bound to their location.
//!
//! # Associated data (the integrity fix)
//!
//! Every value is authenticated against its `(keyspace, key)` location via
//! AES-GCM associated data (AAD). Without it, a value's ciphertext is bound to
//! nothing: an attacker who controls the storage medium (in the Nitro model the
//! parent EC2 instance owns the fjall database) could **cut-and-paste** a
//! ciphertext from one key to another — e.g. resurrect a revoked admin ACL row,
//! or move a value across keyspaces that share the single storage key — without
//! breaking any crypto. Binding `(keyspace, key)` into the AAD makes such a
//! relocation fail authentication.
//!
//! # On-disk format (v1)
//!
//! ```text
//! [4-byte magic "VAE1"][12-byte random nonce][ciphertext + 16-byte GCM tag]
//! ```
//!
//! # Breaking change
//!
//! This is **not** wire-compatible with the previous AAD-less format
//! (`[nonce][ct]`). Values written by an older build cannot be decrypted by
//! this one — by design: a legacy read-fallback would reintroduce the
//! cut-and-paste hole via downgrade (an attacker would just write legacy-format
//! values). Encrypted deployments (TEE, or non-TEE with an explicit
//! `storage_encryption_key`) must re-bootstrap or restore from backup. Stores
//! with no encryption key configured are unaffected — they never encrypted.

use crate::error::AppError;

/// Format magic for AAD-authenticated values. Distinguishes the v1 format
/// from the legacy AAD-less layout so a stale value yields a clear error
/// rather than a confusing GCM authentication failure.
const MAGIC: &[u8; 4] = b"VAE1";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// Build the AES-GCM associated data binding a value to its location.
///
/// `len(keyspace) ‖ keyspace ‖ key` — the length prefix makes the encoding
/// unambiguous regardless of what bytes the store key contains, so no two
/// distinct `(keyspace, key)` pairs can produce the same AAD.
fn build_aad(keyspace: &str, key: &[u8]) -> Vec<u8> {
    let ks = keyspace.as_bytes();
    let mut aad = Vec::with_capacity(4 + ks.len() + key.len());
    aad.extend_from_slice(&(ks.len() as u32).to_be_bytes());
    aad.extend_from_slice(ks);
    aad.extend_from_slice(key);
    aad
}

/// Encrypt `plaintext` with AES-256-GCM, authenticating it against its
/// `(keyspace, key)` location. Output: `MAGIC ‖ nonce ‖ ct+tag`.
pub fn encrypt_value(
    enc_key: &[u8; 32],
    keyspace: &str,
    store_key: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AppError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};

    let cipher = Aes256Gcm::new_from_slice(enc_key)
        .map_err(|e| AppError::Internal(format!("AES key error: {e}")))?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::fill(&mut nonce_bytes);
    let nonce: &Nonce<_> = (&nonce_bytes).into();

    let aad = build_aad(keyspace, store_key);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| AppError::Internal(format!("AES-GCM encryption failed: {e}")))?;

    let mut output = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(MAGIC);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// True if `data` is in the v1 AAD-authenticated on-disk format (i.e. it
/// carries the [`MAGIC`] prefix). Used by the boot migration
/// ([`super::KeyspaceHandle::migrate_to_encrypted`]) to tell an
/// already-encrypted row apart from a legacy plaintext one without
/// attempting (and failing) a decrypt. This is a *format* check only — it
/// does not authenticate the value.
pub(crate) fn is_v1_encrypted(data: &[u8]) -> bool {
    data.len() >= MAGIC.len() && &data[..MAGIC.len()] == MAGIC
}

/// Decrypt an AAD-authenticated value, verifying it against its
/// `(keyspace, key)` location. Input: `MAGIC ‖ nonce ‖ ct+tag`.
fn decrypt_value(
    enc_key: &[u8; 32],
    keyspace: &str,
    store_key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, AppError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};

    if data.len() < MAGIC.len() || &data[..MAGIC.len()] != MAGIC {
        return Err(AppError::Internal(
            "encrypted value is not in the AAD-authenticated v1 format \
             (likely written by a pre-integrity-fix build); this store is \
             incompatible — re-bootstrap or restore from backup"
                .into(),
        ));
    }
    let body = &data[MAGIC.len()..];
    if body.len() < NONCE_LEN + TAG_LEN {
        return Err(AppError::Internal(
            "encrypted value too short (missing nonce or auth tag)".into(),
        ));
    }

    let cipher = Aes256Gcm::new_from_slice(enc_key)
        .map_err(|e| AppError::Internal(format!("AES key error: {e}")))?;

    let nonce = Nonce::try_from(&body[..NONCE_LEN])
        .map_err(|_| AppError::Internal("stored nonce is not NONCE_LEN bytes".into()))?;
    let ciphertext = &body[NONCE_LEN..];
    let aad = build_aad(keyspace, store_key);

    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| {
            AppError::Internal(format!(
                "AES-GCM decryption failed (corrupt data, wrong key, or value \
                 moved to a different keyspace/key): {e}"
            ))
        })
}

/// Format magic for a value that also carries its logical key: the format a
/// store that hides its keys writes ([`super::key_layout`]).
const MAGIC_V2: &[u8; 4] = b"VAE2";

/// Encrypt a value **and its logical key** for a store that hides its keys.
///
/// ```text
/// [4-byte magic "VAE2"][12-byte nonce][AES-256-GCM(len(logical) u32 ‖ logical ‖ value) + tag]
/// ```
///
/// The AAD binds the **on-disk** (tokenised) key, exactly as `VAE1` binds the
/// key it is stored at, so a value moved to another token fails to open. The
/// logical key travels inside the ciphertext, so a scan can give callers back
/// the keys they wrote without the store keeping a token ↔ key map.
pub fn encrypt_value_v2(
    enc_key: &[u8; 32],
    keyspace: &str,
    disk_key: &[u8],
    logical_key: &[u8],
    value: &[u8],
) -> Result<Vec<u8>, AppError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};

    let len = u32::try_from(logical_key.len())
        .map_err(|_| AppError::Internal("store key longer than 4 GiB".into()))?;
    let mut plaintext =
        zeroize::Zeroizing::new(Vec::with_capacity(4 + logical_key.len() + value.len()));
    plaintext.extend_from_slice(&len.to_be_bytes());
    plaintext.extend_from_slice(logical_key);
    plaintext.extend_from_slice(value);

    let cipher = Aes256Gcm::new_from_slice(enc_key)
        .map_err(|e| AppError::Internal(format!("AES key error: {e}")))?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::fill(&mut nonce_bytes);
    let nonce: &Nonce<_> = (&nonce_bytes).into();
    let aad = build_aad(keyspace, disk_key);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| AppError::Internal(format!("AES-GCM encryption failed: {e}")))?;

    let mut output = Vec::with_capacity(MAGIC_V2.len() + NONCE_LEN + ciphertext.len());
    output.extend_from_slice(MAGIC_V2);
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

/// True if `data` is in the `VAE2` format (a format check only).
pub(crate) fn is_v2_encrypted(data: &[u8]) -> bool {
    data.len() >= MAGIC_V2.len() && &data[..MAGIC_V2.len()] == MAGIC_V2
}

/// Open a `VAE2` value stored at `disk_key`: its logical key and its value.
/// Only `VAE2` is accepted — a store that hides its keys never reads `VAE1`,
/// so no downgrade path exists.
pub fn decrypt_value_v2(
    enc_key: &[u8; 32],
    keyspace: &str,
    disk_key: &[u8],
    data: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), AppError> {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead, aead::Payload};

    if !is_v2_encrypted(data) {
        return Err(AppError::Internal(
            "value in a key-hiding keyspace is not in the VAE2 format; the store \
             has not been migrated, or the row was written by another build"
                .into(),
        ));
    }
    let body = &data[MAGIC_V2.len()..];
    if body.len() < NONCE_LEN + TAG_LEN {
        return Err(AppError::Internal(
            "encrypted value too short (missing nonce or auth tag)".into(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(enc_key)
        .map_err(|e| AppError::Internal(format!("AES key error: {e}")))?;
    let nonce = Nonce::try_from(&body[..NONCE_LEN])
        .map_err(|_| AppError::Internal("stored nonce is not NONCE_LEN bytes".into()))?;
    let aad = build_aad(keyspace, disk_key);
    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &body[NONCE_LEN..],
                aad: &aad,
            },
        )
        .map_err(|e| {
            AppError::Internal(format!(
                "AES-GCM decryption failed (corrupt data, wrong key, or value \
                 moved to a different keyspace/key): {e}"
            ))
        })?;
    let malformed = || AppError::Internal("VAE2 plaintext is malformed".into());
    let len_bytes: [u8; 4] = plaintext
        .get(..4)
        .ok_or_else(malformed)?
        .try_into()
        .map_err(|_| malformed())?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    let end = 4usize
        .checked_add(len)
        .filter(|&e| e <= plaintext.len())
        .ok_or_else(malformed)?;
    let logical = plaintext[4..end].to_vec();
    let value = plaintext.split_off(end);
    zeroize::Zeroize::zeroize(&mut plaintext);
    Ok((logical, value))
}

/// Decrypt bytes if an encryption key is provided, otherwise return a copy.
/// `keyspace` and `store_key` identify the value's location for AAD
/// verification.
pub fn maybe_decrypt_bytes(
    enc_key: Option<&[u8; 32]>,
    keyspace: &str,
    store_key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, AppError> {
    match enc_key {
        Some(k) => decrypt_value(k, keyspace, store_key, data),
        None => Ok(data.to_vec()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7u8; 32];

    #[test]
    fn round_trip_at_same_location() {
        let ct = encrypt_value(&KEY, "acl", b"acl:did:key:zX", b"secret").unwrap();
        let pt = decrypt_value(&KEY, "acl", b"acl:did:key:zX", &ct).unwrap();
        assert_eq!(pt, b"secret");
    }

    #[test]
    fn cross_key_paste_is_rejected() {
        // A value encrypted for key A must not decrypt when relocated to key B.
        let ct = encrypt_value(&KEY, "acl", b"acl:victim", b"admin-row").unwrap();
        let err = decrypt_value(&KEY, "acl", b"acl:attacker", &ct);
        assert!(err.is_err(), "cross-key paste must fail authentication");
    }

    #[test]
    fn cross_keyspace_paste_is_rejected() {
        // Same key string, different keyspace (both share the storage key).
        let ct = encrypt_value(&KEY, "keys", b"active_seed_id", b"\x01").unwrap();
        let err = decrypt_value(&KEY, "contexts", b"active_seed_id", &ct);
        assert!(
            err.is_err(),
            "cross-keyspace paste must fail authentication"
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let ct = encrypt_value(&KEY, "acl", b"k", b"v").unwrap();
        let err = decrypt_value(&[9u8; 32], "acl", b"k", &ct);
        assert!(err.is_err());
    }

    #[test]
    fn legacy_unauthenticated_value_gives_clear_error() {
        // A pre-v1 value (no magic prefix) must be rejected with a
        // format-specific message, not a generic GCM failure.
        let legacy = vec![0u8; NONCE_LEN + TAG_LEN + 4];
        let err = decrypt_value(&KEY, "acl", b"k", &legacy).unwrap_err();
        let msg = format!("{err:?}");
        assert!(
            msg.contains("v1 format") || msg.contains("re-bootstrap"),
            "expected a format-incompatibility hint, got: {msg}"
        );
    }

    #[test]
    fn maybe_decrypt_without_key_is_passthrough() {
        let data = b"plain";
        let out = maybe_decrypt_bytes(None, "acl", b"k", data).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn v2_round_trips_the_logical_key_and_value() {
        let ct = encrypt_value_v2(&KEY, "acl", b"acl:TOKEN", b"acl:did:key:zX", b"row").unwrap();
        assert!(is_v2_encrypted(&ct) && !is_v1_encrypted(&ct));
        let (key, value) = decrypt_value_v2(&KEY, "acl", b"acl:TOKEN", &ct).unwrap();
        assert_eq!(key, b"acl:did:key:zX");
        assert_eq!(value, b"row");
    }

    #[test]
    fn v2_is_bound_to_its_disk_key_and_keyspace() {
        let ct = encrypt_value_v2(&KEY, "acl", b"acl:A", b"acl:did:a", b"row").unwrap();
        assert!(decrypt_value_v2(&KEY, "acl", b"acl:B", &ct).is_err());
        assert!(decrypt_value_v2(&KEY, "keys", b"acl:A", &ct).is_err());
        assert!(decrypt_value_v2(&[9u8; 32], "acl", b"acl:A", &ct).is_err());
    }

    #[test]
    fn v2_and_v1_do_not_open_as_each_other() {
        let v1 = encrypt_value(&KEY, "acl", b"k", b"v").unwrap();
        assert!(decrypt_value_v2(&KEY, "acl", b"k", &v1).is_err());
        let v2 = encrypt_value_v2(&KEY, "acl", b"k", b"k", b"v").unwrap();
        assert!(decrypt_value(&KEY, "acl", b"k", &v2).is_err());
    }
}
