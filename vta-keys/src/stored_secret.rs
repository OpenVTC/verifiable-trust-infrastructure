//! The stored secret of an imported or internal key, tied to its record.
//!
//! Such a key's secret is stored under the key's id, in a keyspace of its own.
//! The id is only a name, and an earlier version could rename such a key without
//! its secret. Which key a secret is comes from the secret, never from its name.
//! These are security limits:
//!
//! - it is used only where it makes the public key of the record it is loaded
//!   for ([`load_imported`], [`sign_internal`]);
//! - it is stored only where none is ([`store_imported`]);
//! - it is destroyed wherever it is stored ([`destroy`]);
//! - [`check`] says which records and secrets do not match.
//!
//! What is not a key record's (an engine's or a connector's sealed state) uses
//! [`crate::imported`] itself.

use std::collections::{HashMap, HashSet};

use p256::elliptic_curve::sec1::ToSec1Point;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus};
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};
use zeroize::{Zeroize, Zeroizing};

use crate::{KeyType, imported, internal, store_key};

/// The key types a secret can be stored for.
const TYPES: [KeyType; 3] = [KeyType::Ed25519, KeyType::X25519, KeyType::P256];

/// Whether `secret` is the private half of the key `record` names.
#[must_use]
pub fn is_secret_of(record: &KeyRecord, secret: &[u8]) -> bool {
    let Some(public) = public_of(&record.key_type, secret) else {
        return false;
    };
    // An early import recorded an X25519 key without its multicodec prefix.
    multibase::decode(&record.public_key).is_ok_and(|(_, recorded)| {
        recorded == public
            || recorded.strip_prefix(record.key_type.multicodec_public()) == Some(&public[..])
    })
}

/// The raw public key of `secret`, `None` where it is no key of that type.
fn public_of(key_type: &KeyType, secret: &[u8]) -> Option<Vec<u8>> {
    match key_type {
        KeyType::Ed25519 => {
            let mut bytes: [u8; 32] = secret.try_into().ok()?;
            let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
            bytes.zeroize();
            Some(key.verifying_key().to_bytes().to_vec())
        }
        KeyType::X25519 => {
            let bytes: [u8; 32] = secret.try_into().ok()?;
            let key = x25519_dalek::StaticSecret::from(bytes);
            Some(x25519_dalek::PublicKey::from(&key).as_bytes().to_vec())
        }
        KeyType::P256 => {
            let key = p256::SecretKey::from_slice(secret).ok()?;
            Some(key.public_key().to_sec1_point(true).as_bytes().to_vec())
        }
        _ => None,
    }
}

fn refused(record: &KeyRecord) -> AppError {
    tracing::error!(
        security_alert = true,
        key_id = %record.key_id,
        "the secret stored under this key's name is another key's; it is not used"
    );
    AppError::Conflict(format!(
        "the secret stored as `{}` is not the key its record names, so it is not used; \
         `vta keys check` says how to repair it",
        record.key_id
    ))
}

/// The secret of the imported key `record`, for the seed it is wrapped under.
///
/// # Errors
/// [`AppError::NotFound`] when none is stored under the key's id,
/// [`AppError::Conflict`] when the one there is another key's.
pub async fn load_imported(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    record: &KeyRecord,
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let secret = Zeroizing::new(
        imported::load_secret(
            imported_ks,
            keys_ks,
            seed,
            &record.key_id,
            &record.key_type.to_string(),
        )
        .await?,
    );
    if is_secret_of(record, &secret) {
        Ok(secret)
    } else {
        Err(refused(record))
    }
}

/// Sign `payload` with the internal key `record`.
///
/// # Errors
/// As [`load_imported`].
pub async fn sign_internal(
    internal_ks: &KeyspaceHandle,
    record: &KeyRecord,
    payload: &[u8],
) -> Result<Vec<u8>, AppError> {
    let (key_type, secret) = internal::load_for_signing(internal_ks, &record.key_id).await?;
    let secret = Zeroizing::new(secret);
    if key_type != record.key_type || !is_secret_of(record, &secret) {
        return Err(refused(record));
    }
    internal::sign_with(&key_type, &secret, payload)
}

/// Store the secret of an imported key under `key_id`, where none is stored or
/// the one there is the same.
///
/// # Errors
/// [`AppError::Conflict`] when another secret is there. It stays.
pub async fn store_imported(
    imported_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    key_id: &str,
    key_type: &str,
    secret: &[u8],
) -> Result<(), AppError> {
    if imported::store_new_secret(imported_ks, keys_ks, seed, key_id, key_type, secret).await? {
        return Ok(());
    }
    let there = imported::load_secret(imported_ks, keys_ks, seed, key_id, key_type)
        .await
        .map(Zeroizing::new);
    if there.is_ok_and(|there| there.as_slice() == secret) {
        return Ok(());
    }
    Err(AppError::Conflict(
        "another key's secret is stored under that name, and is left as it is; choose another"
            .into(),
    ))
}

/// The name the secret of `record` is stored under, and its row, or `None`.
///
/// Its own id first, which is where it is unless an earlier version renamed the
/// key: only then is every other secret of that origin read. One that is also
/// the key of the record of its name is that record's, not this one's; so may
/// be one whose name has a record that cannot be read.
async fn find(
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    record: &KeyRecord,
) -> Result<Option<(String, Vec<u8>)>, AppError> {
    let (ks, prefix) = match record.origin {
        KeyOrigin::Imported => (imported_ks, imported::SECRET_PREFIX),
        KeyOrigin::Internal => (internal_ks, internal::SECRET_PREFIX),
        _ => return Ok(None),
    };
    let opener = match record.origin {
        KeyOrigin::Imported => Some(imported::Opener::across_generations(keys_ks, seed).await?),
        _ => None,
    };
    let ours = |name: &str, blob: &[u8]| {
        let secret = match &opener {
            Some(opener) => opener.open(name, &record.key_type.to_string(), blob),
            None => internal::decode(blob)
                .filter(|(key_type, _)| *key_type == record.key_type)
                .map(|(_, secret)| secret),
        };
        secret.is_some_and(|secret| is_secret_of(record, &secret))
    };
    if let Some(blob) = ks.get_raw(format!("{prefix}{}", record.key_id)).await?
        && ours(&record.key_id, &blob)
    {
        return Ok(Some((record.key_id.clone(), blob.to_vec())));
    }
    for (row, blob) in ks.prefix_iter_raw(prefix).await? {
        let Some(name) = std::str::from_utf8(&row)
            .ok()
            .and_then(|row| row.strip_prefix(prefix))
        else {
            continue;
        };
        if name == record.key_id || !ours(name, &blob) {
            continue;
        }
        let of_that_name = keys_ks.get_raw(store_key(name)).await?.is_some_and(|raw| {
            serde_json::from_slice::<KeyRecord>(&raw).map_or(true, |r| {
                r.origin == record.origin && r.public_key == record.public_key
            })
        });
        if !of_that_name {
            return Ok(Some((name.to_string(), blob.to_vec())));
        }
    }
    Ok(None)
}

/// The name the secret of the imported or internal key `record` is stored
/// under: its id, or the one an earlier version renamed it from.
pub async fn stored_as(
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    record: &KeyRecord,
) -> Result<Option<String>, AppError> {
    Ok(find(imported_ks, internal_ks, keys_ks, seed, record)
        .await?
        .map(|(name, _)| name))
}

/// Destroy the secret of the imported or internal key `record`, wherever it is
/// stored. `false` when none was found that is this key's: one under its name
/// that is another key's stays.
pub async fn destroy(
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
    record: &KeyRecord,
) -> Result<bool, AppError> {
    let Some((name, blob)) = find(imported_ks, internal_ks, keys_ks, seed, record).await? else {
        return Ok(false);
    };
    let (ks, row) = match record.origin {
        KeyOrigin::Internal => (internal_ks, format!("{}{name}", internal::SECRET_PREFIX)),
        _ => (imported_ks, format!("{}{name}", imported::SECRET_PREFIX)),
    };
    let mut batch = Batch::new();
    batch.require_unchanged(row.clone(), blob);
    batch.remove(row);
    if ks.apply_batch(batch).await?.is_applied() {
        Ok(true)
    } else {
        Err(AppError::Conflict(format!(
            "the secret stored as `{name}` changed while it was being destroyed; try again"
        )))
    }
}

/// What [`check`] found of one record or secret.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecretFinding {
    /// The key's secret is stored under a name it no longer has.
    StoredElsewhere { key_id: String, stored_as: String },
    /// No secret is the key's. `other`: another key's is under its name.
    Missing { key_id: String, other: bool },
    /// The secret of a key that is revoked.
    OfRevoked { key_id: String, stored_as: String },
    /// A secret no key record is of, or one that cannot be read.
    Unmatched { stored_as: String },
    /// The secret stored under the key's name opens under no seed generation of
    /// this VTA, so nobody can tell whose it is.
    Unreadable { key_id: String },
}

/// Every imported or internal key whose secret is not where its record says,
/// and every stored secret that is no such key's. Changes nothing.
pub async fn check(
    imported_ks: &KeyspaceHandle,
    internal_ks: &KeyspaceHandle,
    keys_ks: &KeyspaceHandle,
    seed: &[u8],
) -> Result<Vec<SecretFinding>, AppError> {
    let mut findings = Vec::new();
    let mut records: Vec<KeyRecord> = Vec::new();
    for (_, row) in keys_ks.prefix_iter_raw("key:").await? {
        if let Ok(record) = serde_json::from_slice::<KeyRecord>(&row)
            && matches!(record.origin, KeyOrigin::Imported | KeyOrigin::Internal)
        {
            records.push(record);
        }
    }
    for origin in [KeyOrigin::Imported, KeyOrigin::Internal] {
        let (ks, prefix) = match origin {
            KeyOrigin::Imported => (imported_ks, imported::SECRET_PREFIX),
            _ => (internal_ks, internal::SECRET_PREFIX),
        };
        let opener = match origin {
            KeyOrigin::Imported => Some(imported::Opener::across_generations(keys_ks, seed).await?),
            _ => None,
        };
        // Each secret's public half, as recorded, and the names it is under.
        let mut names: HashMap<String, Vec<String>> = HashMap::new();
        let mut stored: Vec<String> = Vec::new();
        let mut unreadable: HashSet<String> = HashSet::new();
        for (row, blob) in ks.prefix_iter_raw(prefix).await? {
            let Some(name) = std::str::from_utf8(&row)
                .ok()
                .and_then(|row| row.strip_prefix(prefix))
            else {
                continue;
            };
            let opened = match &opener {
                Some(opener) => TYPES.iter().find_map(|t| {
                    opener
                        .open(name, &t.to_string(), &blob)
                        .map(|secret| (t.clone(), secret))
                }),
                None => internal::decode(&blob),
            };
            if opened.is_none() {
                unreadable.insert(name.to_string());
            }
            if let Some((key_type, secret)) = opened
                && let Some(public) = public_of(&key_type, &secret)
            {
                // With and without its prefix, as records have it.
                for key in [
                    crate::encode_public_multibase(&key_type, &public),
                    multibase::encode(multibase::Base::Base58Btc, &public),
                ] {
                    names.entry(key).or_default().push(name.to_string());
                }
            }
            stored.push(name.to_string());
        }

        let mut claimed: HashSet<String> = HashSet::new();
        let (active, revoked): (Vec<_>, Vec<_>) = records
            .iter()
            .filter(|r| r.origin == origin)
            .partition(|r| r.status == KeyStatus::Active);
        let none = Vec::new();
        for record in &active {
            let under = names.get(&record.public_key).unwrap_or(&none);
            claimed.extend(under.iter().cloned());
            if under.contains(&record.key_id) {
                continue;
            }
            let key_id = record.key_id.clone();
            findings.push(match under.first() {
                Some(name) => SecretFinding::StoredElsewhere {
                    key_id,
                    stored_as: name.clone(),
                },
                None if unreadable.contains(&key_id) => {
                    claimed.insert(key_id.clone());
                    SecretFinding::Unreadable { key_id }
                }
                None => SecretFinding::Missing {
                    other: stored.contains(&key_id),
                    key_id,
                },
            });
        }
        for record in &revoked {
            for name in names.get(&record.public_key).unwrap_or(&none) {
                if claimed.insert(name.clone()) {
                    findings.push(SecretFinding::OfRevoked {
                        key_id: record.key_id.clone(),
                        stored_as: name.clone(),
                    });
                }
            }
        }
        findings.extend(
            stored
                .into_iter()
                .filter(|name| !claimed.contains(name))
                .map(|stored_as| SecretFinding::Unmatched { stored_as }),
        );
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stores {
        keys: KeyspaceHandle,
        imported: KeyspaceHandle,
        internal: KeyspaceHandle,
        _dir: tempfile::TempDir,
    }

    const SEED: &[u8] = &[1; 32];

    fn stores() -> Stores {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap();
        Stores {
            keys: store.keyspace("keys").unwrap(),
            imported: store.keyspace("imported").unwrap(),
            internal: store.keyspace("internal").unwrap(),
            _dir: dir,
        }
    }

    async fn record(s: &Stores, id: &str, origin: KeyOrigin, public_key: String) -> KeyRecord {
        let record: KeyRecord = serde_json::from_value(serde_json::json!({
            "keyId": id,
            "derivationPath": "",
            "keyType": "ed25519",
            "status": "active",
            "publicKey": public_key,
            "label": null,
            "contextId": "c",
            "origin": origin,
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
        }))
        .unwrap();
        s.keys.insert(store_key(id), &record).await.unwrap();
        record
    }

    fn public(key_type: &KeyType, secret: &[u8]) -> String {
        crate::encode_public_multibase(key_type, &public_of(key_type, secret).unwrap())
    }

    /// The record `id` of the key with `secret`, whose secret is stored as `at`.
    async fn imported_key(s: &Stores, id: &str, at: &str, secret: &[u8]) -> KeyRecord {
        store_imported(&s.imported, &s.keys, SEED, at, "ed25519", secret)
            .await
            .unwrap();
        let key = public(&KeyType::Ed25519, secret);
        record(s, id, KeyOrigin::Imported, key).await
    }

    #[test]
    fn a_secret_is_known_by_its_public_key() {
        for key_type in TYPES {
            let mut key: KeyRecord = serde_json::from_value(serde_json::json!({
                "keyId": "k", "derivationPath": "", "keyType": key_type, "status": "active",
                "publicKey": public(&key_type, &[7; 32]), "label": null,
                "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-01T00:00:00Z",
            }))
            .unwrap();
            assert!(is_secret_of(&key, &[7; 32]), "{key_type}");
            assert!(!is_secret_of(&key, &[8; 32]));
            assert!(!is_secret_of(&key, &[7; 31]));
            // As early versions recorded it.
            key.public_key = multibase::encode(
                multibase::Base::Base58Btc,
                public_of(&key_type, &[7; 32]).unwrap(),
            );
            assert!(is_secret_of(&key, &[7; 32]), "{key_type}");
            key.public_key = "not a key".into();
            assert!(!is_secret_of(&key, &[7; 32]));
        }
    }

    #[tokio::test]
    async fn another_keys_secret_is_neither_used_nor_replaced_nor_destroyed() {
        let s = stores();
        let first = imported_key(&s, "now", "name", &[7; 32]).await;
        let second = record(
            &s,
            "name",
            KeyOrigin::Imported,
            public(&KeyType::Ed25519, &[9; 32]),
        )
        .await;
        assert!(matches!(
            load_imported(&s.imported, &s.keys, SEED, &second).await,
            Err(AppError::Conflict(_))
        ));
        // The same key again is no replacement; another one is.
        store_imported(&s.imported, &s.keys, SEED, "name", "ed25519", &[7; 32])
            .await
            .unwrap();
        store_imported(&s.imported, &s.keys, SEED, "name", "ed25519", &[9; 32])
            .await
            .unwrap_err();
        let gone = destroy(&s.imported, &s.internal, &s.keys, SEED, &second);
        assert!(!gone.await.unwrap());
        let at = stored_as(&s.imported, &s.internal, &s.keys, SEED, &first);
        assert_eq!(at.await.unwrap().as_deref(), Some("name"));
        let gone = destroy(&s.imported, &s.internal, &s.keys, SEED, &first);
        assert!(gone.await.unwrap());
        assert!(s.imported.get_raw("secret:name").await.unwrap().is_none());
    }

    /// Two records of one key each have their own secret: ending one leaves the
    /// other's.
    #[tokio::test]
    async fn the_same_key_under_two_names_keeps_the_other_secret() {
        let s = stores();
        let one = imported_key(&s, "one", "one", &[7; 32]).await;
        imported_key(&s, "two", "two", &[7; 32]).await;
        for expected in [true, false] {
            let gone = destroy(&s.imported, &s.internal, &s.keys, SEED, &one);
            assert_eq!(gone.await.unwrap(), expected);
        }
        assert!(s.imported.get_raw("secret:two").await.unwrap().is_some());
    }

    /// A seed rotation takes a secret under an old name along.
    #[tokio::test]
    async fn a_seed_rotation_keeps_a_secret_under_an_old_name() {
        let s = stores();
        let first = imported_key(&s, "now", "before", &[7; 32]).await;
        imported_key(&s, "plain", "plain", &[8; 32]).await;
        let active = [
            ("now".into(), "ed25519".into()),
            ("plain".into(), "ed25519".into()),
        ];
        let new: &[u8] = &[2; 32];
        let count = imported::reencrypt_all(&s.imported, &s.keys, SEED, new, &active)
            .await
            .unwrap();
        assert_eq!(count, 2);
        let at = stored_as(&s.imported, &s.internal, &s.keys, new, &first);
        assert_eq!(at.await.unwrap().as_deref(), Some("before"));
    }

    /// After a seed rotation: the secrets it sealed again open under the active
    /// seed, and those it did not under the retired one. A seed that is no
    /// generation of this VTA opens none.
    #[tokio::test]
    async fn a_secret_opens_under_the_generation_that_sealed_it() {
        let s = stores();
        let left = imported_key(&s, "left", "left", &[7; 32]).await;
        let (active, other): (&[u8], &[u8]) = (&[2; 32], &[3; 32]);
        assert!(
            load_imported(&s.imported, &s.keys, active, &left)
                .await
                .is_err()
        );

        let salt = imported::get_or_create_salt(&s.keys).await.unwrap();
        let archive = crate::seeds::SeedRecord {
            id: 0,
            seed_hex: None,
            seed_enc: Some(crate::seeds::encrypt_archived_seed(active, &salt, 0, SEED).unwrap()),
            created_at: std::time::SystemTime::UNIX_EPOCH,
            retired_at: None,
        };
        crate::seeds::save_seed_record(&s.keys, &archive)
            .await
            .unwrap();
        store_imported(&s.imported, &s.keys, active, "new", "ed25519", &[8; 32])
            .await
            .unwrap();
        let new = record(
            &s,
            "new",
            KeyOrigin::Imported,
            public(&KeyType::Ed25519, &[8; 32]),
        )
        .await;
        for (key, secret) in [(&left, 7), (&new, 8)] {
            let loaded = load_imported(&s.imported, &s.keys, active, key).await;
            assert_eq!(loaded.unwrap().as_slice(), [secret; 32]);
            let at = stored_as(&s.imported, &s.internal, &s.keys, active, key).await;
            assert_eq!(at.unwrap().as_deref(), Some(key.key_id.as_str()));
            assert!(
                load_imported(&s.imported, &s.keys, other, key)
                    .await
                    .is_err()
            );
        }
        let found = check(&s.imported, &s.internal, &s.keys, active).await;
        assert_eq!(found.unwrap(), []);
        let found = check(&s.imported, &s.internal, &s.keys, other)
            .await
            .unwrap();
        let unreadable = |id: &str| SecretFinding::Unreadable { key_id: id.into() };
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.contains(&unreadable("left")) && found.contains(&unreadable("new")));
        // Nothing was changed by looking.
        assert!(s.imported.get_raw("secret:left").await.unwrap().is_some());
    }

    /// An archive that does not open under the active seed is no generation: a
    /// seed in clear in its record is not used.
    #[tokio::test]
    async fn only_an_authenticated_archive_is_a_generation() {
        let s = stores();
        let key = imported_key(&s, "key", "key", &[7; 32]).await;
        let active: &[u8] = &[2; 32];
        let salt = imported::get_or_create_salt(&s.keys).await.unwrap();
        let under_another = crate::seeds::encrypt_archived_seed(&[9; 32], &salt, 0, SEED).unwrap();
        let for_another = crate::seeds::encrypt_archived_seed(active, &salt, 5, SEED).unwrap();
        for (seed_hex, seed_enc) in [
            (Some(hex::encode(SEED)), None),
            (None, Some(under_another)),
            (None, Some(for_another)),
        ] {
            let record = crate::seeds::SeedRecord {
                id: 0,
                seed_hex,
                seed_enc,
                created_at: std::time::SystemTime::UNIX_EPOCH,
                retired_at: None,
            };
            crate::seeds::save_seed_record(&s.keys, &record)
                .await
                .unwrap();
            assert!(
                load_imported(&s.imported, &s.keys, active, &key)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn the_check_names_each_key_and_secret_that_do_not_match() {
        let s = stores();
        imported_key(&s, "fine", "fine", &[1; 32]).await;
        imported_key(&s, "moved", "old", &[2; 32]).await;
        let key = |n: u8| public(&KeyType::Ed25519, &[n; 32]);
        record(&s, "old", KeyOrigin::Imported, key(3)).await;
        record(&s, "none", KeyOrigin::Imported, key(4)).await;
        let mut ended = imported_key(&s, "ended", "ended", &[5; 32]).await;
        ended.status = KeyStatus::Revoked;
        s.keys.insert(store_key("ended"), &ended).await.unwrap();
        store_imported(&s.imported, &s.keys, SEED, "stray", "x25519", &[6; 32])
            .await
            .unwrap();
        let made = internal::generate(&s.internal, "made", KeyType::Ed25519)
            .await
            .unwrap();
        let made = crate::encode_public_multibase(&KeyType::Ed25519, &made);
        record(&s, "made-now", KeyOrigin::Internal, made).await;

        let mut found = check(&s.imported, &s.internal, &s.keys, SEED)
            .await
            .unwrap();
        found.sort_by_key(|f| format!("{f:?}"));
        let text = |t: &str| t.to_string();
        assert_eq!(
            found,
            [
                SecretFinding::Missing {
                    key_id: text("none"),
                    other: false
                },
                SecretFinding::Missing {
                    key_id: text("old"),
                    other: true
                },
                SecretFinding::OfRevoked {
                    key_id: text("ended"),
                    stored_as: text("ended")
                },
                SecretFinding::StoredElsewhere {
                    key_id: text("made-now"),
                    stored_as: text("made")
                },
                SecretFinding::StoredElsewhere {
                    key_id: text("moved"),
                    stored_as: text("old")
                },
                SecretFinding::Unmatched {
                    stored_as: text("stray")
                },
            ]
        );
    }
}
