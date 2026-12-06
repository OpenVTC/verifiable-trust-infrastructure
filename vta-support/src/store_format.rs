//! The VTA store's on-disk format: hidden keys (post-quantum-vta design
//! note, §5.1 and §5.1.1).
//!
//! An encrypted VTA store moves once to the hidden form — keys tokenised by
//! each keyspace's declared layout, values `VAE2` — and then says so in a
//! format marker in the bare `bootstrap` keyspace. **The store decides, not
//! the config**: every path that opens the store with its storage key calls
//! [`apply`], which turns hiding on exactly when the marker is there, so a
//! CLI run against a migrated store reads the same form the server wrote.
//!
//! [`migrate`] runs at every hardened boot, before anything else reads an
//! encrypted keyspace. It is idempotent and resumable at any line
//! (`KeyspaceHandle::migrate_to_hidden`): a boot after the first costs one
//! scan per keyspace and no writes, and a boot after a crash, or after a
//! restore that wrote rows in an older form, finishes the job. The marker is
//! written last, after every keyspace has moved and the moves are durable.
//!
//! A vsock (TEE) store is never migrated: its key hiding is deferred (D10).

use vti_common::error::AppError;
use vti_common::store::Store;

/// `bootstrap` row recording the store's format. Bare, like the rest of
/// that keyspace: it is read before the storage key is known to apply.
pub const FORMAT_KEY: &str = "store:format";

/// The hidden form, version 1: `VAE2` values, keys tokenised under the
/// key-index key derived from the storage key.
pub const HIDDEN_V1: &[u8] = b"hidden/v1";

/// Whether the store's marker says it is in the hidden form.
pub async fn is_hidden(store: &Store) -> Result<bool, AppError> {
    let bootstrap = store.keyspace(vta_keyspaces::BOOTSTRAP)?;
    match bootstrap.get_raw(FORMAT_KEY).await? {
        None => Ok(false),
        Some(v) if v == HIDDEN_V1 => Ok(true),
        Some(v) => Err(AppError::Internal(format!(
            "this store's format `{}` is newer than this VTA understands",
            String::from_utf8_lossy(&v)
        ))),
    }
}

/// Turn key hiding on for `store` if its marker says it has been migrated.
/// Returns whether it did. Every path opening a VTA store with its storage
/// key calls this before its first encrypted read; each handle then derives
/// its key-index key from the storage key it is given.
pub async fn apply(store: &Store) -> Result<bool, AppError> {
    if !is_hidden(store).await? {
        return Ok(false);
    }
    store.enable_key_hiding()?;
    Ok(true)
}

/// Give `store` its storage key as the daemon holds it: read the store in
/// the form it is on disk ([`apply`]), then [seal](Store::seal) it, so every
/// keyspace but `bootstrap` comes out encrypted and no caller holds the key.
/// What an offline command does before it opens a keyspace.
pub async fn seal(store: &Store, storage_key: [u8; 32]) -> Result<(), AppError> {
    apply(store).await?;
    store.seal(storage_key, vta_keyspaces::UNENCRYPTED)
}

/// Move every encrypted keyspace into the hidden form, write the marker and
/// turn hiding on. Returns the rows moved (0 on every boot after the first).
///
/// `bootstrap` is never moved: it is read before the storage key exists and
/// carries only application-sealed or public rows.
pub async fn migrate(store: &Store, storage_key: [u8; 32]) -> Result<usize, AppError> {
    let mut total = 0usize;
    for name in vta_keyspaces::ALL {
        if *name == vta_keyspaces::BOOTSTRAP {
            continue;
        }
        // Bare whatever the store's state: a restore applied at this boot has
        // already sealed it, and the move reads rows in every older form.
        let bare = store.unsealed_keyspace(name)?;
        let moved = bare.migrate_to_hidden(storage_key).await?;
        if moved > 0 {
            tracing::info!(keyspace = %name, rows = moved, "store: moved rows to hidden keys");
            total += moved;
        }
    }
    // Every move durable before the marker says so, and the marker durable
    // before anything reads through a hiding handle.
    store.persist().await?;
    if !is_hidden(store).await? {
        store
            .keyspace(vta_keyspaces::BOOTSTRAP)?
            .insert_raw(FORMAT_KEY, HIDDEN_V1.to_vec())
            .await?;
        store.persist().await?;
    }
    store.enable_key_hiding()?;
    if total > 0 {
        tracing::warn!(
            rows = total,
            "store: converted this VTA's store to hidden keys — a one-time, one-way \
             conversion; a VTA older than this one cannot read it"
        );
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;

    const KEY: [u8; 32] = [0x6B; 32];
    const DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn open(dir: &std::path::Path) -> Store {
        Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS)
    }

    /// An existing encrypted store moves at boot, writes its marker, and a
    /// later open (a CLI run) reads it hidden by applying the marker; one
    /// that does not apply it finds nothing, rather than reading clear keys.
    #[tokio::test]
    async fn a_migrated_store_says_so_and_reopens_hidden() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = open(dir.path());
            assert!(!apply(&store).await.unwrap(), "no marker yet");
            store
                .keyspace(vta_keyspaces::ACL)
                .unwrap()
                .with_encryption(KEY)
                .insert(format!("acl:{DID}"), &"admin")
                .await
                .unwrap();
            assert!(migrate(&store, KEY).await.unwrap() >= 1);
            assert!(store.hides_keys());
            assert_eq!(migrate(&store, KEY).await.unwrap(), 0);
            store.persist().await.unwrap();
        }
        let store = open(dir.path());
        assert!(is_hidden(&store).await.unwrap());
        let unhidden = store
            .keyspace(vta_keyspaces::ACL)
            .unwrap()
            .with_encryption(KEY);
        assert!(
            unhidden
                .get::<String>(format!("acl:{DID}"))
                .await
                .unwrap()
                .is_none(),
            "a clear key finds nothing in a hidden store"
        );
        assert!(apply(&store).await.unwrap());
        let acl = store
            .keyspace(vta_keyspaces::ACL)
            .unwrap()
            .with_encryption(KEY);
        assert_eq!(
            acl.get::<String>(format!("acl:{DID}"))
                .await
                .unwrap()
                .as_deref(),
            Some("admin")
        );
    }

    /// `bootstrap` is never moved, and a marker this build does not know
    /// stops the VTA rather than being read as plain.
    #[tokio::test]
    async fn bootstrap_stays_bare_and_an_unknown_format_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        let bootstrap = store.keyspace(vta_keyspaces::BOOTSTRAP).unwrap();
        bootstrap
            .insert_raw("tee:did_log", b"{}".to_vec())
            .await
            .unwrap();
        migrate(&store, KEY).await.unwrap();
        assert_eq!(
            bootstrap.get_raw("tee:did_log").await.unwrap().unwrap(),
            b"{}"
        );
        bootstrap
            .insert_raw(FORMAT_KEY, b"hidden/v9".to_vec())
            .await
            .unwrap();
        assert!(is_hidden(&store).await.is_err());
    }
}
