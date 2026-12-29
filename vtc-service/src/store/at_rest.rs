//! Encryption at rest for every VTC keyspace that holds anything worth
//! keeping off the disk (SEC-4254).
//!
//! # Policy: encrypted unless listed
//!
//! Every keyspace the daemon opens is encrypted under the storage key — the
//! HKDF-SHA256 derivation of the key bundle in the secret store
//! (`server::derive_storage_key`) — **unless** it is named in [`PLAINTEXT`]
//! with the reason it cannot be. A keyspace added later is therefore
//! encrypted by default; leaving one in the clear takes an entry here and a
//! reason a reviewer can argue with.
//!
//! Values are encrypted (AES-256-GCM, bound to their `(keyspace, key)`
//! location, the store's `VAE1` format); keys stay in the clear, so prefix
//! scans, ordering and every key-shaped index keep working unchanged.
//!
//! # Migration
//!
//! A store written before a keyspace was encrypted holds plaintext rows, and an
//! encrypted handle refuses those by design (the store has no lenient read
//! path, which would be a downgrade hole). So whoever first opens the store
//! with the key converts them, before building a single encrypted handle:
//! [`AtRestStore::open`] runs [`encrypt_keyspace`] over every encrypted
//! keyspace.
//!
//! - **Idempotent and crash-safe.** Rows already in the `VAE1` format are
//!   skipped, so an interrupted run leaves a mix that the next run completes,
//!   and a store that has been converted costs one read-only scan per boot.
//! - **Bounded memory.** The scan is paged ([`MIGRATION_PAGE`] rows at a
//!   time), so a large keyspace (the audit log, room records) is never read
//!   into memory whole, as `KeyspaceHandle::migrate_to_encrypted` would.
//! - **Fail closed.** Any failure aborts the open — and with it the boot or
//!   the offline command — rather than serving a half-encrypted keyspace. A
//!   keyspace whose first encrypted row does not open under the key (the
//!   secret store now holds a different bundle) fails the same way, at boot,
//!   instead of as scattered read errors later.
//!
//! # Pre-setup
//!
//! A VTC with no `vtc_did` has no key bundle and so no storage key: it boots
//! (and its offline commands run) on bare handles, and the first open after
//! setup converts whatever was written meanwhile.

use vti_common::error::AppError;
use vti_common::store::{KeyspaceHandle, ScanOpts, Store};

use super::keyspaces;

/// Keyspaces kept in the clear, each with the reason it cannot be encrypted.
///
/// Everything else the daemon opens is encrypted under the storage key.
pub const PLAINTEXT: &[(&str, &str)] = &[(
    keyspaces::CONFIG,
    "read before the storage key exists, and must be: the interrupted-import \
     sentinel in it is checked first thing at boot, so a half-restored store is \
     refused before anything (the at-rest migration included) rewrites a row; \
     the runtime overlay in it is folded onto the configuration before the \
     secret store is opened; and `vtc admin discard-interrupted-import`, the \
     recovery for that sentinel, reads it without the secret store. It holds \
     operator settings only (listen address, log level, public URL, ACL \
     approval thresholds, the trusted-witness DIDs, where DIDs are hosted): no \
     key material, tokens or member data",
)];

/// Keyspaces the daemon opens that are not in [`keyspaces::ALL`] (they have no
/// `AppState` field of their own), and so must be named here to be migrated.
const ALSO_OPENED: &[&str] = &[keyspaces::HOOKS_QUEUE, keyspaces::HOOKS_CURSOR];

/// Rows read per page by the migration scan.
pub const MIGRATION_PAGE: usize = 512;

/// The magic the store's v1 encrypted value format begins with
/// (`vti_common::store::encryption`). Duplicated because the store keeps its
/// format check crate-private; `the_v1_magic_matches_the_store` pins the two
/// together, so a format change fails a test rather than a migration.
const V1_MAGIC: &[u8; 4] = b"VAE1";

/// Whether `name` is encrypted at rest.
pub fn is_encrypted_at_rest(name: &str) -> bool {
    !PLAINTEXT.iter().any(|(plain, _)| *plain == name)
}

/// Every keyspace the daemon opens that is encrypted at rest.
pub fn encrypted_keyspaces() -> impl Iterator<Item = &'static str> {
    keyspaces::ALL
        .iter()
        .chain(ALSO_OPENED)
        .copied()
        .filter(|name| is_encrypted_at_rest(name))
}

/// Something keyspace handles can be opened from: the bare [`Store`], or an
/// [`AtRestStore`] that hands out encrypted handles.
///
/// Functions that only open keyspaces take `&impl OpenKeyspace`, so the daemon
/// and the offline commands pass an [`AtRestStore`] while fixtures that build
/// a bare store keep passing it.
pub trait OpenKeyspace {
    /// The handle for keyspace `name`.
    fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError>;
}

impl OpenKeyspace for Store {
    fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError> {
        Store::keyspace(self, name)
    }
}

impl OpenKeyspace for AtRestStore {
    fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError> {
        AtRestStore::keyspace(self, name)
    }
}

/// How many legacy plaintext rows an open converted, per keyspace.
#[derive(Debug, Default)]
pub struct Migrated(pub Vec<(&'static str, usize)>);

impl Migrated {
    /// Rows converted in all.
    pub fn total(&self) -> usize {
        self.0.iter().map(|(_, n)| n).sum()
    }
}

impl std::fmt::Display for Migrated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut first = true;
        for (name, n) in &self.0 {
            if !first {
                f.write_str(", ")?;
            }
            write!(f, "{name}={n}")?;
            first = false;
        }
        Ok(())
    }
}

/// The store, opened so every keyspace not in [`PLAINTEXT`] is encrypted
/// under the storage key.
#[derive(Clone)]
pub struct AtRestStore {
    store: Store,
    key: Option<[u8; 32]>,
}

impl AtRestStore {
    /// Open `store` under `key`, first converting every legacy plaintext row
    /// in every encrypted keyspace (see the module docs). `None` — pre-setup,
    /// no key bundle yet — hands out bare handles and converts nothing.
    ///
    /// Fails, converting what it could, if any keyspace cannot be migrated or
    /// does not open under `key`; the caller must not serve the store then.
    pub async fn open(store: Store, key: Option<[u8; 32]>) -> Result<(Self, Migrated), AppError> {
        let mut migrated = Migrated::default();
        if let Some(key) = key {
            for name in encrypted_keyspaces() {
                let bare = store.keyspace(name)?;
                let (_, n) = encrypt_keyspace(name, bare, key).await?;
                if n > 0 {
                    migrated.0.push((name, n));
                }
            }
            if migrated.total() > 0 {
                // One write barrier for the whole conversion. Not needed for
                // correctness — an unflushed conversion is redone next time —
                // but it keeps the next boot to a read-only scan.
                store.persist().await?;
            }
        }
        Ok((Self { store, key }, migrated))
    }

    /// Open `store` for an offline command: under the storage key derived from
    /// the VTC's key bundle in `secret_store` when this VTC is set up, bare
    /// when it is not. Converts legacy rows exactly as the daemon's boot does,
    /// so an offline command run before the first boot of an upgraded binary
    /// reads and writes the same encrypted rows the daemon will.
    pub async fn offline(
        store: Store,
        config: &crate::config::AppConfig,
        secret_store: &dyn crate::keys::seed_store::SecretStore,
    ) -> Result<Self, AppError> {
        let key = match config.vtc_did.as_deref() {
            Some(vtc_did) => Some(crate::server::storage_key_from(vtc_did, secret_store).await?),
            None => None,
        };
        Ok(Self::open(store, key).await?.0)
    }

    /// [`Self::offline`] with the secret store `config` names.
    pub async fn offline_from_config(
        store: Store,
        config: &crate::config::AppConfig,
    ) -> Result<Self, AppError> {
        if config.vtc_did.is_none() {
            return Ok(Self::open(store, None).await?.0);
        }
        let secret_store = crate::keys::seed_store::create_secret_store(config)?;
        Self::offline(store, config, &*secret_store).await
    }

    /// A bare view of `store`: every handle unencrypted. For fixtures only.
    pub fn bare(store: Store) -> Self {
        Self { store, key: None }
    }

    /// The handle for keyspace `name`: encrypted under the storage key unless
    /// the keyspace is in [`PLAINTEXT`] or there is no key yet.
    pub fn keyspace(&self, name: &str) -> Result<KeyspaceHandle, AppError> {
        let ks = self.store.keyspace(name)?;
        Ok(match self.key {
            Some(key) if is_encrypted_at_rest(name) => ks.with_encryption(key),
            _ => ks,
        })
    }

    /// Whether handles from this store are encrypted (a storage key exists).
    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    /// The storage key, for the few consumers that derive their own handles
    /// from it (`rooms::storage_credentials`).
    pub(crate) fn storage_key(&self) -> Option<[u8; 32]> {
        self.key
    }

    /// The underlying store, for store-wide operations (persist, shutdown).
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Durably flush the store.
    pub async fn persist(&self) -> Result<(), AppError> {
        self.store.persist().await
    }
}

/// Convert keyspace `name`'s legacy plaintext rows to the encrypted format in
/// place, then return its encrypted handle and how many rows were converted.
///
/// `bare` must be an unencrypted handle: it reads the raw on-disk bytes, and an
/// encrypted handle refuses a plaintext row. Paged, idempotent and crash-safe
/// (rows already encrypted are skipped and keys never change, so rewriting a
/// row behind the scan's cursor cannot disturb it). The first already-encrypted
/// row is opened under `key` as a canary, so a store encrypted under another
/// key fails here rather than on some later read.
pub async fn encrypt_keyspace(
    name: &str,
    bare: KeyspaceHandle,
    key: [u8; 32],
) -> Result<(KeyspaceHandle, usize), AppError> {
    if bare.is_encrypted() {
        return Err(AppError::Internal(format!(
            "at-rest migration of keyspace '{name}' needs a bare handle"
        )));
    }
    let encrypted = bare.clone().with_encryption(key);
    let mut pager = bare.scan_pager(ScanOpts::new(Vec::<u8>::new(), MIGRATION_PAGE));
    let mut migrated = 0usize;
    let mut canary_checked = false;
    loop {
        let page = pager.next_page().await?;
        if page.is_empty() {
            break;
        }
        for (k, v) in page {
            if v.starts_with(V1_MAGIC) {
                if !canary_checked {
                    encrypted.get_raw(k).await.map_err(|e| {
                        AppError::Internal(format!(
                            "keyspace '{name}' is encrypted under a different storage key than \
                             the one derived from the key bundle in the secret store ({e}); \
                             refusing to open it. Point [secrets] at the bundle this store was \
                             written under"
                        ))
                    })?;
                    canary_checked = true;
                }
                continue;
            }
            // `insert_raw` on the encrypted handle encrypts the value bound to
            // its (keyspace, key) location; the key itself is unchanged.
            encrypted.insert_raw(k, v).await.map_err(|e| {
                AppError::Internal(format!(
                    "at-rest migration of keyspace '{name}' failed: {e}"
                ))
            })?;
            migrated += 1;
        }
    }
    Ok((encrypted, migrated))
}

#[cfg(test)]
mod tests {
    //! SEC-4254: every sensitive VTC keyspace is encrypted at rest, a store
    //! written by an older binary is converted once, nothing stays readable on
    //! disk, and the key survives a restart.
    use super::*;
    use vti_common::config::StoreConfig;

    const ROOT: [u8; 32] = [7u8; 32];
    /// Distinctive enough to find in the raw bytes on disk.
    const SECRET: &str = "did:example:alice-PERSONAL-DATA-0123456789";

    fn open(dir: &std::path::Path) -> Store {
        Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .unwrap()
    }

    fn key() -> [u8; 32] {
        crate::server::derive_storage_key(&ROOT).expect("derive")
    }

    /// What an older binary wrote: one plaintext JSON row per keyspace.
    async fn write_legacy_rows(store: &Store, names: &[&str]) {
        for name in names {
            let ks = store.keyspace(name).unwrap();
            ks.insert(format!("row:{name}"), &serde_json::json!({ "who": SECRET }))
                .await
                .unwrap();
        }
    }

    /// No row of `name` is readable on disk: every value is `VAE1` and the
    /// secret appears nowhere in the raw bytes.
    async fn assert_ciphertext_on_disk(store: &Store, name: &str) {
        let rows = store
            .keyspace(name)
            .unwrap()
            .prefix_iter_raw(Vec::<u8>::new())
            .await
            .unwrap();
        assert!(!rows.is_empty(), "{name}: the test wrote rows");
        for (k, v) in rows {
            assert!(
                v.starts_with(V1_MAGIC),
                "{name}: row {:?} is not encrypted at rest",
                String::from_utf8_lossy(&k)
            );
            assert!(
                !v.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
                "{name}: personal data readable on disk"
            );
        }
    }

    #[test]
    fn every_plaintext_keyspace_exists_and_has_a_reason() {
        for (name, reason) in PLAINTEXT {
            assert!(
                keyspaces::ALL.contains(name) || ALSO_OPENED.contains(name),
                "{name} is listed plaintext but is not a keyspace the daemon opens"
            );
            assert!(
                reason.len() > 40,
                "{name} needs a real reason to stay plain"
            );
        }
    }

    #[test]
    fn the_sensitive_keyspaces_are_encrypted() {
        for name in [
            keyspaces::SESSIONS,
            keyspaces::ACL,
            keyspaces::MEMBERS,
            keyspaces::JOIN_REQUESTS,
            keyspaces::RELATIONSHIPS,
            keyspaces::RELATIONSHIPS_BY_DID,
            keyspaces::TSP_RELATIONSHIPS,
            keyspaces::ROOMS,
            keyspaces::ROOM_WATCHES,
            keyspaces::COMMUNITY_ROOMS,
            keyspaces::DIRECTORY,
            keyspaces::ELECTIONS,
            keyspaces::AUDIT,
            keyspaces::AUDIT_KEY,
            keyspaces::INVITATIONS,
            keyspaces::CONSOLE_KEYS,
            keyspaces::STEP_UP_APPROVERS,
            keyspaces::MEMBER_SESSIONS,
            keyspaces::MEMBER_PASSKEYS,
            keyspaces::INSTALL,
            keyspaces::PASSKEY,
            keyspaces::OUTBOX,
            keyspaces::HOOKS_QUEUE,
        ] {
            assert!(is_encrypted_at_rest(name), "{name} must be encrypted");
            assert!(
                encrypted_keyspaces().any(|n| n == name),
                "{name} must be migrated at open"
            );
        }
        assert!(!is_encrypted_at_rest(keyspaces::CONFIG));
        assert!(!encrypted_keyspaces().any(|n| n == keyspaces::CONFIG));
    }

    /// The duplicated magic is the store's: a row written through an encrypted
    /// handle starts with it on disk.
    #[tokio::test]
    async fn the_v1_magic_matches_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        let ks = store.keyspace(keyspaces::MEMBERS).unwrap();
        ks.clone()
            .with_encryption(key())
            .insert_raw("k", b"v".to_vec())
            .await
            .unwrap();
        let raw = ks.get_raw("k").await.unwrap().unwrap();
        assert!(raw.starts_with(V1_MAGIC));
    }

    /// Every encrypted keyspace: plaintext rows from an older binary are
    /// converted, read back through the store's handles, and are ciphertext on
    /// disk; the second open converts nothing.
    #[tokio::test]
    async fn a_plaintext_store_is_converted_once_for_every_encrypted_keyspace() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        let names: Vec<&str> = encrypted_keyspaces().collect();
        write_legacy_rows(&store, &names).await;
        // CONFIG is written too, and must stay as written.
        write_legacy_rows(&store, &[keyspaces::CONFIG]).await;

        let (at_rest, migrated) = AtRestStore::open(store.clone(), Some(key())).await.unwrap();
        assert_eq!(
            migrated.total(),
            names.len(),
            "one row per keyspace: {migrated}"
        );
        for name in &names {
            assert_ciphertext_on_disk(&store, name).await;
            let ks = at_rest.keyspace(name).unwrap();
            assert!(ks.is_encrypted(), "{name}");
            let got: serde_json::Value = ks.get(format!("row:{name}")).await.unwrap().unwrap();
            assert_eq!(got["who"], SECRET, "{name}: data survives the conversion");
        }
        let config = at_rest.keyspace(keyspaces::CONFIG).unwrap();
        assert!(!config.is_encrypted());
        let raw = config.get_raw("row:config").await.unwrap().unwrap();
        assert!(raw.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));

        let (_, again) = AtRestStore::open(store.clone(), Some(key())).await.unwrap();
        assert_eq!(again.total(), 0, "idempotent: {again}");
    }

    /// A conversion interrupted part-way (some rows encrypted, some not) is
    /// completed by the next open.
    #[tokio::test]
    async fn an_interrupted_conversion_is_completed() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        let members = store.keyspace(keyspaces::MEMBERS).unwrap();
        // More than a page, so the scan crosses page boundaries while it rewrites.
        let n = MIGRATION_PAGE * 2 + 7;
        for i in 0..n {
            members
                .insert(
                    format!("member:{i:05}"),
                    &serde_json::json!({ "who": SECRET }),
                )
                .await
                .unwrap();
        }
        // "Crash" after converting the first 100.
        let enc = members.clone().with_encryption(key());
        for i in 0..100 {
            let k = format!("member:{i:05}");
            let v = members.get_raw(k.clone()).await.unwrap().unwrap();
            enc.insert_raw(k, v).await.unwrap();
        }
        let (at_rest, migrated) = AtRestStore::open(store.clone(), Some(key())).await.unwrap();
        let converted = migrated
            .0
            .iter()
            .find(|(name, _)| *name == keyspaces::MEMBERS)
            .map(|(_, n)| *n);
        assert_eq!(converted, Some(n - 100));
        assert_ciphertext_on_disk(&store, keyspaces::MEMBERS).await;
        let rows = at_rest
            .keyspace(keyspaces::MEMBERS)
            .unwrap()
            .prefix_iter_raw("member:")
            .await
            .unwrap();
        assert_eq!(rows.len(), n, "a prefix scan still sees every row");
    }

    /// The key is re-derived from the same bundle at every start, so a
    /// restarted process reads what the last one wrote.
    #[tokio::test]
    async fn the_key_is_rederived_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let (at_rest, _) = AtRestStore::open(open(dir.path()), Some(key()))
                .await
                .unwrap();
            at_rest
                .keyspace(keyspaces::ACL)
                .unwrap()
                .insert(
                    "acl:did:example:alice",
                    &serde_json::json!({ "who": SECRET }),
                )
                .await
                .unwrap();
            at_rest.persist().await.unwrap();
        }
        let store = open(dir.path());
        let rederived = crate::server::derive_storage_key(&ROOT).expect("derive");
        let (at_rest, migrated) = AtRestStore::open(store.clone(), Some(rederived))
            .await
            .unwrap();
        assert_eq!(migrated.total(), 0);
        let got: serde_json::Value = at_rest
            .keyspace(keyspaces::ACL)
            .unwrap()
            .get("acl:did:example:alice")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got["who"], SECRET);
        assert_ciphertext_on_disk(&store, keyspaces::ACL).await;
    }

    /// A store encrypted under one key does not open under another: the open
    /// fails (the boot aborts) instead of handing out handles that error later.
    #[tokio::test]
    async fn a_store_under_another_key_fails_the_open() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        write_legacy_rows(&store, &[keyspaces::MEMBERS]).await;
        AtRestStore::open(store.clone(), Some(key())).await.unwrap();

        let other = crate::server::derive_storage_key(&[8u8; 32]).expect("derive");
        let err = AtRestStore::open(store.clone(), Some(other))
            .await
            .err()
            .expect("a different key must not open the store");
        assert!(err.to_string().contains("different storage key"), "{err}");
    }

    /// Pre-setup there is no key: handles are bare and nothing is converted.
    #[tokio::test]
    async fn without_a_key_handles_are_bare() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(dir.path());
        write_legacy_rows(&store, &[keyspaces::MEMBERS]).await;
        let (at_rest, migrated) = AtRestStore::open(store, None).await.unwrap();
        assert_eq!(migrated.total(), 0);
        assert!(!at_rest.keyspace(keyspaces::MEMBERS).unwrap().is_encrypted());
    }
}
