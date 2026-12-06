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
//! This is the engine's first slice: the custody doors, and the imported-key
//! unwrap that signing and export use, go through it, and `AppState` carries
//! it as `key_engine`. Boot, setup, rotation, backup, DID minting and the
//! offline CLIs still read the seed through the `SeedStore` directly (each
//! site pinned by `vta-service`'s `key_custody_census`); moving them behind
//! engine operations is the rest of §5.8.1.

use std::sync::Arc;

use zeroize::Zeroizing;

use crate::seed_store::SeedStore;
use crate::seeds::load_seed_bytes;
use vti_common::store::KeyspaceHandle;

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

impl KeyEngine {
    /// The engine over `seeds`, the node's seed store.
    pub fn new(seeds: Arc<dyn SeedStore>) -> Self {
        Self { seeds }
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

    /// An imported key's secret, decrypted under the active seed's KEK.
    ///
    /// Returns that one key's secret, never the seed. Which imported key a
    /// caller may have is the operation's question (its ACL or internal
    /// authority over the record), asked before this; the engine only unwraps.
    pub async fn imported_secret(
        &self,
        imported_ks: &KeyspaceHandle,
        keys_ks: &KeyspaceHandle,
        key_id: &str,
        key_type: &str,
    ) -> Result<Zeroizing<Vec<u8>>, vti_common::error::AppError> {
        let seed = self
            .load_seed(keys_ks, None)
            .await
            .map_err(|e| vti_common::error::AppError::Internal(format!("{e}")))?;
        crate::imported::load_secret(imported_ks, keys_ks, &seed, key_id, key_type)
            .await
            .map(Zeroizing::new)
    }
}
