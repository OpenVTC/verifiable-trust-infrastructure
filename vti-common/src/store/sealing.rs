//! The storage key a store seals its keyspaces under, held by the store alone
//! (post-quantum-vta design note §5.8.2).
//!
//! Given once at boot ([`super::Store::seal`]), it is applied by
//! [`super::Store::keyspace`] to every keyspace not declared bare, so a handle
//! comes out encrypted without its caller ever holding the key. Shared by
//! every clone of the store.

use std::sync::{Arc, OnceLock};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::AppError;

/// What a key derived from the storage key is for. Closed: each purpose has
/// its own derivation, domain-separated from the key's encryption use and from
/// every other purpose, and nothing outside the store derives from the key
/// itself (post-quantum-vta §5.8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// The MAC key of the TEE integrity manifest
    /// ([`crate::integrity::derive_mac_key`]).
    IntegrityManifest,
    /// The key a VTA's persona correlation index is blinded under:
    /// `SHA-256("vta-persona/correlation-index/v1" ‖ storage key)`, over an
    /// all-zero key on a store that is not sealed.
    PersonaCorrelation,
}

impl KeyPurpose {
    fn derive(self, storage_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        match self {
            Self::IntegrityManifest => {
                Zeroizing::new(crate::integrity::derive_mac_key(storage_key))
            }
            Self::PersonaCorrelation => {
                use sha2::{Digest, Sha256};
                let mut h = Sha256::new();
                h.update(b"vta-persona/correlation-index/v1");
                h.update(storage_key);
                Zeroizing::new(h.finalize().into())
            }
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct Sealing(Arc<OnceLock<Sealed>>);

struct Sealed {
    key: Zeroizing<[u8; 32]>,
    /// Keyspaces left unencrypted by design (the `bootstrap` keyspace, which
    /// holds what is needed to derive the key).
    bare: &'static [&'static str],
}

impl Sealing {
    /// Set the key once. Sealing again with the same key and bare list is a
    /// no-op; with anything else it is refused — a store's key does not
    /// change under live handles.
    pub(crate) fn seal(
        &self,
        key: [u8; 32],
        bare: &'static [&'static str],
    ) -> Result<(), AppError> {
        let mut fresh = Some(Sealed {
            key: Zeroizing::new(key),
            bare,
        });
        let held = self.0.get_or_init(|| fresh.take().expect("taken once"));
        if fresh.is_none() {
            return Ok(());
        }
        if bool::from(held.key.ct_eq(&key)) && held.bare == bare {
            Ok(())
        } else {
            Err(AppError::Internal(
                "the store is already sealed under a different storage key".into(),
            ))
        }
    }

    /// The key to open `name` under, or `None` when the store is not sealed
    /// or `name` is bare.
    pub(crate) fn key_for(&self, name: &str) -> Option<[u8; 32]> {
        let sealed = self.0.get()?;
        (!sealed.bare.contains(&name)).then(|| *sealed.key)
    }

    /// The key for `purpose`, derived from the storage key; `None` when the
    /// store is not sealed.
    pub(crate) fn derive(&self, purpose: KeyPurpose) -> Option<Zeroizing<[u8; 32]>> {
        self.0.get().map(|sealed| purpose.derive(&sealed.key))
    }

    pub(crate) fn is_sealed(&self) -> bool {
        self.0.get().is_some()
    }
}
