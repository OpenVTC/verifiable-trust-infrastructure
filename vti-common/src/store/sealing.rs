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

    pub(crate) fn is_sealed(&self) -> bool {
        self.0.get().is_some()
    }
}
