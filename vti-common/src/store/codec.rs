//! How a local keyspace handle maps logical keys and values to disk.
//!
//! Three modes, by what the handle was given:
//!
//! - **plain** — keys and values as written;
//! - **encrypted** (`with_encryption`) — keys as written, values `VAE1`;
//! - **hiding** (`with_key_hiding`) — keys tokenised by the keyspace's
//!   declared [`KeyspaceLayout`], values `VAE2` carrying their logical key.
//!
//! A handle with a layout attached ([`Codec::with_layout`]) also checks, in
//! builds with debug assertions, that every key it writes belongs to a
//! declared family and every scan prefix ends on a segment boundary. That is
//! the census: a service's whole test suite, run with layouts attached,
//! fails on the first key family nobody declared.

#[cfg(feature = "encryption")]
use super::key_layout::KeyIndexKey;
use super::key_layout::{self, KeyspaceLayout};
use crate::error::AppError;
#[cfg(feature = "encryption")]
use std::sync::Arc;

#[derive(Clone, Default)]
pub(crate) struct Codec {
    #[cfg(feature = "encryption")]
    name: Arc<str>,
    #[cfg(feature = "encryption")]
    enc_key: Option<Arc<zeroize::Zeroizing<[u8; 32]>>>,
    layout: Option<&'static KeyspaceLayout>,
    /// Set only together with `enc_key` and `layout`: hiding is on.
    #[cfg(feature = "encryption")]
    k_idx: Option<Arc<KeyIndexKey>>,
    /// The store hides keys ([`super::Store::enable_key_hiding`]): hiding
    /// turns on when this handle is given its encryption key, under the
    /// key-index key derived from it.
    #[cfg(feature = "encryption")]
    pending_hiding: bool,
}

impl Codec {
    pub(crate) fn new(name: &str) -> Self {
        let _ = name;
        Self {
            #[cfg(feature = "encryption")]
            name: Arc::from(name),
            ..Self::default()
        }
    }

    #[cfg(feature = "encryption")]
    pub(crate) fn set_encryption(&mut self, key: [u8; 32]) {
        self.enc_key = Some(Arc::new(zeroize::Zeroizing::new(key)));
        if self.pending_hiding && self.layout.is_some() {
            self.pending_hiding = false;
            self.k_idx = Some(Arc::new(KeyIndexKey::derive(&key)));
        }
    }

    #[cfg(feature = "encryption")]
    pub(crate) fn set_pending_hiding(&mut self) {
        self.pending_hiding = true;
    }

    /// This codec with encryption only: no hiding, pending or active. The
    /// form a row had before [`super::LocalKeyspaceHandle::migrate_to_hidden`].
    #[cfg(feature = "encryption")]
    pub(crate) fn without_hiding(&self) -> Self {
        Self {
            k_idx: None,
            pending_hiding: false,
            ..self.clone()
        }
    }

    /// Tokenise a logical key with no census check: for a migration, which
    /// must move whatever rows a store already holds.
    #[cfg(feature = "encryption")]
    pub(crate) fn disk_key_unchecked(&self, key: &[u8]) -> Result<Vec<u8>, AppError> {
        self.disk_after(key)
    }

    pub(crate) fn is_encrypted(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.enc_key.is_some()
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    /// Attach the keyspace's declared layout (the census; hiding needs it).
    pub(crate) fn set_layout(&mut self, layout: &'static KeyspaceLayout) {
        debug_assert!(
            layout.validate().is_ok(),
            "malformed key layout: {:?}",
            layout.validate()
        );
        self.layout = Some(layout);
    }

    #[cfg(feature = "encryption")]
    pub(crate) fn set_key_hiding(&mut self, k_idx: Arc<KeyIndexKey>) -> Result<(), AppError> {
        if self.enc_key.is_none() || self.layout.is_none() {
            return Err(AppError::Internal(format!(
                "keyspace `{}`: key hiding needs an encryption key and a declared layout",
                self.name
            )));
        }
        self.k_idx = Some(k_idx);
        Ok(())
    }

    /// Whether keys are tokenised.
    pub(crate) fn hides_keys(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.k_idx.is_some()
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    fn census_key(&self, key: &[u8]) {
        if cfg!(debug_assertions)
            && let Some(layout) = self.layout
        {
            let declared = layout
                .family_of(key)
                .is_some_and(|f| key_layout::parses_whole(f, key));
            assert!(
                declared,
                "store key census: keyspace `{}` has no declared family for key {:?} \
                 (declare it in the keyspace's layout table)",
                layout.keyspace,
                String::from_utf8_lossy(key)
            );
        }
    }

    /// The on-disk key for a logical key.
    ///
    /// Hiding can lengthen a key (a short hidden segment becomes a
    /// [`key_layout::TOKEN_LEN`]-byte token), so the store's key limits are
    /// checked again on the key that reaches disk: a logical key within
    /// [`super::MAX_KEY_LEN`] is refused, not asserted on by the engine.
    pub(crate) fn disk_key(&self, key: &[u8]) -> Result<Vec<u8>, AppError> {
        self.census_key(key);
        #[cfg(feature = "encryption")]
        if let (Some(k_idx), Some(layout)) = (&self.k_idx, self.layout) {
            let disk = key_layout::tokenise_key(k_idx, layout, key);
            super::check_key(&disk)?;
            return Ok(disk);
        }
        Ok(key.to_vec())
    }

    /// The on-disk resume key of a scan. Unlike [`Self::disk_key`] it is not
    /// a census check: a resume key is one the store returned, or one built
    /// by a family's own key function.
    pub(crate) fn disk_after(&self, key: &[u8]) -> Result<Vec<u8>, AppError> {
        #[cfg(feature = "encryption")]
        if let (Some(k_idx), Some(layout)) = (&self.k_idx, self.layout) {
            let disk = key_layout::tokenise_key(k_idx, layout, key);
            super::check_key(&disk)?;
            return Ok(disk);
        }
        Ok(key.to_vec())
    }

    /// The on-disk prefix for a logical scan prefix.
    pub(crate) fn disk_prefix(&self, prefix: &[u8]) -> Result<Vec<u8>, AppError> {
        #[cfg(feature = "encryption")]
        if let (Some(k_idx), Some(layout)) = (&self.k_idx, self.layout) {
            return key_layout::tokenise_prefix(k_idx, layout, prefix)
                .map_err(|e| AppError::Internal(e.to_string()));
        }
        if cfg!(debug_assertions)
            && let Some(layout) = self.layout
            && let Err(e) = key_layout::check_prefix(layout, prefix)
        {
            panic!(
                "store key census: {e} (prefix {:?})",
                String::from_utf8_lossy(prefix)
            );
        }
        Ok(prefix.to_vec())
    }

    /// Encode `value` for storage at `disk_key`, whose logical key is `key`.
    pub(crate) fn seal(
        &self,
        disk_key: &[u8],
        key: &[u8],
        value: Vec<u8>,
    ) -> Result<Vec<u8>, AppError> {
        #[cfg(feature = "encryption")]
        if let Some(enc_key) = &self.enc_key {
            return if self.k_idx.is_some() {
                super::encryption::encrypt_value_v2(enc_key, &self.name, disk_key, key, &value)
            } else {
                super::encryption::encrypt_value(enc_key, &self.name, disk_key, &value)
            };
        }
        let _ = (disk_key, key);
        Ok(value)
    }

    /// Decode a stored row: its logical key and its value.
    pub(crate) fn open(
        &self,
        disk_key: &[u8],
        bytes: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), AppError> {
        #[cfg(feature = "encryption")]
        if let Some(enc_key) = &self.enc_key {
            if self.k_idx.is_some() {
                return super::encryption::decrypt_value_v2(enc_key, &self.name, disk_key, bytes);
            }
            let value =
                super::encryption::maybe_decrypt_bytes(Some(enc_key), &self.name, disk_key, bytes)?;
            return Ok((disk_key.to_vec(), value));
        }
        Ok((disk_key.to_vec(), bytes.to_vec()))
    }

    /// Decode a stored value whose logical key the caller already has.
    pub(crate) fn open_value(&self, disk_key: &[u8], bytes: &[u8]) -> Result<Vec<u8>, AppError> {
        Ok(self.open(disk_key, bytes)?.1)
    }
}
