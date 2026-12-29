//! The stored secrets of imported and internal keys, for the operations that
//! rename, revoke or purge a key and for the operator's check of them. The rules
//! are [`vta_keys::stored_secret`]'s.

use super::*;
use vta_keys::stored_secret::{self, SecretFinding};

/// Where the secrets of imported and internal keys are, and what opens them.
#[derive(Clone, Copy)]
pub struct KeySecrets<'a> {
    pub imported_ks: &'a KeyspaceHandle,
    pub internal_ks: &'a KeyspaceHandle,
    /// `None` where no seed is at hand: an imported key's secret cannot be told
    /// from another's then, and is left alone. An internal one needs none.
    pub seeds: Option<&'a dyn SeedStore>,
}

/// What became of a key's stored secret when the key was ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretFate {
    /// A derived key has none.
    NoneStored,
    Destroyed,
    /// No stored secret is this key's, under any name.
    NotFound,
    Failed(String),
}

impl SecretFate {
    /// Why the secret is not known to be destroyed, `None` where it is.
    #[must_use]
    pub fn not_destroyed(&self) -> Option<String> {
        match self {
            Self::NoneStored | Self::Destroyed => None,
            Self::NotFound => Some("no stored secret was found that is this key's".into()),
            Self::Failed(e) => Some(format!("the stored secret was not destroyed: {e}")),
        }
    }
}

pub(crate) fn no_seed() -> AppError {
    AppError::Internal(
        "no seed is at hand here to tell whose secret is stored under the key's name".into(),
    )
}

/// Whether the secret of `record` is stored, not derived.
pub(crate) fn has_stored_secret(record: &KeyRecord) -> bool {
    matches!(record.origin, KeyOrigin::Imported | KeyOrigin::Internal)
}

impl KeySecrets<'_> {
    /// The active seed, for an imported key's secret. An internal one is not
    /// wrapped under it.
    async fn seed(
        &self,
        keys_ks: &KeyspaceHandle,
        origin: &KeyOrigin,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, AppError> {
        if *origin != KeyOrigin::Imported {
            return Ok(zeroize::Zeroizing::new(Vec::new()));
        }
        let seeds = self.seeds.ok_or_else(no_seed)?;
        load_seed_bytes(keys_ks, seeds, None)
            .await
            .map_err(|e| AppError::Internal(format!("{e}")))
    }

    /// The name the secret of `record` is stored under, `None` where none is its.
    pub async fn stored_as(
        &self,
        keys_ks: &KeyspaceHandle,
        record: &KeyRecord,
    ) -> Result<Option<String>, AppError> {
        let seed = self.seed(keys_ks, &record.origin).await?;
        stored_secret::stored_as(self.imported_ks, self.internal_ks, keys_ks, &seed, record).await
    }

    async fn destroy_stored(
        &self,
        keys_ks: &KeyspaceHandle,
        record: &KeyRecord,
    ) -> Result<bool, AppError> {
        let seed = self.seed(keys_ks, &record.origin).await?;
        stored_secret::destroy(self.imported_ks, self.internal_ks, keys_ks, &seed, record).await
    }

    /// Every key and stored secret that do not match. Changes nothing.
    pub async fn check(&self, keys_ks: &KeyspaceHandle) -> Result<Vec<SecretFinding>, AppError> {
        let seed = self.seed(keys_ks, &KeyOrigin::Imported).await?;
        stored_secret::check(self.imported_ks, self.internal_ks, keys_ks, &seed).await
    }

    /// Destroy the secret of `record`, whatever name it is stored under.
    pub async fn destroy(&self, keys_ks: &KeyspaceHandle, record: &KeyRecord) -> SecretFate {
        if !has_stored_secret(record) {
            return SecretFate::NoneStored;
        }
        match self.destroy_stored(keys_ks, record).await {
            Ok(true) => SecretFate::Destroyed,
            Ok(false) => SecretFate::NotFound,
            Err(e) => SecretFate::Failed(e.to_string()),
        }
    }

    /// Log every key and stored secret that do not match, at start. Changes
    /// nothing, and a failure to read them is logged too.
    pub async fn report(&self, keys_ks: &KeyspaceHandle) {
        match self.check(keys_ks).await {
            Ok(findings) => {
                for finding in &findings {
                    let what = describe(finding);
                    if needs_repair(finding) {
                        tracing::error!(security_alert = true, "{what}");
                    } else {
                        tracing::warn!("{what}");
                    }
                }
            }
            Err(e) => tracing::error!(error = %e, "the stored key secrets could not be checked"),
        }
    }
}

/// Whether there is something for an operator to do about `finding`.
#[must_use]
pub fn needs_repair(finding: &SecretFinding) -> bool {
    !matches!(finding, SecretFinding::Unmatched { .. })
}

/// `finding` and how to repair it, for an operator.
#[must_use]
pub fn describe(finding: &SecretFinding) -> String {
    match finding {
        SecretFinding::StoredElsewhere { key_id, stored_as } => format!(
            "key `{}`: its secret is stored under another name, `{}`, which the key had before \
             it was renamed. The key does not sign, and others may have used the secret under \
             that name. Replace the key where it is in use, then revoke it (`pnm keys revoke`), \
             which destroys the secret. To use it until then, rename it back to that name \
             (`pnm keys rename`); a key that has the name now must be renamed back first",
            key_id.escape_debug(),
            stored_as.escape_debug()
        ),
        SecretFinding::Missing { key_id, other } => format!(
            "key `{}`: {}. The key does not sign. Replace it where it is in \
             use and revoke it (`pnm keys revoke`), or, if it was imported, restore a backup \
             that holds its secret",
            key_id.escape_debug(),
            if *other {
                "the secret stored under its name is another key's, and its own is not stored"
            } else {
                "its secret is not stored"
            }
        ),
        SecretFinding::OfRevoked { key_id, stored_as } => format!(
            "key `{}` is revoked, but its secret is still stored, as `{}`. Revoke the key again \
             (`pnm keys revoke`), which destroys the secret",
            key_id.escape_debug(),
            stored_as.escape_debug()
        ),
        SecretFinding::Unmatched { stored_as } => format!(
            "a secret stored as `{}` is no recorded key's, or cannot be read. No key uses it, and \
             no key can be imported under that name. There is nothing to repair",
            stored_as.escape_debug()
        ),
        _ => "a key and its stored secret do not match".into(),
    }
}
