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

/// The active seed, which imported secrets are sealed under. Never
/// `load_seed_bytes` with no generation: that is 0, as a record without a
/// generation means, and is the active one only until the first rotation.
pub(crate) async fn imported_key_seed(
    keys_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
) -> Result<zeroize::Zeroizing<Vec<u8>>, AppError> {
    let failed = |e| AppError::Internal(format!("{e}"));
    let active = get_active_seed_id(keys_ks).await.map_err(failed)?;
    load_seed_bytes(keys_ks, seed_store, Some(active))
        .await
        .map_err(failed)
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
        imported_key_seed(keys_ks, seeds).await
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
            "key `{}`: {}. The key does not sign. If it was imported, restore a backup that holds \
             its secret. If this check also names a stored secret that cannot be read, that may be \
             this key's under an earlier name: do NOT revoke the key then, since that cannot be \
             undone. Otherwise replace it where it is in use and revoke it (`pnm keys revoke`)",
            key_id.escape_debug(),
            if *other {
                "the secret stored under its name is another key's, and no secret that can be read \
                 is stored for it"
            } else {
                "no secret that can be read is stored for it"
            }
        ),
        SecretFinding::Unreadable { key_id } => format!(
            "key `{}`: its secret is stored, but no seed generation of this VTA opens it. The key \
             does not sign. Do NOT revoke it for now: that cannot be undone, and the secret may \
             open again once the right seed is there. Compare `pnm keys seeds`, and keep the data \
             folder and every backup. If it was imported, a backup that holds its secret brings \
             it back. Replace the key and revoke it only when no backup does",
            key_id.escape_debug()
        ),
        SecretFinding::OfRevoked { key_id, stored_as } => format!(
            "key `{}` is revoked, but its secret is still stored, as `{}`. Revoke the key again \
             (`pnm keys revoke`), which destroys the secret",
            key_id.escape_debug(),
            stored_as.escape_debug()
        ),
        SecretFinding::Unmatched { stored_as } => format!(
            "a secret stored as `{}` is no recorded key's, or cannot be read. No key uses it, and \
             no key can be imported under that name. If it cannot be read, keep it: it may be a \
             renamed key's",
            stored_as.escape_debug()
        ),
        _ => "a key and its stored secret do not match".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::*;
    use super::*;
    use crate::keys::seeds;

    async fn import(h: &TestHarness, name: &str, secret: u8) {
        import_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.seed_store,
            &h.audit,
            &h.super_admin_auth(),
            ImportKeyParams {
                key_type: KeyType::Ed25519,
                private_key_bytes: vec![secret; 32],
                label: Some(name.into()),
                context_id: Some("test-ctx".into()),
            },
            "test",
        )
        .await
        .unwrap();
    }

    fn secrets(h: &TestHarness) -> KeySecrets<'_> {
        KeySecrets {
            imported_ks: &h.imported_ks,
            internal_ks: &h.internal_ks,
            seeds: Some(&*h.seed_store),
        }
    }

    /// The key `name` signs, and both releases give `secret`.
    async fn works(h: &TestHarness, name: &str, secret: u8) {
        let auth = h.super_admin_auth();
        sign_as(h, &auth, name, SigningDomain::Opaque)
            .await
            .unwrap();
        let expected = encode_private_multibase(&KeyType::Ed25519, &[secret; 32]);
        let released = export(h, &h.audit, &auth, name, ExportChannel::Local("cli"))
            .await
            .unwrap();
        assert_eq!(released.private_key_multibase, expected);
        let internal = get_key_secret_internal(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &*h.seed_store,
            &h.audit,
            crate::operations::internal_authority::InternalAuthority::new("test"),
            name,
            "test",
        )
        .await
        .unwrap();
        assert_eq!(internal.private_key_multibase, expected);
    }

    async fn rotate(h: &TestHarness, seal_again: bool) {
        let seed_store = &*h.seed_store;
        let old = seed_store.get().await.unwrap().unwrap();
        let active = get_active_seed_id(&h.keys_ks).await.unwrap();
        // As the first rotation of a VTA that was set up before records were kept.
        if seeds::get_seed_record(&h.keys_ks, active)
            .await
            .unwrap()
            .is_none()
        {
            seeds::set_active_seed_id(&h.keys_ks, active).await.unwrap();
        }
        seeds::rotate_seed(&h.keys_ks, seed_store, None)
            .await
            .unwrap();
        if seal_again {
            let new = seed_store.get().await.unwrap().unwrap();
            vta_keys::imported::reencrypt_all(&h.imported_ks, &h.keys_ks, &old, &new, &[])
                .await
                .unwrap();
        }
    }

    /// What an online rotation sealed again, what an offline one left as it was,
    /// and what was imported after either.
    #[tokio::test]
    async fn imported_keys_work_after_a_seed_rotation() {
        for seal_again in [true, false] {
            let h = TestHarness::new().await;
            import(&h, "before", 1).await;
            works(&h, "before", 1).await;
            rotate(&h, seal_again).await;
            works(&h, "before", 1).await;
            import(&h, "between", 2).await;
            rotate(&h, seal_again).await;
            import(&h, "after", 3).await;
            for (name, secret) in [("before", 1), ("between", 2), ("after", 3)] {
                works(&h, name, secret).await;
            }
            assert_eq!(secrets(&h).check(&h.keys_ks).await.unwrap(), []);
            for name in ["before", "between", "after"] {
                let record: KeyRecord =
                    h.keys_ks.get(keys::store_key(name)).await.unwrap().unwrap();
                let at = secrets(&h).stored_as(&h.keys_ks, &record).await.unwrap();
                assert_eq!(at.as_deref(), Some(name));
                let fate = secrets(&h).destroy(&h.keys_ks, &record).await;
                assert_eq!(fate, SecretFate::Destroyed);
            }
        }
    }

    /// Without a rotation, the seed is the one a record without a generation
    /// names, and use changes no stored byte.
    #[tokio::test]
    async fn without_a_rotation_imported_keys_are_read_as_before() {
        let h = TestHarness::new().await;
        import(&h, "key", 1).await;
        let row = || h.imported_ks.get_raw("secret:key");
        let before = row().await.unwrap().unwrap();
        let first = seeds::load_seed_bytes(&h.keys_ks, &*h.seed_store, None)
            .await
            .unwrap();
        let secret =
            vta_keys::imported::load_secret(&h.imported_ks, &h.keys_ks, &first, "key", "ed25519")
                .await
                .unwrap();
        assert_eq!(secret, [1; 32]);
        works(&h, "key", 1).await;
        assert_eq!(row().await.unwrap().unwrap(), before);
    }

    /// A secret no generation opens is left as it is, and nobody is told to
    /// revoke its key.
    #[tokio::test]
    async fn a_secret_no_generation_opens_is_kept() {
        let h = TestHarness::new().await;
        import(&h, "key", 1).await;
        let row = h.imported_ks.get_raw("secret:key").await.unwrap().unwrap();
        h.seed_store.set(&[0xCD; 32]).await.unwrap();
        let failed = sign_as(&h, &h.super_admin_auth(), "key", SigningDomain::Opaque)
            .await
            .unwrap_err()
            .to_string();
        assert!(failed.contains("no seed generation"), "{failed}");
        let found = secrets(&h).check(&h.keys_ks).await.unwrap();
        assert!(
            matches!(&found[..], [SecretFinding::Unreadable { key_id }] if key_id == "key"),
            "{found:?}"
        );
        assert!(needs_repair(&found[0]));
        let text = describe(&found[0]);
        assert!(text.contains("Do NOT revoke it"), "{text}");
        let record: KeyRecord = h
            .keys_ks
            .get(keys::store_key("key"))
            .await
            .unwrap()
            .unwrap();
        let fate = secrets(&h).destroy(&h.keys_ks, &record).await;
        assert_eq!(fate, SecretFate::NotFound);
        let kept = h.imported_ks.get_raw("secret:key").await.unwrap().unwrap();
        assert_eq!(kept, row);
    }

    /// A renamed key, whose secret an earlier version left under the old name:
    /// where no generation opens that, the advice is not simply to revoke the
    /// key and that there is nothing to repair.
    #[tokio::test]
    async fn an_unreadable_secret_under_an_old_name_is_kept() {
        let h = TestHarness::new().await;
        import(&h, "old", 1).await;
        let mut record: KeyRecord = h
            .keys_ks
            .get(keys::store_key("old"))
            .await
            .unwrap()
            .unwrap();
        h.keys_ks.remove(keys::store_key("old")).await.unwrap();
        record.key_id = "new".into();
        h.keys_ks
            .insert(keys::store_key("new"), &record)
            .await
            .unwrap();
        h.seed_store.set(&[0xCD; 32]).await.unwrap();
        let found = secrets(&h).check(&h.keys_ks).await.unwrap();
        let texts: Vec<String> = found.iter().map(describe).collect();
        assert_eq!(texts.len(), 2, "{texts:?}");
        for (named, says) in [
            ("key `new`", "do NOT revoke the key then"),
            ("stored as `old`", "If it cannot be read, keep it"),
        ] {
            let text = texts.iter().find(|t| t.contains(named)).unwrap();
            assert!(text.contains(says), "{text}");
            assert!(!text.contains("nothing to repair"), "{text}");
        }
    }
}
