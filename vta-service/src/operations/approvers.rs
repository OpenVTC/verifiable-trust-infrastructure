//! The DIDs an approver set names, read where no [`AppState`] is at hand.
//!
//! An approver decides tasks from its place in a set, with or without an
//! access-control entry, so [`subject_authority`](super::subject_authority)
//! counts it as a subject.
//!
//! [`AppState`]: crate::server::AppState

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use tokio::sync::{RwLock, RwLockWriteGuard};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::config::AppConfig;

/// What the running service's config says of who approves and as what this VTA
/// is known, left with its store for the operations here that are handed
/// keyspaces and no `AppState` ([`leave_with`]).
///
/// A copy, replaced as a whole and never changed, so that a check takes no
/// lock of the config: many of its callers hold that lock for reading, and a
/// second read behind a writer that waits would block both for good. Both
/// values are fixed while a service runs, which [`write_config`] keeps so.
#[derive(Clone, PartialEq)]
struct Known {
    vta_did: Option<String>,
    approver_sets: HashMap<String, Vec<String>>,
}

impl Known {
    fn of(config: &AppConfig) -> Self {
        Self {
            vta_did: config.vta_did.clone(),
            approver_sets: config.policy.approver_sets.clone(),
        }
    }
}

/// Leave what the checks need of `config`, the running service's, with the store
/// `handle` is of, and no other store, in place of what was left before. Every
/// `AppState` is built with this, at a restart in the same process too.
///
/// The published operations and their dependency structs take the keyspaces
/// they always took, so what says who approves, and as what this VTA is known,
/// is found from one of those. A store nothing was left with (the on-host
/// tools') answers `None`, and each check reads that as "not known", which
/// refuses every caller. The on-host operator is not told by it: that is said by
/// the caller's own claims (`AuthClaims::is_local_cli_principal`).
pub(crate) fn leave_with(handle: &KeyspaceHandle, config: &AppConfig) {
    handle.leave_shared(Known::of(config));
}

/// The config of the running service, held to change it. The one way this crate
/// does that; `tests/it/app_state_single_construction.rs` finds another.
///
/// What the checks know ([`Known`]) takes effect with a start and nothing else,
/// so a change of it is taken back here rather than left for some readers of the
/// config to see and the checks not.
pub(crate) struct ConfigWrite<'a> {
    config: RwLockWriteGuard<'a, AppConfig>,
    known: Known,
}

/// Lock `config` to change it.
pub(crate) async fn write_config(config: &RwLock<AppConfig>) -> ConfigWrite<'_> {
    let config = config.write().await;
    let known = Known::of(&config);
    ConfigWrite { config, known }
}

impl std::ops::Deref for ConfigWrite<'_> {
    type Target = AppConfig;
    fn deref(&self) -> &AppConfig {
        &self.config
    }
}

impl std::ops::DerefMut for ConfigWrite<'_> {
    fn deref_mut(&mut self) -> &mut AppConfig {
        &mut self.config
    }
}

impl Drop for ConfigWrite<'_> {
    fn drop(&mut self) {
        if Known::of(&self.config) != self.known {
            tracing::error!(
                "a change of the VTA's DID or of the config's approver sets was taken back: \
                 it takes effect with a restart"
            );
            self.config.vta_did = self.known.vta_did.take();
            self.config.policy.approver_sets = std::mem::take(&mut self.known.approver_sets);
        }
    }
}

/// The DID the running service over `handle`'s store is configured with: the
/// outer `None` where no service left its config.
pub(crate) fn configured_vta_did(handle: &KeyspaceHandle) -> Option<Option<String>> {
    Some(handle.shared::<Known>()?.vta_did.clone())
}

/// The approver sets: config's, under the stored approvals row.
#[derive(Clone)]
pub(crate) struct Approvers {
    known: Arc<Known>,
    policy_ks: KeyspaceHandle,
}

impl Approvers {
    /// Those of the service over `handle`'s store; `None` where they cannot be
    /// known, which is never read as "none".
    pub(crate) fn beside(handle: &KeyspaceHandle) -> Option<Self> {
        let known = handle.shared::<Known>()?;
        match handle.sibling(crate::keyspaces::POLICY) {
            Ok(policy_ks) => Some(Self { known, policy_ks }),
            Err(e) => {
                tracing::error!(error = %e, "the approver sets' keyspace did not open");
                None
            }
        }
    }

    /// The sets now: config's, with the stored row's over them, set by set.
    pub(crate) async fn sets(&self) -> Result<HashMap<String, Vec<String>>, AppError> {
        let mut sets = self.known.approver_sets.clone();
        sets.extend(
            crate::policy::approvals::load(&self.policy_ks)
                .await?
                .approver_sets,
        );
        Ok(sets)
    }

    /// Every DID a set names now.
    pub(crate) async fn named(&self) -> Result<BTreeSet<String>, AppError> {
        Ok(self.sets().await?.into_values().flatten().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{open_test_store, test_app_config};

    fn config(did: &str, approver: &str) -> AppConfig {
        let mut config = test_app_config(std::path::PathBuf::new());
        config.vta_did = Some(did.into());
        config
            .policy
            .approver_sets
            .insert("set".into(), vec![approver.into()]);
        config
    }

    async fn known(handle: &KeyspaceHandle) -> (Option<String>, Vec<String>) {
        let named = Approvers::beside(handle).unwrap().named().await.unwrap();
        let did = configured_vta_did(handle).unwrap();
        (did, named.into_iter().collect())
    }

    /// Two VTAs in one process know each their own, and each as it is now.
    #[tokio::test]
    async fn a_store_knows_its_own_service_as_it_is_now() {
        let (a, b) = (open_test_store().await, open_test_store().await);
        let (mut config_a, config_b) = (
            config("did:web:a", "did:web:x"),
            config("did:web:b", "did:web:y"),
        );
        leave_with(&a.keys_ks, &config_a);
        leave_with(&b.acl_ks, &config_b);
        let is = |did: &str, named: &[&str]| {
            (
                Some(did.to_string()),
                named.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(known(&a.acl_ks).await, is("did:web:a", &["did:web:x"]));
        assert_eq!(known(&b.keys_ks).await, is("did:web:b", &["did:web:y"]));

        // A restart with another config: known as soon as it is left.
        config_a.vta_did = Some("did:web:a2".into());
        config_a
            .policy
            .approver_sets
            .insert("more".into(), vec!["did:web:z".into()]);
        leave_with(&a.keys_ks, &config_a);
        assert_eq!(
            known(&a.acl_ks).await,
            is("did:web:a2", &["did:web:x", "did:web:z"])
        );
        assert_eq!(known(&b.keys_ks).await, is("did:web:b", &["did:web:y"]));
    }

    /// A writer of the running config changes what it may, and not what the
    /// checks know.
    #[tokio::test]
    async fn a_running_config_keeps_what_the_checks_know() {
        let lock = RwLock::new(config("did:web:a", "did:web:x"));
        {
            let mut config = write_config(&lock).await;
            config.vta_name = Some("new".into());
            config.vta_did = None;
            config.policy.approver_sets.clear();
        }
        let now = lock.read().await;
        assert_eq!(now.vta_name.as_deref(), Some("new"));
        assert!(Known::of(&now) == Known::of(&config("did:web:a", "did:web:x")));
    }

    /// A store no service left its config with refuses every caller that came
    /// over the wire, whatever its role; the operator on the host is known by
    /// its claims.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_missing_config_makes_no_caller_the_operator() {
        use crate::auth::AuthClaims;
        use crate::operations::subject_authority::{Subjects, require_authority_over_did};
        let dir = tempfile::tempdir().unwrap();
        let store =
            vti_common::store::test_fixture::open_with_keyspaces(dir.path(), crate::keyspaces::ALL)
                .unwrap();
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();
        let audit =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());
        assert!(Approvers::beside(&keys_ks).is_none());
        assert!(configured_vta_did(&keys_ks).is_none());

        let wire = crate::test_support::super_admin_claims();
        let named_as_cli = AuthClaims {
            did: "cli:local".into(),
            ..wire.clone()
        };
        for (auth, admitted) in [
            (wire, false),
            (named_as_cli, false),
            (AuthClaims::unsafe_local_cli_super_admin("local"), true),
        ] {
            let over_did = require_authority_over_did(
                Subjects::beside(&keys_ks),
                &audit,
                &auth,
                "did:web:any.example",
                "a door",
                "test",
            )
            .await;
            assert_eq!(over_did.is_ok(), admitted, "{}: {over_did:?}", auth.did);
            let record = serde_json::from_value(serde_json::json!({
                "keyId": "k", "publicKey": "z6Mk", "keyType": "ed25519", "status": "active",
                "derivationPath": "", "origin": "imported",
                "createdAt": "2026-05-12T00:00:00Z", "updatedAt": "2026-05-12T00:00:00Z",
            }))
            .unwrap();
            let beside = crate::operations::persona::StoresBeside::of(&keys_ks).unwrap();
            let over_key = crate::operations::subject_authority::require_authority_over_key(
                &acl_ks,
                beside.stores(),
                &audit,
                &auth,
                &record,
                "test",
            )
            .await;
            assert_eq!(over_key.is_ok(), admitted, "{}: {over_key:?}", auth.did);
        }
    }
}
