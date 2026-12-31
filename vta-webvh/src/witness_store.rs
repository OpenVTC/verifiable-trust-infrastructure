//! The did:webvh witness services this VTA may use, and the proofs they gave for
//! its DIDs' logs, in the `webvh` keyspace.
//!
//! A log names a witness only by its `did:key`, which has no address, so the list
//! says which service holds that key. The proofs are kept beside the log, as the
//! text of its `did-witness.json`. This module stores what it is given: the list is
//! guarded, and each proof checked, by `vta_service::operations::did_webvh::witnesses`.

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

const SERVICE_PREFIX: &str = "witness:";

fn service_key(name: &str) -> String {
    format!("{SERVICE_PREFIX}{name}")
}

fn proofs_key(did: &str) -> String {
    format!("witness-proofs:{did}")
}

/// A witness service this VTA may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[non_exhaustive]
pub struct WitnessService {
    /// What people choose it by; unique in the list.
    pub name: String,
    /// The DID the service is reached and authenticated by.
    pub service_did: String,
    /// The witness as a log names it: the `did:key` of the key it signs with.
    /// Unique in the list.
    pub witness_did: String,
    /// When it was added, in Unix seconds.
    pub added_at: u64,
}

impl WitnessService {
    pub fn new(name: String, service_did: String, witness_did: String, added_at: u64) -> Self {
        Self {
            name,
            service_did,
            witness_did,
            added_at,
        }
    }
}

pub async fn get_service(
    ks: &KeyspaceHandle,
    name: &str,
) -> Result<Option<WitnessService>, AppError> {
    ks.get(service_key(name)).await
}

pub async fn store_service(ks: &KeyspaceHandle, service: &WitnessService) -> Result<(), AppError> {
    ks.insert(service_key(&service.name), service).await
}

pub async fn delete_service(ks: &KeyspaceHandle, name: &str) -> Result<(), AppError> {
    ks.remove(service_key(name)).await
}

/// Every witness service, by name. A row that cannot be read is an error, not
/// skipped: a DID may need that witness.
pub async fn list_services(ks: &KeyspaceHandle) -> Result<Vec<WitnessService>, AppError> {
    let mut services = Vec::new();
    for (_key, value) in ks.prefix_iter_raw(SERVICE_PREFIX).await? {
        services.push(serde_json::from_slice::<WitnessService>(&value)?);
    }
    services.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(services)
}

/// The witness proofs kept for `did`'s log, as the text of its
/// `did-witness.json`. `None` when no witness has given one.
pub async fn get_proofs(ks: &KeyspaceHandle, did: &str) -> Result<Option<String>, AppError> {
    ks.get_raw(proofs_key(did))
        .await?
        .map(|raw| {
            String::from_utf8(raw).map_err(|_| {
                AppError::Internal(format!("the stored witness proofs of {did} are not UTF-8"))
            })
        })
        .transpose()
}

/// Replace the witness proofs kept for `did`'s log.
pub async fn store_proofs(ks: &KeyspaceHandle, did: &str, proofs: &str) -> Result<(), AppError> {
    ks.insert_raw(proofs_key(did), proofs.as_bytes().to_vec())
        .await
}

pub(crate) async fn delete_proofs(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    ks.remove(proofs_key(did)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    fn setup() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::WEBVH).unwrap();
        (dir, ks)
    }

    #[tokio::test]
    async fn the_list_and_the_proofs_do_not_mix() {
        let (_dir, ks) = setup();
        let service = |name: &str| {
            WitnessService::new(
                name.into(),
                "did:web:w.example".into(),
                format!("did:key:{name}"),
                1,
            )
        };
        store_service(&ks, &service("b")).await.unwrap();
        store_service(&ks, &service("a")).await.unwrap();
        store_proofs(&ks, "did:webvh:QmS:host.example", "[]")
            .await
            .unwrap();

        assert_eq!(
            list_services(&ks).await.unwrap(),
            [service("a"), service("b")]
        );
        delete_service(&ks, "a").await.unwrap();
        assert_eq!(get_service(&ks, "a").await.unwrap(), None);
        assert_eq!(get_service(&ks, "b").await.unwrap(), Some(service("b")));
    }

    /// The proofs of a DID go with it, and only its own.
    #[tokio::test]
    async fn deleting_a_did_deletes_its_proofs() {
        let (_dir, ks) = setup();
        let (did, other) = ("did:webvh:QmS:host.example", "did:webvh:QmT:host.example");
        for did in [did, other] {
            store_proofs(&ks, did, "[]").await.unwrap();
        }
        crate::webvh_store::delete_did(&ks, did).await.unwrap();
        assert_eq!(get_proofs(&ks, did).await.unwrap(), None);
        assert_eq!(get_proofs(&ks, other).await.unwrap().as_deref(), Some("[]"));
    }
}
