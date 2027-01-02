//! The messaging key a refresh replaced, kept while senders may still use it.
//!
//! During a planned rotation of a key-role identity's `messaging` key its
//! document lists the predecessor first until it is retired (VTI-KEY-122), and a
//! sender takes the first one. So the VTC goes on decrypting with it, and does
//! nothing else with it, while the document lists it and does not mark it
//! revoked. It is never the key the VTC names as its own. The document is read
//! at the start, when a new log of it is installed here, and every minute
//! ([`recheck`]), so a key that is retired or revoked leaves a running VTC too.
//!
//! The keys are one row in the `community` keyspace, encrypted at rest, rather
//! than a field of the key bundle: a version that does not know them still
//! reads its bundle.

use affinidi_secrets_resolver::{SecretsResolver as _, secrets::Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{error, info, warn};
use vta_sdk::secret_string::SecretString;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::server::AppState;

use super::bundle::VtcKeyBundle;
use super::refresh::publishes;

const ROW: &str = "retiring_messaging_keys";

/// One key, as the bundle that held it named and encoded it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct RetiringKey {
    key_id: String,
    public_key_multibase: String,
    private_key_multibase: SecretString,
}

async fn read(community: &KeyspaceHandle) -> Result<Vec<RetiringKey>, AppError> {
    Ok(community.get(ROW).await?.unwrap_or_default())
}

/// The ids of the kept keys.
pub(crate) async fn ids(community: &KeyspaceHandle) -> Result<Vec<String>, AppError> {
    let keys = read(community).await?;
    Ok(keys.into_iter().map(|k| k.key_id).collect())
}

/// Keep the messaging key of `bundle`, which a successor is about to replace.
pub(crate) async fn keep(
    community: &KeyspaceHandle,
    bundle: &VtcKeyBundle,
) -> Result<(), AppError> {
    let mut keys = read(community).await?;
    keys.retain(|k| k.key_id != bundle.x25519_key_id);
    keys.push(RetiringKey {
        key_id: bundle.x25519_key_id.clone(),
        public_key_multibase: bundle.x25519_public_multibase.clone(),
        private_key_multibase: SecretString::new(bundle.x25519_private_multibase.clone()),
    });
    community.insert(ROW, &keys).await
}

/// How often [`recheck`] runs. The document it reads is at most the DID cache's
/// lifetime older.
pub(crate) const RECHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Read the VTC's own document, and stop using every kept key it no longer lists
/// or marks revoked: from the store, from the running messaging, for good. While
/// the document cannot be read nothing changes, since that says nothing about a
/// key.
pub(crate) async fn recheck(state: &AppState) {
    let kept = match read(&state.community_ks).await {
        Ok(kept) if kept.is_empty() => return,
        Ok(kept) => kept,
        Err(e) => return error!(error = %e, "the replaced messaging key cannot be read"),
    };
    let config = state.config.read().await.clone();
    let (Some(did), Some(resolver)) = (config.vtc_did.as_deref(), state.did_resolver.as_ref())
    else {
        return;
    };
    let document = match super::own_document::read(&config, resolver, did).await {
        Ok(document) => document,
        Err(e) => {
            return warn!(
                error = %e,
                "could not check that this VTC's document still lists a replaced messaging key"
            );
        }
    };
    let (_, gone) = split(kept, did, &document);
    // Out of use first: a store that cannot be written does not keep it in use.
    for key in &gone {
        if let Some(secrets) = &state.secrets_resolver {
            secrets.remove_secret(&key.key_id).await;
        }
        if let Some(messaging) = state.didcomm.get() {
            messaging.forget_key(&key.key_id).await;
        }
        info!(
            key = %key.key_id,
            "this VTC no longer uses the replaced messaging key: its document does not list it"
        );
    }
    if let Err(e) = usable(&state.community_ks, did, &document).await {
        error!(error = %e, "the replaced messaging key could not be deleted; trying again");
    }
}

/// The keys `document` lists and does not mark revoked, and the others.
fn split(
    kept: Vec<RetiringKey>,
    did: &str,
    document: &Value,
) -> (Vec<RetiringKey>, Vec<RetiringKey>) {
    kept.into_iter()
        .partition(|k| publishes(document, did, &k.key_id, &k.public_key_multibase))
}

/// The kept keys that `document`, the VTC's own as just read and verified, still
/// lists and does not mark revoked. The others are deleted.
pub(crate) async fn usable(
    community: &KeyspaceHandle,
    did: &str,
    document: &Value,
) -> Result<Vec<Secret>, AppError> {
    let (listed, gone) = split(read(community).await?, did, document);
    if listed.is_empty() && !gone.is_empty() {
        community.remove(ROW).await?;
    } else if !gone.is_empty() {
        community.insert(ROW, &listed).await?;
    }
    listed
        .iter()
        .map(|k| {
            Secret::from_multibase(k.private_key_multibase.expose(), Some(&k.key_id)).map_err(|e| {
                AppError::Internal(format!(
                    "the messaging key {} does not decode: {e}",
                    k.key_id
                ))
            })
        })
        .collect()
}
