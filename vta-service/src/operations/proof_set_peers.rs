//! The identities known to accept a proof set.
//!
//! A `hybrid` posture says an identity publishes post-quantum keys. It does not
//! say its software reads a `proof` that is an array: services released before
//! proof sets refuse one, whatever their DID document declares. A set goes to a
//! `hybrid` identity only once it is known to accept one (framework §4.7.4),
//! and what shows it is a set the identity made itself: a document it signed,
//! verified here, whose `proof` is one.
//!
//! One record per identity, keyed by its DID log's SCID, so every name of one
//! log shares it. It is written once, when it is learned, and holds until the
//! identity's posture drops below `hybrid` or an operator removes it
//! (`vta proof-sets forget`). A record never makes this VTA sign with less than
//! it would without one.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};
use std::time::SystemTime;

use affinidi_did_common::posture::CryptoPosture;
use affinidi_did_resolver_cache_sdk::DIDCacheClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Records in the `service_state` keyspace start with this.
const PREFIX: &str = "proof_set_peer:";

/// An identity known to accept a proof set.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProofSetPeer {
    /// The DID that signed the set.
    pub did: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub learned_at: SystemTime,
}

fn key(did: &str) -> String {
    let did = did.split('#').next().unwrap_or(did);
    format!("{PREFIX}{}", vta_sdk::did_scid::scid_of(did).unwrap_or(did))
}

/// Whether `did` is known to accept a proof set. A record that cannot be read
/// counts as none.
pub async fn is_known(ks: &KeyspaceHandle, did: &str) -> bool {
    match ks.get::<ProofSetPeer>(key(did)).await {
        Ok(record) => record.is_some(),
        Err(error) => {
            tracing::error!(%did, %error, "whether this DID accepts proof sets cannot be read");
            false
        }
    }
}

/// Remove the record of `did`, whose posture is no longer `hybrid` or `pq`: it
/// has no ML-DSA key to make a set with, and what its next service reads is
/// not known.
pub(super) async fn drop_classical(ks: &KeyspaceHandle, did: &str) {
    match forget(ks, did).await {
        Ok(_) => tracing::info!(
            %did,
            "this DID's posture is classical now: what was known of its proof sets is removed"
        ),
        Err(error) => {
            tracing::error!(%did, %error, "what is known of this DID's proof sets stays");
        }
    }
}

/// Whether there is a record of `did`, readable or not.
pub async fn is_recorded(ks: &KeyspaceHandle, did: &str) -> Result<bool, AppError> {
    Ok(ks.get_raw(key(did)).await?.is_some())
}

/// Remove `did`'s record, readable or not. Whether there was one.
pub async fn forget(ks: &KeyspaceHandle, did: &str) -> Result<bool, AppError> {
    let held = is_recorded(ks, did).await?;
    if held {
        ks.remove(key(did)).await?;
    }
    Ok(held)
}

/// Every record, and what is left of the key of each one that cannot be read:
/// the SCID or DID that [`forget`] takes.
pub async fn list(ks: &KeyspaceHandle) -> Result<(Vec<ProofSetPeer>, Vec<String>), AppError> {
    let (mut peers, mut unreadable) = (Vec::new(), Vec::new());
    for (key, value) in ks.prefix_iter_raw(PREFIX).await? {
        match serde_json::from_slice(&value) {
            Ok(peer) => peers.push(peer),
            Err(_) => {
                let key = String::from_utf8_lossy(&key);
                unreadable.push(key.strip_prefix(PREFIX).unwrap_or(&key).to_string());
            }
        }
    }
    Ok((peers, unreadable))
}

/// Learn from `document`, which verified whole as signed by `did` under its
/// current DID document, that `did` accepts a proof set. Whether this is news.
///
/// Only a set with a classical and an ML-DSA proof teaches it, and only of an
/// identity whose document declares `hybrid` or `pq`. The caller answers for
/// the verification, and for `did` being one this VTA deals with: nobody else
/// may make it keep a record.
pub(crate) async fn learn(
    ks: &KeyspaceHandle,
    resolver: Option<&DIDCacheClient>,
    did: &str,
    document: &Value,
) -> bool {
    if !carries_hybrid_set(document) || is_known(ks, did).await {
        return false;
    }
    if !matches!(
        super::request_proofs::posture_of(resolver, did).await,
        Ok(CryptoPosture::Hybrid | CryptoPosture::Pq)
    ) {
        return false;
    }
    let record = ProofSetPeer {
        did: did.to_string(),
        learned_at: crate::clock::now(),
    };
    match ks.insert_if_absent(key(did), &record).await {
        Ok(true) => {
            tracing::info!(%did, "learned that this DID accepts proof sets");
            true
        }
        Ok(false) => false,
        Err(error) => {
            tracing::error!(%did, %error, "that this DID accepts proof sets cannot be recorded");
            false
        }
    }
}

/// [`learn`] from the `reply` a DID this VTA asked made to it, and say once,
/// at warn, when one known to accept sets answers with a single proof. A
/// `hybrid` identity signs its replies with a set, so either its service went
/// back to a release that does not, or somebody removed the other proof on the
/// way. The record stays: with one proof the next request would be protected
/// less.
pub(crate) async fn learn_from_reply(
    ks: &KeyspaceHandle,
    resolver: Option<&DIDCacheClient>,
    did: &str,
    reply: &Value,
) {
    static WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);
    if reply.get("proof").is_some_and(Value::is_object)
        && is_known(ks, did).await
        && WARNED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key(did))
    {
        tracing::warn!(
            %did,
            "a service that signed with proof sets now replies with one proof: it was moved to an \
             older release, or a proof was removed on the way. It is still sent sets. If the \
             older release is meant, remove what is known of it: `vta proof-sets forget`"
        );
    }
    learn(ks, resolver, did, reply).await;
}

/// [`learn_from_reply`] for the `reply` of a service whose answer the caller
/// does not verify, such as a push gateway's: verified here, and only when it
/// has something to teach.
#[cfg(feature = "didcomm")]
pub(crate) async fn learn_from_unverified_reply(
    ks: &KeyspaceHandle,
    resolver: Option<&DIDCacheClient>,
    did: &str,
    reply: &Value,
) {
    use super::outbound::{ReplyTrust, verify_reply};
    let Some(cache) = resolver else { return };
    if !carries_hybrid_set(reply) || is_known(ks, did).await {
        return;
    }
    match verify_reply(cache, reply, did, ReplyTrust::SignedByRecipient).await {
        Ok(()) => {
            learn(ks, resolver, did, reply).await;
        }
        Err(error) => tracing::debug!(%did, %error, "a reply's proof set does not verify"),
    }
}

/// Whether `document`'s `proof` is a set of an `eddsa-jcs-2022` proof and an
/// ML-DSA one: what this VTA sends.
pub(crate) fn carries_hybrid_set(document: &Value) -> bool {
    let Some(Value::Array(members)) = document.get("proof") else {
        return false;
    };
    let has = |wanted: fn(&str) -> bool| {
        members
            .iter()
            .filter_map(|m| m.get("cryptosuite").and_then(Value::as_str))
            .any(wanted)
    };
    has(|suite| suite == "eddsa-jcs-2022") && has(|suite| suite.starts_with("mldsa"))
}

#[cfg(test)]
mod tests {
    use super::super::request_proofs::tests::resolver_with;
    use super::*;
    use serde_json::json;

    fn signed_with(suites: &[&str]) -> Value {
        let proofs: Vec<_> = suites.iter().map(|s| json!({ "cryptosuite": s })).collect();
        json!({ "proof": proofs })
    }

    #[tokio::test]
    async fn only_a_hybrid_set_of_a_hybrid_identity_teaches() {
        const WEBVH: &str = "did:webvh:QmPeer:host.example:a";
        const CLASSICAL: &str = "did:web:classical.example";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let ks = &state.service_state_ks;
        let resolver = resolver_with(&[(WEBVH, Some("hybrid")), (CLASSICAL, None)]).await;
        let resolver = Some(&resolver);
        let set = signed_with(&["eddsa-jcs-2022", "mldsa65-jcs-2024"]);

        for document in [
            json!({}),
            json!({ "proof": { "cryptosuite": "eddsa-jcs-2022" } }),
            signed_with(&["eddsa-jcs-2022"]),
            signed_with(&["mldsa65-jcs-2024"]),
            signed_with(&["eddsa-jcs-2022", "eddsa-jcs-2022"]),
        ] {
            assert!(!learn(ks, resolver, WEBVH, &document).await, "{document}");
        }
        assert!(!learn(ks, resolver, CLASSICAL, &set).await);
        assert!(!learn(ks, resolver, "did:web:nowhere.invalid", &set).await);
        assert!(list(ks).await.unwrap().0.is_empty());

        assert!(learn(ks, resolver, WEBVH, &set).await);
        assert!(!learn(ks, resolver, WEBVH, &set).await, "written once");
        // Every name of one log is the one identity.
        for name in [
            WEBVH,
            "did:webvh:QmPeer:moved.example",
            "did:scid:vh:1:QmPeer",
            "did:scid:vh:1:QmPeer?src=host.example",
        ] {
            assert!(is_known(ks, name).await, "{name}");
        }
        assert!(!is_known(ks, "did:webvh:QmOther:host.example:a").await);
        assert_eq!(list(ks).await.unwrap().0.len(), 1);

        // A single proof later keeps the record; an operator removes it.
        let single = json!({ "proof": { "cryptosuite": "eddsa-jcs-2022" } });
        learn_from_reply(ks, resolver, WEBVH, &single).await;
        assert!(is_known(ks, WEBVH).await);
        assert!(forget(ks, WEBVH).await.unwrap());
        assert!(!forget(ks, WEBVH).await.unwrap());
        assert!(!is_known(ks, WEBVH).await);

        // One that cannot be read is named beside the others, counts as not
        // known, and can be removed by that name.
        assert!(learn(ks, resolver, WEBVH, &set).await);
        ks.insert_raw(key("did:webvh:QmBad:host.example"), b"{".to_vec())
            .await
            .unwrap();
        let (peers, unreadable) = list(ks).await.unwrap();
        assert_eq!((peers.len(), unreadable), (1, vec!["QmBad".to_string()]));
        assert!(!is_known(ks, "did:webvh:QmBad:host.example").await);
        assert!(forget(ks, "QmBad").await.unwrap());
        assert!(list(ks).await.unwrap().1.is_empty());
    }
}
