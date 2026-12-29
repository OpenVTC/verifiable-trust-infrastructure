//! Which keys may authorize a `did:webvh` log entry, read from the logs.
//!
//! A `did:webvh` log entry is authorized by an `eddsa-jcs-2022` proof whose
//! verification method is `did:key:<K>`, for a `K` the log names: an entry of
//! `updateKeys`, or — under pre-rotation — a key whose hash an earlier entry
//! committed in `nextKeyHashes`. A signing task that would make such a proof
//! for a caller would let that caller write the DID's next entry, so the
//! custodian refuses it (`keys/sign-document/0.1` item 6: a key bound to
//! another protocol is `failedPrecondition`).
//!
//! The answer is read from the logs themselves, never from the key-handle
//! index in `webvh_keys`: that index is bookkeeping — superseded after an
//! update without being reinstalled, absent for a DID created before it
//! existed, filed by role — and every gap in it would be a gap here. The log
//! is what a verifier reads, so it is what this reads.

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The prefix `vta_webvh::webvh_store` files each DID's log under.
const LOG_PREFIX: &str = "log:";

/// The `did:webvh` held here whose log names `public_key` (multibase, as
/// `updateKeys` writes it) as an update key, or commits to its hash in
/// `nextKeyHashes`, in **any** entry. `None` when no held log does.
///
/// Any entry, not only the head: a proof by a key that authorized an earlier
/// entry is a fork of the log from that point, which is no less a forgery.
///
/// Logs that do not contain the key or its hash are not parsed. A log that
/// does but holds a line that cannot be read counts as naming the key: it
/// fails closed for that DID, never open, and never fails the caller's other
/// keys.
pub async fn log_authorized_by(
    webvh_ks: &KeyspaceHandle,
    public_key: &str,
) -> Result<Option<String>, AppError> {
    Ok(logs_authorized_by(webvh_ks, public_key)
        .await?
        .into_iter()
        .next())
}

/// Every `did:webvh` held here whose log names `public_key`, as
/// [`log_authorized_by`] reads it.
pub async fn logs_authorized_by(
    webvh_ks: &KeyspaceHandle,
    public_key: &str,
) -> Result<Vec<String>, AppError> {
    let hash = Secret::base58_hash_string(public_key)
        .map_err(|e| AppError::Internal(format!("hash public key {public_key}: {e}")))?;
    let mut dids = Vec::new();
    for (key, value) in webvh_ks.prefix_iter_raw(LOG_PREFIX).await? {
        let log = String::from_utf8_lossy(&value);
        if !log.contains(public_key) && !log.contains(hash.as_str()) {
            continue;
        }
        let did = String::from_utf8_lossy(&key)
            .trim_start_matches(LOG_PREFIX)
            .to_string();
        if log_names(&log, public_key, &hash) {
            dids.push(did);
        }
    }
    Ok(dids)
}

/// Every log kept, with its DID, whether or not a record of the DID remains.
pub(crate) async fn logs(webvh_ks: &KeyspaceHandle) -> Result<Vec<(String, Vec<u8>)>, AppError> {
    Ok(webvh_ks
        .prefix_iter_raw(LOG_PREFIX)
        .await?
        .into_iter()
        .filter_map(|(key, log)| {
            let did = String::from_utf8_lossy(&key)
                .strip_prefix(LOG_PREFIX)?
                .to_string();
            Some((did, log.to_vec()))
        })
        .collect())
}

/// The DIDs a log is kept for, whether or not a record of the DID remains.
pub async fn logged_dids(webvh_ks: &KeyspaceHandle) -> Result<Vec<String>, AppError> {
    Ok(webvh_ks
        .prefix_iter_raw(LOG_PREFIX)
        .await?
        .into_iter()
        .filter_map(|(key, _)| {
            String::from_utf8_lossy(&key)
                .strip_prefix(LOG_PREFIX)
                .map(str::to_string)
        })
        .collect())
}

/// Whether some entry of `log` (JSON Lines) lists `public_key` in
/// `parameters.updateKeys` or `hash` in `parameters.nextKeyHashes`. An entry
/// that is not JSON counts as naming it (fail closed).
fn log_names(log: &str, public_key: &str, hash: &str) -> bool {
    let lists = |parameters: &Value, member: &str, want: &str| {
        parameters
            .get(member)
            .and_then(Value::as_array)
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(want)))
    };
    log.lines()
        .filter(|line| !line.trim().is_empty())
        .any(|line| match serde_json::from_str::<Value>(line) {
            Ok(entry) => {
                let parameters = entry.get("parameters").unwrap_or(&Value::Null);
                lists(parameters, "updateKeys", public_key)
                    || lists(parameters, "nextKeyHashes", hash)
            }
            Err(_) => true,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY: &str = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const OTHER: &str = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

    /// A key may write several logs, and each DID is named.
    #[tokio::test]
    async fn every_log_a_key_authorizes_is_found() {
        let ts = crate::test_support::open_test_store().await;
        let log = |key: &str| {
            json!({ "versionId": "1-Qm", "parameters": { "updateKeys": [key] }, "state": {} })
                .to_string()
        };
        for (did, key) in [
            ("did:webvh:QmA:a.example", KEY),
            ("did:webvh:QmB:b.example", KEY),
            ("did:webvh:QmC:c.example", OTHER),
        ] {
            crate::webvh_store::store_did_log(&ts.webvh_ks, did, &log(key))
                .await
                .unwrap();
        }
        assert_eq!(
            logs_authorized_by(&ts.webvh_ks, KEY).await.unwrap(),
            ["did:webvh:QmA:a.example", "did:webvh:QmB:b.example"]
        );
    }

    fn entry(parameters: Value, state_key: &str) -> String {
        json!({
            "versionId": "1-Qm",
            "parameters": parameters,
            "state": { "id": "did:webvh:Qm:example.com", "verificationMethod": [
                { "id": "#key-0", "type": "Multikey", "publicKeyMultibase": state_key } ] },
        })
        .to_string()
    }

    /// The update key is named by the entry that declared it; a later entry
    /// that declares nothing (`"parameters": {}`, a metadata-only update)
    /// leaves it named — the case the key-handle index lost.
    #[test]
    fn an_update_key_stays_named_after_an_update_that_declares_nothing() {
        let log = [
            entry(json!({ "updateKeys": [KEY] }), KEY),
            entry(json!({}), KEY),
        ]
        .join("\n");
        assert!(log_names(&log, KEY, "zHash"));
    }

    /// A pre-rotation commitment names the key by hash before it is revealed.
    #[test]
    fn a_committed_next_key_is_named_by_its_hash() {
        let hash = Secret::base58_hash_string(OTHER).unwrap();
        let log = entry(json!({ "updateKeys": [KEY], "nextKeyHashes": [hash] }), KEY);
        assert!(log_names(&log, OTHER, &hash));
    }

    /// A key the document lists as a verification method, and nowhere in the
    /// parameters, authorizes nothing.
    #[test]
    fn a_verification_method_alone_is_not_named() {
        let hash = Secret::base58_hash_string(OTHER).unwrap();
        let log = entry(json!({ "updateKeys": [KEY] }), OTHER);
        assert!(!log_names(&log, OTHER, &hash));
    }

    /// A line that cannot be read fails closed.
    #[test]
    fn an_unreadable_entry_fails_closed() {
        assert!(log_names("{not json", KEY, "zHash"));
    }
}
