//! The did:webvh adapter: a [`History`] from a verified `did:webvh` log
//! (vta/dids method profile `webvh`, §2 and §4).
//!
//! - **Next-key commitments** are each entry's `nextKeyHashes` in force, in the
//!   form `keyAssurance.recoveryCommitment` names them (base58btc of the
//!   SHA-256 multihash of the multikey).
//! - **Witnessed**: the method offers witnesses, so a version is witnessed
//!   where a witness configuration with a threshold governs it; the log must
//!   have been validated, witness proofs included, for that to mean anything,
//!   which is why [`history`] refuses a state that is not validated.
//! - **Witness set**: the witness configuration the entry's parameters put
//!   in force, each witness by its `did:key`; **witness approvals**: each
//!   witness governing the entry whose proof on it, or on a later published
//!   entry (which approves every earlier one), verifies here. Neither is taken
//!   from the resolver's verdict, which counts proofs only up to the threshold.
//! - **Quorum evidence**: a did:webvh log carries none, so a change of the
//!   witness set or threshold counts as authorized only by the recovery key.
//! - **Authorizing commitments**: the commitment of every key in the entry's
//!   update keys in force **whose proof on the entry verifies here**. The
//!   method accepts an entry on any one proof; a threshold recovery needs t
//!   (VTI-KEY-215), so each proof is checked rather than taken from the
//!   resolver's verdict.

use affinidi_data_integrity::DataIntegrityProof;
use affinidi_secrets_resolver::secrets::Secret;
use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::witness::{WitnessVerifyOptions, Witnesses};
use serde_json::Value;

use super::{History, VersionFacts, WitnessApprovals, WitnessFact, WitnessSet};

/// Why a did:webvh log could not be read as a history.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WebvhHistoryError {
    /// The state was not validated: its entries, chain and witness proofs
    /// have not been checked, so nothing read from it is evidence.
    #[error("the did:webvh log has not been validated")]
    NotValidated,
    /// An entry could not be serialized back to JSON.
    #[error("log entry {0} could not be read: {1}")]
    Entry(String, String),
}

/// Read a validated did:webvh log as a [`History`] for
/// [`super::establish_levels`].
pub fn history(state: &DIDWebVHState) -> Result<History, WebvhHistoryError> {
    if !state.validated() {
        return Err(WebvhHistoryError::NotValidated);
    }
    let mut versions = Vec::with_capacity(state.log_entries().len());
    for (index, entry) in state.log_entries().iter().enumerate() {
        let version_id = entry.get_version_id().to_string();
        let params = &entry.validated_parameters;
        let next_key_hashes = params
            .next_key_hashes
            .as_ref()
            .map(|h| h.iter().map(|m| m.as_str().to_string()).collect())
            .unwrap_or_default();
        let witness = match entry.get_active_witnesses().as_deref() {
            Some(Witnesses::Value {
                threshold,
                witnesses,
            }) if *threshold > 0 && !witnesses.is_empty() => WitnessFact::Witnessed,
            _ => WitnessFact::NotWitnessed,
        };
        let raw = serde_json::to_value(&entry.log_entry)
            .map_err(|e| WebvhHistoryError::Entry(version_id.clone(), e.to_string()))?;
        let update_keys: Vec<String> = params
            .active_update_keys
            .iter()
            .map(|m| m.as_str().to_string())
            .collect();
        let authorizing_commitments = verified_signers(&raw, &update_keys)
            .into_iter()
            .filter_map(|k| Secret::base58_hash_string(&k).ok())
            .collect();
        let witness_set = match params.witness.as_deref() {
            Some(Witnesses::Value {
                threshold,
                witnesses,
            }) => Some(WitnessSet {
                threshold: u64::from(*threshold),
                witnesses: witnesses.iter().map(|w| w.as_did()).collect(),
            }),
            _ => None,
        };
        let witness_approvals = witness_approvals(state, index);
        versions.push(VersionFacts {
            version_id,
            document: entry.get_state().clone(),
            next_key_hashes: Some(next_key_hashes),
            witness,
            authorizing_commitments,
            witness_set,
            witness_approvals,
            quorum_evidence: false,
        });
    }
    Ok(History {
        versions,
        threshold_stands_in_for_witness: false,
    })
}

/// The witnesses governing log entry `index` whose proof on it, or on a later
/// published entry, verifies; `None` where no witnesses govern it.
fn witness_approvals(state: &DIDWebVHState, index: usize) -> Option<WitnessApprovals> {
    let entries = state.log_entries();
    let Some(Witnesses::Value {
        threshold,
        witnesses,
    }) = entries
        .get(index)?
        .get_active_witnesses()
        .as_deref()
        .cloned()
    else {
        return None;
    };
    let options = WitnessVerifyOptions::new();
    let approved = witnesses
        .iter()
        .filter(|w| {
            let vms = [w.as_did_key(), w.as_legacy_did_key()];
            entries[index..].iter().any(|later| {
                state
                    .witness_proofs()
                    .get_proofs(later.get_version_id())
                    .is_some_and(|p| {
                        p.proof.iter().any(|proof| {
                            vms.contains(&proof.verification_method)
                                && later
                                    .log_entry
                                    .validate_witness_proof(proof, &options)
                                    .unwrap_or(false)
                        })
                    })
            })
        })
        .map(|w| w.as_did())
        .collect();
    Some(WitnessApprovals {
        threshold: u64::from(threshold),
        witnesses: approved,
    })
}

/// The update keys whose `eddsa-jcs-2022` proof on `entry` verifies.
fn verified_signers(entry: &Value, update_keys: &[String]) -> Vec<String> {
    let mut unsigned = entry.clone();
    let proofs = match unsigned.as_object_mut().and_then(|o| o.remove("proof")) {
        Some(Value::Array(p)) => p,
        Some(p @ Value::Object(_)) => vec![p],
        _ => return Vec::new(),
    };
    let mut signers = Vec::new();
    for proof in proofs {
        let Some(vm) = proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .map(str::to_string)
        else {
            continue;
        };
        // did:webvh names an update key `did:key:<K>#<K>`.
        let Some((did, fragment)) = vm.split_once('#') else {
            continue;
        };
        let Some(key) = did.strip_prefix("did:key:") else {
            continue;
        };
        if key != fragment
            || !update_keys.iter().any(|k| k == key)
            || signers.iter().any(|s| s == key)
        {
            continue;
        }
        let Ok(public) = affinidi_crypto::did_key::did_key_to_ed25519_pub(did) else {
            continue;
        };
        let Ok(parsed) = serde_json::from_value::<DataIntegrityProof>(proof) else {
            continue;
        };
        if parsed
            .verify_with_public_key(
                &unsigned,
                &public,
                crate::data_integrity_suites::verify_options(),
            )
            .is_ok()
        {
            signers.push(key.to_string());
        }
    }
    signers
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use didwebvh_rs::prelude::*;
    use didwebvh_rs::witness::Witness;
    use serde_json::json;

    use super::*;
    use crate::key_assurance::{KeyAssuranceLevel, establish_levels};

    fn key() -> Secret {
        let s = Secret::generate_ed25519(None, None);
        let pk = s.get_public_keymultibase().unwrap();
        let mut s = s.clone();
        s.id = format!("did:key:{pk}#{pk}");
        s
    }

    fn hash(s: &Secret) -> String {
        s.get_public_keymultibase_hash().unwrap()
    }

    fn document(recovery: &str) -> Value {
        json!({
            "id": "{DID}",
            "@context": ["https://www.w3.org/ns/did/v1"],
            "verificationMethod": [
                { "id": "{DID}#att", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" },
                { "id": "{DID}#op", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH" },
            ],
            "assertionMethod": ["{DID}#att"],
            "authentication": ["{DID}#op"],
            "keyRoles": { "attestation": ["{DID}#att"], "operational": ["{DID}#op"] },
            "keyAssurance": { "level": 3, "recoveryCommitment": recovery },
        })
    }

    /// A genesis log at level 3: updated by `u`, committing to the routine
    /// successor `r1` and the recovery key `k`, witnessed by `w`.
    async fn genesis(u: &Secret, r1: &Secret, k: &Secret, w: &Secret) -> DIDWebVHState {
        let w_pk = w.get_public_keymultibase().unwrap();
        let config = CreateDIDConfig::builder()
            .address("https://example.com/")
            .authorization_key(u.clone())
            .did_document(document(&hash(k)))
            .parameters(Parameters {
                update_keys: Some(Arc::new(vec![Multibase::new(
                    u.get_public_keymultibase().unwrap(),
                )])),
                next_key_hashes: Some(Arc::new(vec![
                    Multibase::new(hash(r1)),
                    Multibase::new(hash(k)),
                ])),
                witness: Some(Arc::new(Witnesses::Value {
                    threshold: 1,
                    witnesses: vec![Witness {
                        id: Multibase::new(format!("did:key:{w_pk}")),
                    }],
                })),
                ..Default::default()
            })
            .witness_secret(format!("did:key:{w_pk}"), w.clone())
            .build()
            .unwrap();
        let created = create_did(config).await.unwrap();
        let mut state = DIDWebVHState::from_log_entries(vec![created.log_entry().clone()]);
        state.set_witness_proofs(created.witness_proofs().clone());
        state.validate().unwrap().assert_complete().unwrap();
        state
    }

    #[tokio::test]
    async fn vti_key_199_a_witnessed_webvh_log_committing_the_recovery_key_is_level_3() {
        let (u, r1, k, w) = (key(), key(), key(), key());
        let state = genesis(&u, &r1, &k, &w).await;
        let h = history(&state).unwrap();
        assert_eq!(h.versions.len(), 1);
        assert_eq!(h.versions[0].witness, WitnessFact::Witnessed);
        assert_eq!(
            h.versions[0].next_key_hashes.as_deref(),
            Some(&[hash(&r1), hash(&k)][..])
        );
        assert_eq!(h.versions[0].authorizing_commitments, vec![hash(&u)]);
        assert_eq!(
            establish_levels(&h)[0].level(),
            KeyAssuranceLevel::Recoverable
        );
        // VTI-KEY-199 items 3 and 5 read the witness set and who approved.
        let w_did = format!("did:key:{}", w.get_public_keymultibase().unwrap());
        assert_eq!(
            h.versions[0].witness_set,
            Some(WitnessSet {
                threshold: 1,
                witnesses: vec![w_did.clone()],
            })
        );
        assert_eq!(
            h.versions[0].witness_approvals,
            Some(WitnessApprovals {
                threshold: 1,
                witnesses: vec![w_did],
            })
        );
        assert!(!h.versions[0].quorum_evidence);
    }

    /// A witness approves only by a proof that verifies: one whose signature
    /// does not is no approval.
    #[tokio::test]
    async fn vti_key_199_a_witness_approval_counts_only_when_its_proof_verifies() {
        let (u, r1, k, w) = (key(), key(), key(), key());
        let mut state = genesis(&u, &r1, &k, &w).await;
        let vid = state.log_entries()[0].get_version_id().to_string();
        let mut proofs = state.witness_proofs().clone();
        let mut tampered = serde_json::to_value(&proofs).unwrap();
        let sig = tampered[0]["proof"][0]["proofValue"]
            .as_str()
            .unwrap()
            .to_string();
        let mut bytes: Vec<char> = sig.chars().collect();
        let last = bytes.len() - 2;
        bytes[last] = if bytes[last] == 'a' { 'b' } else { 'a' };
        tampered[0]["proof"][0]["proofValue"] = json!(bytes.into_iter().collect::<String>());
        proofs = serde_json::from_value(tampered).unwrap();
        state.set_witness_proofs(proofs);
        assert!(state.witness_proofs().get_proofs(&vid).is_some());
        let approvals = witness_approvals(&state, 0).expect("witnesses govern the entry");
        assert!(approvals.witnesses.is_empty(), "{approvals:?}");
    }

    /// The recovery key rotates the commitment to `k2`: the entry is signed
    /// by `k`, which the history records as authorizing it.
    #[tokio::test]
    async fn vti_key_199_a_webvh_recovery_is_authorized_by_the_recovery_key() {
        let (u, r1, k, w) = (key(), key(), key(), key());
        let (r2, k2) = (key(), key());
        let state = genesis(&u, &r1, &k, &w).await;
        let did = state.log_entries()[0].get_state()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let doc = serde_json::from_str::<Value>(
            &serde_json::to_string(&document(&hash(&k2)))
                .unwrap()
                .replace("{DID}", &did),
        )
        .unwrap();
        let w_pk = w.get_public_keymultibase().unwrap();
        let updated = update_did(
            UpdateDIDConfig::builder()
                .state(state)
                .signing_key(k.clone())
                .document(doc)
                .update_keys(vec![Multibase::new(k.get_public_keymultibase().unwrap())])
                .next_key_hashes(vec![Multibase::new(hash(&r2)), Multibase::new(hash(&k2))])
                .witness_secret(format!("did:key:{w_pk}"), w.clone())
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        let mut state = updated.into_state();
        for e in state.log_entries_mut() {
            e.validation_status =
                didwebvh_rs::log_entry_state::LogEntryValidationStatus::NotValidated;
        }
        state.validate().unwrap().assert_complete().unwrap();
        let h = history(&state).unwrap();
        assert_eq!(h.versions[1].authorizing_commitments, vec![hash(&k)]);
        let levels: Vec<_> = establish_levels(&h).iter().map(|l| l.level()).collect();
        assert_eq!(
            levels,
            vec![
                KeyAssuranceLevel::Recoverable,
                KeyAssuranceLevel::Recoverable
            ]
        );
    }

    #[tokio::test]
    async fn vti_key_199_an_unvalidated_webvh_log_is_no_evidence() {
        let (u, r1, k, w) = (key(), key(), key(), key());
        let state = genesis(&u, &r1, &k, &w).await;
        let unvalidated =
            DIDWebVHState::from_log_entries(vec![state.log_entries()[0].log_entry.clone()]);
        assert_eq!(
            history(&unvalidated).unwrap_err(),
            WebvhHistoryError::NotValidated
        );
    }

    /// A second proof naming an update key it was not made by, and one by a
    /// key outside the update keys, authorize nothing: a threshold recovery
    /// cannot be faked by listing members.
    #[tokio::test]
    async fn vti_key_199_only_a_verified_proof_by_an_update_key_authorizes() {
        let (u, r1, k, w) = (key(), key(), key(), key());
        let state = genesis(&u, &r1, &k, &w).await;
        let mut raw = serde_json::to_value(&state.log_entries()[0].log_entry).unwrap();
        let genuine = raw["proof"]
            .as_array()
            .map(|a| a[0].clone())
            .unwrap_or_else(|| raw["proof"].clone());

        let outsider = key();
        let outsider_pk = outsider.get_public_keymultibase().unwrap();
        let mut forged = genuine.clone();
        // A genuine signature by `u`, relabelled as the outsider's.
        forged["verificationMethod"] = json!(format!("did:key:{outsider_pk}#{outsider_pk}"));
        raw["proof"] = json!([genuine, forged]);

        let u_pk = u.get_public_keymultibase().unwrap();
        let signers = verified_signers(&raw, std::slice::from_ref(&u_pk));
        assert_eq!(signers, vec![u_pk.clone()]);
        // Even listed as an update key, the outsider's relabelled proof fails.
        let signers = verified_signers(&raw, &[u_pk.clone(), outsider_pk]);
        assert_eq!(signers, vec![u_pk]);
    }
}
