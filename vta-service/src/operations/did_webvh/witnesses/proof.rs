//! Checking witness proofs, counting them, and keeping them.
//!
//! A proof is a signature over `{"versionId": …}` alone: it names neither the DID nor
//! the witness list. What makes it count for an entry is that the versionId is that
//! entry's, which its hash ties to one log, and that the key is one of the witnesses
//! *in force* for that entry: those the entries before it set, so an entry that
//! replaces the witnesses needs the old ones' proofs.
//!
//! [`VerifiedWitnessProof`] can only be made by [`EntryWitnessing::verify`], and only it
//! can be counted or kept.

use std::collections::BTreeMap;

use affinidi_data_integrity::DataIntegrityProof;
use didwebvh_rs::DIDWebVHState;
use didwebvh_rs::log_entry_state::LogEntryState;
use didwebvh_rs::witness::WitnessVerifyOptions;
use didwebvh_rs::witness::proofs::WitnessProofCollection;
use serde_json::Value;

/// The most text one proof may have. An Ed25519 proof has about 400 bytes.
const MAX_PROOF_LEN: usize = 8 * 1024;

/// Why something is not a proof for an entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProofRefused {
    #[error("it is not a Data Integrity proof: {0}")]
    Malformed(String),
    /// Signed with a key that is not a witness of the entry.
    #[error("its key is not one of the entry's witnesses")]
    NotAWitness,
    /// Its signature is not over this entry's versionId, or not made as did:webvh
    /// asks.
    #[error("it does not verify for this entry: {0}")]
    Invalid(String),
}

/// A witness's proof, checked against the entry it is for.
#[derive(Debug, Clone)]
pub struct VerifiedWitnessProof {
    version_id: String,
    witness_did: String,
    proof: DataIntegrityProof,
}

impl VerifiedWitnessProof {
    /// The entry it is for.
    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    /// The witness that gave it, as a `did:key`.
    pub fn witness_did(&self) -> &str {
        &self.witness_did
    }

    pub fn proof(&self) -> &DataIntegrityProof {
        &self.proof
    }
}

/// What one entry needs from its witnesses, and the proofs held for it.
pub struct EntryWitnessing<'a> {
    entry: &'a LogEntryState,
    version_id: String,
    threshold: usize,
    /// Each witness in force, by its verification method.
    witnesses: BTreeMap<String, String>,
    held: BTreeMap<String, VerifiedWitnessProof>,
}

impl<'a> EntryWitnessing<'a> {
    /// What `entry`, of a validated state, needs. `None` when no witness is in
    /// force for it.
    pub fn of(entry: &'a LogEntryState) -> Result<Option<Self>, ProofRefused> {
        let Some(active) = entry.get_active_witnesses().filter(|w| !w.is_empty()) else {
            return Ok(None);
        };
        // A set that asks for no proof, or for more than it has witnesses, is not
        // one the library validates.
        active
            .validate()
            .map_err(|e| ProofRefused::Malformed(e.to_string()))?;
        Ok(Some(Self {
            entry,
            version_id: entry.get_version_id().to_string(),
            threshold: active.threshold().unwrap_or(u32::MAX) as usize,
            witnesses: active
                .witnesses()
                .unwrap_or_default()
                .iter()
                .map(|w| (w.as_did_key(), w.as_did()))
                .collect(),
            held: BTreeMap::new(),
        }))
    }

    pub fn version_id(&self) -> &str {
        &self.version_id
    }

    /// How many witnesses must sign.
    pub fn threshold(&self) -> usize {
        self.threshold
    }

    /// Check that `proof` is by a witness in force for this entry, over this entry.
    pub fn verify(&self, proof: &Value) -> Result<VerifiedWitnessProof, ProofRefused> {
        let malformed = |e: serde_json::Error| ProofRefused::Malformed(e.to_string());
        if serde_json::to_string(proof).map_err(malformed)?.len() > MAX_PROOF_LEN {
            return Err(ProofRefused::Malformed(format!(
                "it is longer than {MAX_PROOF_LEN} bytes"
            )));
        }
        let proof: DataIntegrityProof = serde_json::from_value(proof.clone()).map_err(malformed)?;
        let witness_did = self
            .witnesses
            .get(&proof.verification_method)
            .ok_or(ProofRefused::NotAWitness)?
            .clone();
        self.entry
            .log_entry
            .validate_witness_proof(&proof, &WitnessVerifyOptions::new())
            .map_err(|e| ProofRefused::Invalid(e.to_string()))?;
        Ok(VerifiedWitnessProof {
            version_id: self.version_id.clone(),
            witness_did,
            proof,
        })
    }

    /// Count `proof` for this entry. A witness counts once, however many proofs it
    /// gives, and a proof for another entry not at all. Whether it was counted.
    pub fn count(&mut self, proof: VerifiedWitnessProof) -> bool {
        if proof.version_id != self.version_id
            || !self.witnesses.values().any(|w| *w == proof.witness_did)
            || self.held.contains_key(&proof.witness_did)
        {
            return false;
        }
        self.held.insert(proof.witness_did.clone(), proof);
        true
    }

    /// Whether enough witnesses have signed.
    pub fn is_met(&self) -> bool {
        self.held.len() >= self.threshold
    }

    /// The proofs counted, by witness.
    pub fn held(&self) -> impl Iterator<Item = &VerifiedWitnessProof> {
        self.held.values()
    }

    /// The witnesses that have not signed, as `did:key`s.
    pub fn missing(&self) -> impl Iterator<Item = &str> {
        self.witnesses
            .values()
            .filter(|w| !self.held.contains_key(*w))
            .map(String::as_str)
    }
}

/// `stored`, the text of a `did-witness.json`, with `proofs` added.
///
/// A proof stands for its entry and every earlier one, so only a witness's latest is
/// kept, and one that arrives after the witness signed a newer entry changes nothing.
pub fn add_proofs<'p>(
    stored: Option<&str>,
    proofs: impl IntoIterator<Item = &'p VerifiedWitnessProof>,
) -> Result<String, ProofRefused> {
    let mut all = read(stored)?;
    let mut latest: BTreeMap<String, u32> = BTreeMap::new();
    let text = serde_json::to_value(&all).map_err(|e| ProofRefused::Malformed(e.to_string()))?;
    for record in text.as_array().into_iter().flatten() {
        let version = version_number(record["versionId"].as_str().unwrap_or_default())?;
        for proof in record["proof"].as_array().into_iter().flatten() {
            let method = proof["verificationMethod"].as_str().unwrap_or_default();
            let known = latest.entry(method.to_string()).or_default();
            *known = version.max(*known);
        }
    }
    for proof in proofs {
        let version = version_number(&proof.version_id)?;
        let known = latest
            .entry(proof.proof.verification_method.clone())
            .or_default();
        if version <= *known {
            continue;
        }
        *known = version;
        all.add_proof(&proof.version_id, &proof.proof, false)
            .map_err(|e| ProofRefused::Malformed(e.to_string()))?;
    }
    serde_json::to_string(&all).map_err(|e| ProofRefused::Malformed(e.to_string()))
}

/// Put `stored` on `state`, whose validation then judges it.
pub(in crate::operations::did_webvh) fn put_on(
    state: &mut DIDWebVHState,
    stored: Option<&str>,
) -> Result<(), ProofRefused> {
    state.set_witness_proofs(read(stored)?);
    Ok(())
}

fn read(stored: Option<&str>) -> Result<WitnessProofCollection, ProofRefused> {
    let malformed = |e: didwebvh_rs::DIDWebVHError| ProofRefused::Malformed(e.to_string());
    let Some(text) = stored else {
        return Ok(WitnessProofCollection::default());
    };
    let mut all = DIDWebVHState::parse_witness_proofs(text).map_err(malformed)?;
    // The library's table of each witness's latest proof is not in the text.
    all.generate_proof_state(u32::MAX).map_err(malformed)?;
    Ok(all)
}

fn version_number(version_id: &str) -> Result<u32, ProofRefused> {
    version_id
        .split_once('-')
        .and_then(|(number, _)| number.parse().ok())
        .ok_or_else(|| ProofRefused::Malformed(format!("{version_id} is not a versionId")))
}
