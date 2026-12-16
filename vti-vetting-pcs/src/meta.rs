//! The application contexts (design §4.1): what each attestation is bound to, and what the
//! proof is bound to. Both sides encode them with the same code; the VTC rebuilds them from
//! the public data it receives and never takes context bytes from the prover.

use affinidi_time::Rfc3339Date;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vta_sdk::protocols::vetting::{VettingMethod, VettingRelationship};

use crate::ProtoError;

/// The public metadata of one hidden statement: the fields of a named Vetting Statement's
/// `object.value` (the `vetted/1` predicate) that the VTC counts, minus any identifier of the
/// vetter. Sent beside the
/// attestation; bound into its `ctx_j`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StatementMeta {
    pub community: String,
    pub requirements_digest: String,
    pub method: VettingMethod,
    pub claims_verified: Vec<String>,
    pub liveness_confirmed: bool,
    pub declared_relationship: VettingRelationship,
    pub identity_commitment: String,
    pub card_digest_multibase: String,
    /// Day granularity only: an exact time would let the VTC line statements up with vetter
    /// activity (§6). `YYYY-MM-DD`, kept as the text it was given: these bytes are bound
    /// into `ctx_j`.
    pub valid_from: Rfc3339Date,
    pub valid_until: Rfc3339Date,
    /// The token spent on this attestation (§5.1 step 3): binds the serial into `ctx_j`, so a
    /// token cannot move to another attestation.
    pub token_label: String,
    pub token_serial: String,
}

impl StatementMeta {
    /// The `app_j` bytes: a domain separator and the JCS (RFC 8785) form of this value, which
    /// is what the vetter binds and what the VTC rebuilds. Canonical, so the two cannot differ
    /// over member order or number formatting.
    pub fn context_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = b"openvtc/hidden-vetting/statement/0.1\0".to_vec();
        out.extend(jcs(self)?);
        Ok(out)
    }

    /// A stable identifier for one statement: the digest of its metadata. Two statements of one
    /// vetter differ here and share a tag.
    pub fn digest(&self) -> Result<String, ProtoError> {
        Ok(hex::encode(Sha256::digest(self.context_bytes()?)))
    }
}

/// What the proof `π_0` is bound to (`app_0`): the VTC's single-use challenge and the binding of
/// the applicant's PCS `id` to the persona DID they join with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProofContext {
    pub challenge: String,
    pub audience: String,
    pub join_did: String,
    /// Stand-in for the Data Integrity proof by the join persona's key over
    /// `(id, community, requirementsDigest)` (§4.2). The prototype has no DIDs, so it binds the
    /// digest only.
    pub id_binding: String,
}

impl ProofContext {
    pub fn context_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let mut out = b"openvtc/hidden-vetting/proof/0.1\0".to_vec();
        out.extend(jcs(self)?);
        Ok(out)
    }
}

/// The JCS (RFC 8785) encoding of a value.
fn jcs<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    serde_json_canonicalizer::to_vec(value).map_err(|e| ProtoError::Serialization(e.to_string()))
}

/// The digest the join persona would sign (§4.2).
pub fn id_binding(
    id_text: &str,
    community: &str,
    requirements_digest: &str,
    join_did: &str,
) -> String {
    let mut h = Sha256::new();
    for part in [id_text, community, requirements_digest, join_did] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod stored_forms {
    use super::*;

    /// `validFrom` / `validUntil` stay `YYYY-MM-DD` strings (the form chrono's `NaiveDate`
    /// wrote), so a statement written before reads back and re-encodes byte for byte, and the
    /// `ctx_j` bytes bound into its attestation are unchanged.
    #[test]
    fn statement_meta_dates_keep_their_wire_form() {
        let stored = r#"{"community":"did:example:c","requirementsDigest":"d","method":"inPerson","claimsVerified":["name.legal"],"livenessConfirmed":true,"declaredRelationship":"none","identityCommitment":"zC","cardDigestMultibase":"zD","validFrom":"2026-09-20","validUntil":"2027-01-18","tokenLabel":"t","tokenSerial":"1"}"#;
        let meta: StatementMeta = serde_json::from_str(stored).unwrap();
        assert_eq!(serde_json::to_string(&meta).unwrap(), stored);
        assert_eq!(meta.valid_from.as_str(), "2026-09-20");
        let ctx = meta.context_bytes().unwrap();
        let jcs_text = std::str::from_utf8(&ctx[b"openvtc/hidden-vetting/statement/0.1\0".len()..])
            .unwrap()
            .to_string();
        assert!(jcs_text.contains(r#""validFrom":"2026-09-20","validUntil":"2027-01-18""#));
        // Never the tuple form a bare `time::Date` would serialize as.
        assert!(
            serde_json::from_str::<StatementMeta>(
                &stored.replace(r#""validFrom":"2026-09-20""#, r#""validFrom":[2026,263]"#)
            )
            .is_err()
        );
    }
}
