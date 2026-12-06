//! What a host needs from the store to check the revocation of a BLOB's
//! signing chain before it loads the BLOB ([`super::super::crl`]).

use super::{AttestationTrustStore, MdsError};
use crate::rp::crl::SigningChain;

impl AttestationTrustStore {
    /// The signing chain of `jws`, validated at `now` to the roots a BLOB
    /// may be signed under, for the host to check its revocation
    /// ([`SigningChain::check_revocation`]) before
    /// [`Self::load_blob`]. Neither the signature nor the payload is
    /// looked at; `load_blob` verifies those.
    pub fn mds_signing_chain(&self, jws: &[u8], now: u64) -> Result<SigningChain, MdsError> {
        let anchors: Vec<&[u8]> = self.mds_anchors.iter().map(Vec::as_slice).collect();
        SigningChain::from_jws(jws, &anchors, now)
    }

    /// Drop the BLOB held, recording `error` as a failed refresh: a BLOB's
    /// signing chain was found revoked, and the one held may be signed under
    /// the same certificates. Attestations are recorded unverified
    /// (`metadataUnavailable`) until a BLOB is accepted again. The serial
    /// floor goes with it; a BLOB signed under the revoked chain still
    /// cannot replace it, as it fails the same check.
    pub fn discard_blob(&self, error: impl Into<String>, now: u64) {
        let mut st = self.write();
        st.blob = None;
        st.last_attempt_at = Some(now);
        st.last_error = Some(error.into());
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
    }
}
