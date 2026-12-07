//! What a host needs from the store to check the revocation of a BLOB's
//! signing chain ([`crate::rp::crl`]) between verifying the BLOB and
//! holding it.
//!
//! The order matters. Revocation is judged only for a BLOB that has fully
//! verified ([`AttestationTrustStore::verify_blob`]: signature, signer
//! name, `nextUpdate` ceiling, serial floor): a chain that merely reaches the
//! MDS root — a public WebPKI root — says nothing about the BLOB, and
//! anyone can put a revoked certificate of that root into junk bytes. And a
//! revoked new BLOB never drops the BLOB held by itself: the host re-checks
//! the held BLOB's own chain ([`AttestationTrustStore::held_signing_chain`])
//! and drops it ([`AttestationTrustStore::discard_blob`]) only if that is
//! revoked.

use std::sync::Arc;

use super::{AttestationTrustStore, MdsBlob, MdsError, State};
use crate::rp::crl::SigningChain;

/// A BLOB that verified at a time and is not yet held: its signature,
/// signer name, `nextUpdate` (current, and within the ceiling) and serial
/// (not below the floor) checked by [`AttestationTrustStore::verify_blob`].
#[derive(Debug, Clone)]
pub struct VerifiedMdsBlob {
    blob: MdsBlob,
    chain: SigningChain,
}

impl VerifiedMdsBlob {
    /// Its serial number, `no`.
    pub fn serial(&self) -> u64 {
        self.blob.serial()
    }

    /// Its `nextUpdate` (`YYYY-MM-DD`).
    pub fn next_update(&self) -> &str {
        self.blob.next_update()
    }

    /// The signing chain it verified under, for its revocation check.
    pub fn signing_chain(&self) -> &SigningChain {
        &self.chain
    }
}

/// The floor that binds at `now`, if any.
fn floor_at(st: &State, now: u64) -> Option<u64> {
    st.floor.filter(|(_, until)| now < *until).map(|(s, _)| s)
}

impl AttestationTrustStore {
    /// Verify a BLOB at `now` as [`Self::load_blob`] does, without holding
    /// it: [`MdsBlob::verify`], current, within the `nextUpdate` ceiling,
    /// and not below the serial floor.
    pub fn verify_blob(&self, jws: &[u8], now: u64) -> Result<VerifiedMdsBlob, MdsError> {
        let anchors: Vec<&[u8]> = self.mds_anchors.iter().map(Vec::as_slice).collect();
        let blob = MdsBlob::verify(jws, &anchors, &self.mds_signer, now)?;
        if !blob.is_current(now) {
            return Err(MdsError::Expired(blob.next_update().to_string()));
        }
        if blob.is_too_far_ahead(now) {
            return Err(MdsError::TooFarAhead(blob.next_update().to_string()));
        }
        if let Some(floor) = floor_at(&self.read(), now)
            && blob.serial() < floor
        {
            return Err(MdsError::NotNewer {
                got: blob.serial(),
                held: floor,
            });
        }
        let chain = SigningChain::from_jws(jws, &anchors, now)?;
        Ok(VerifiedMdsBlob { blob, chain })
    }

    /// Hold a verified BLOB (the serial floor re-checked at `now`, as
    /// another BLOB may have been held since it verified). Returns the serial
    /// held. A BLOB with the held one's serial changes nothing but the
    /// refresh status.
    pub fn hold_blob(&self, verified: VerifiedMdsBlob, now: u64) -> Result<u64, MdsError> {
        let mut st = self.write();
        let serial = verified.blob.serial();
        let floor = floor_at(&st, now);
        if let Some(f) = floor
            && serial < f
        {
            return Err(MdsError::NotNewer {
                got: serial,
                held: f,
            });
        }
        let held = st
            .blob
            .as_ref()
            .filter(|b| b.is_current(now))
            .map(|b| b.serial());
        if held != Some(serial) {
            let until = verified.blob.next_update_end();
            st.floor = match (floor, st.floor) {
                (Some(f), Some((_, old_until))) if f == serial => Some((f, until.max(old_until))),
                _ => Some((serial, until)),
            };
            st.blob = Some(Arc::new(verified.blob));
            st.held_chain = Some(verified.chain);
        }
        st.last_success_at = Some(now);
        st.last_attempt_at = Some(now);
        st.last_error = None;
        st.consecutive_failures = 0;
        Ok(st.blob.as_ref().map_or(serial, |b| b.serial()))
    }

    /// The signing chain of `jws`, validated at `now` to the roots a BLOB
    /// may be signed under. Only the chain: it proves nothing about the
    /// BLOB (use [`Self::verify_blob`] for that); a host reads it for the
    /// CRL URLs to show an operator.
    pub fn mds_signing_chain(&self, jws: &[u8], now: u64) -> Result<SigningChain, MdsError> {
        let anchors: Vec<&[u8]> = self.mds_anchors.iter().map(Vec::as_slice).collect();
        SigningChain::from_jws(jws, &anchors, now)
    }

    /// The signing chain of the BLOB held, if one is.
    pub fn held_signing_chain(&self) -> Option<SigningChain> {
        self.read().held_chain.clone()
    }

    /// Drop the BLOB held — its own signing chain was found revoked —
    /// recording `error` as a failed refresh. Attestations are recorded
    /// unverified (`metadataUnavailable`) until a BLOB is accepted again.
    /// The serial floor stays: a BLOB older than the one dropped is still
    /// refused while the dropped one would have been current.
    pub fn discard_blob(&self, error: impl Into<String>, now: u64) {
        let mut st = self.write();
        st.blob = None;
        st.held_chain = None;
        st.last_attempt_at = Some(now);
        st.last_error = Some(error.into());
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
    }
}
