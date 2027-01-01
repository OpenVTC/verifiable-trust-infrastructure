//! Commit, then reveal (VTI-VOT-061, CONVENTIONS §10.2): while voting is open the board of an open
//! election carries each cast's tag and a commitment to it, and the cast itself, with the random
//! value committed with, only once the election may be disclosed.
//!
//! A nonce kept back is what hides a cast whose content can be guessed, so it is never logged. No
//! comparison here is constant-time: both sides are on the board, or about to be.

use rand::RngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    election::frame,
    rules::{RuleError, digest_multibase},
};

const DOMAIN: &[u8] = b"vti/vote/commit/v1\0";

/// The random value one cast is committed with: 32 bytes, for that cast alone. **Secret** until
/// the cast is revealed.
#[derive(Clone)]
pub struct Nonce(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for Nonce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Nonce(<redacted>)")
    }
}

impl Nonce {
    /// A fresh one, from the operating system.
    #[must_use]
    pub fn generate() -> Self {
        let mut n = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(n.as_mut_slice());
        Self(n)
    }

    /// As a `revealedCast` entry carries it, multibase base58btc. **Secret** until then.
    #[must_use]
    pub fn to_text(&self) -> String {
        multibase::encode(multibase::Base::Base58Btc, self.0.as_slice())
    }

    /// The inverse of [`Self::to_text`]; `None` for anything but 32 bytes in base58btc.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        // 32 bytes are at most 45 characters; longer texts take long to decode.
        if text.len() > 64 {
            return None;
        }
        let (base, bytes) = multibase::decode(text).ok()?;
        let bytes = Zeroizing::new(bytes);
        if base != multibase::Base::Base58Btc {
            return None;
        }
        let mut n = Zeroizing::new([0u8; 32]);
        if bytes.len() != n.len() {
            return None;
        }
        n.copy_from_slice(&bytes);
        Some(Self(n))
    }
}

/// The `commitment` of a `committedCast` entry: to `cast`, exactly as admitted, with `nonce`.
///
/// # Errors
/// [`RuleError::Serialization`] if the cast cannot be canonicalized.
pub fn commit(cast: &Value, nonce: &Nonce) -> Result<String, RuleError> {
    let jcs = serde_json_canonicalizer::to_vec(cast)
        .map_err(|e| RuleError::Serialization(e.to_string()))?;
    // Sized up front, so that no copy of the nonce is left behind by a reallocation.
    let mut input = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 8 + 32 + 8 + jcs.len()));
    input.extend_from_slice(DOMAIN);
    frame(&mut input, nonce.0.as_slice());
    frame(&mut input, &jcs);
    Ok(digest_multibase(&Sha256::digest(input.as_slice()).into()))
}

/// Why a `revealedCast` entry does not open a `committedCast` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RevealError {
    #[error("the entry it names is not a committedCast")]
    NotCommitted,
    #[error("it is not a revealedCast entry")]
    NotARevealedCast,
    #[error("it names another entry")]
    OtherEntry,
    #[error("its nonce is not 32 bytes, multibase base58btc")]
    NonceInvalid,
    #[error("its cast's tag is not the committed entry's")]
    TagMismatch,
    #[error("its cast and nonce do not give the committed entry's commitment")]
    CommitmentMismatch,
}

/// Whether `revealed`, a board's `revealedCast` entry, opens `committed`, the entry at `leaf`.
///
/// That the commitment opens says nothing of the cast: whoever counts it admits it again, as a
/// `cast` entry is (CONVENTIONS §3.7).
///
/// # Errors
/// The first check that fails.
pub fn check_reveal(leaf: u64, committed: &Value, revealed: &Value) -> Result<(), RevealError> {
    if committed["kind"] != "committedCast" {
        return Err(RevealError::NotCommitted);
    }
    if revealed["kind"] != "revealedCast" {
        return Err(RevealError::NotARevealedCast);
    }
    if revealed["leafIndex"].as_u64() != Some(leaf) {
        return Err(RevealError::OtherEntry);
    }
    let nonce = revealed["nonce"]
        .as_str()
        .and_then(Nonce::from_text)
        .ok_or(RevealError::NonceInvalid)?;
    let cast = &revealed["cast"];
    let tag = cast["tag"].as_str().ok_or(RevealError::TagMismatch)?;
    if committed["tag"].as_str() != Some(tag) {
        return Err(RevealError::TagMismatch);
    }
    let recomputed = commit(cast, &nonce).map_err(|_| RevealError::CommitmentMismatch)?;
    if committed["commitment"].as_str() != Some(recomputed.as_str()) {
        return Err(RevealError::CommitmentMismatch);
    }
    Ok(())
}
