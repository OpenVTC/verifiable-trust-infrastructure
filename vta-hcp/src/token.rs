//! HCP access tokens: opaque, 256-bit, hashed at rest (hcp.md §4.2, §11
//! decision 5).
//!
//! - **Opaque.** A token is 32 bytes from `rand`'s thread-local CSPRNG
//!   (seeded from the OS), base64url without padding. It encodes nothing; the
//!   grant is found by its hash.
//! - **Hashed at rest.** Only [`TokenHash`] (SHA-256) is ever stored, in the
//!   `hcp_tokens` keyspace, which is excluded from backup: a token hash is
//!   never restored (§10).
//! - **Never logged.** [`AccessToken`] holds the plaintext in
//!   [`Zeroizing`], has a redacting `Debug`, and implements neither `Display`
//!   nor `Serialize`. The one place the plaintext goes out is the
//!   `hcp/grants/request` response, through [`AccessToken::expose`]; the
//!   accepted-document store and the idempotency cache keep a digest, not the
//!   token (§3, "Retained copies"; checked by A8's census).
//! - **Lives with its grant.** A token has no lifetime of its own:
//!   `tokenExpiresAt` is the grant's `expiresAt` (§11 decision 21), and a grant
//!   may hold several live tokens, one per response a resubmission within the
//!   hour was given (§5.2).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Entropy of a minted token, in bytes (256 bits).
pub const TOKEN_BYTES: usize = 32;

/// An HCP access token in plaintext: minted for a response, or as presented
/// in a request's `accessToken`.
///
/// Zeroized on drop; `Debug` prints `AccessToken(<redacted>)`. Not `Clone`,
/// so a copy of the plaintext is a visible act.
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// Mint a fresh token: [`TOKEN_BYTES`] from the thread-local CSPRNG, base64url without
    /// padding.
    #[must_use]
    pub fn mint() -> Self {
        let mut raw = Zeroizing::new([0u8; TOKEN_BYTES]);
        rand::fill(&mut raw[..]);
        Self(Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..])))
    }

    /// Wrap a token as a request presented it (`accessToken`, carried
    /// unchanged). Nothing is checked here: an unknown token is found unknown
    /// by its hash, in the per-request check.
    #[must_use]
    pub fn presented(token: &str) -> Self {
        Self(Zeroizing::new(token.to_owned()))
    }

    /// The SHA-256 of the token's octets: the only form the VTA stores.
    #[must_use]
    pub fn hash(&self) -> TokenHash {
        TokenHash(Sha256::digest(self.0.as_bytes()).into())
    }

    /// The plaintext, for the one place it leaves: the `accessToken` member of
    /// the `hcp/grants/request` response. Never log it, store it or hand it to
    /// a model (HCP 10.5).
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(<redacted>)")
    }
}

/// SHA-256 of an [`AccessToken`]: the key of its row in `hcp_tokens`.
///
/// Not a secret (a preimage of 256 random bits is out of reach), so `Debug`
/// prints it, in hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// The hash's 32 octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hex, the form a store key and an audit `accessTokenDigest`
    /// carry.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TokenHash({})", self.to_hex())
    }
}
