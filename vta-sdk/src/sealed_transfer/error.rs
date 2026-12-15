//! Errors for the sealed transfer module.

use thiserror::Error;

/// Errors produced by sealed-transfer operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SealedTransferError {
    #[error("hpke error: {0}")]
    Hpke(String),

    #[error("cbor encode error: {0}")]
    CborEncode(String),

    #[error("cbor decode error: {0}")]
    CborDecode(String),

    #[error("base64 decode error: {0}")]
    Base64(String),

    #[error("armor parse error: {0}")]
    Armor(String),

    #[error("crc24 mismatch: expected {expected:06x}, got {got:06x}")]
    Crc24Mismatch { expected: u32, got: u32 },

    #[error("invalid wire format: {0}")]
    Wire(String),

    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),

    /// A consumer that asked for one suite was handed a bundle under an older
    /// one: opening it would let a relay downgrade the transfer.
    #[error(
        "sealed-transfer downgrade refused: asked for a version {asked} bundle, got version {got}"
    )]
    Downgrade { asked: u8, got: u8 },

    /// A producer whose floor is above the suite a recipient offers refuses
    /// to seal rather than sealing under a weaker one.
    #[error(
        "sealed-transfer suite below this producer's minimum: version {got}, minimum {minimum}"
    )]
    BelowMinimumVersion { minimum: u8, got: u8 },

    /// A v1 (X25519) open was handed a v2 (X-Wing) bundle: only an X-Wing
    /// secret opens it. Says only what the bundle is, never what a request
    /// asked for — a published-key recipient made no request, and a consumer
    /// that asked for v1 and got v2 was sealed to some other key.
    #[error(
        "this bundle is sealed with the post-quantum suite (version 2, X-Wing), and an X25519 \
         (version 1) secret does not open it. Open it with an X-Wing secret: open_bundle_v2, \
         or open_bundle_by_version with the X-Wing secret; for the answer to your own request, \
         open_requested_bundle(seed, RequestedSuite::V2, ..) or \
         SignedEphemeralRequest::open_bundle. If your request asked for version 1, this \
         bundle was not sealed to it"
    )]
    PostQuantumBundle,

    /// A v1 (X25519) open was handed a v3 (ML-KEM-1024) bundle: only an
    /// ML-KEM-1024 secret opens it. As [`Self::PostQuantumBundle`], it says
    /// only what the bundle is.
    #[error(
        "this bundle is sealed with the post-quantum suite (version 3, ML-KEM-1024), and an \
         X25519 (version 1) secret does not open it. Open it with an ML-KEM-1024 secret: \
         open_bundle_v3, or open_bundle_by_version with the ML-KEM-1024 secret; for the answer \
         to your own request, open_requested_bundle(seed, RequestedSuite::V3, ..) or \
         SignedEphemeralRequest::open_bundle. If your request asked for version 1, this bundle \
         was not sealed to it"
    )]
    MlKem1024Bundle,

    #[error("missing chunk(s) for bundle: have {have}, expected {expected}")]
    MissingChunks { have: usize, expected: usize },

    #[error("duplicate chunk index {0}")]
    DuplicateChunk(u16),

    #[error("chunk header mismatch: {0}")]
    ChunkMismatch(String),

    #[error("digest mismatch: expected {expected}, got {got}")]
    DigestMismatch { expected: String, got: String },

    #[error("nonce store: bundle_id already used")]
    NonceReplay,

    #[error("nonce store error: {0}")]
    NonceStore(String),

    #[error("missing producer assertion in chunk 0")]
    MissingAssertion,

    #[error("producer pubkey mismatch (chunk 0 declared {declared}, expected {expected})")]
    ProducerMismatch { declared: String, expected: String },

    #[error("assertion verification failed: {0}")]
    AssertionVerification(String),

    #[error(
        "producer uses PinnedOnly assertion but no expect_digest was supplied — \
         PinnedOnly has no in-band integrity anchor, so the OOB digest MUST be \
         pinned. Either use a DidSigned or Attested producer, or call \
         open_bundle with the digest communicated out-of-band."
    )]
    PinnedOnlyRequiresDigest,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

impl SealedTransferError {
    pub(crate) fn hpke<E: std::fmt::Display>(e: E) -> Self {
        Self::Hpke(e.to_string())
    }
}
