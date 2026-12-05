//! Why a ceremony failed.

use thiserror::Error;

/// Why a registration or authentication ceremony failed, or could not start.
///
/// Every failure is one of these: malformed or oversized input is
/// [`Malformed`](Self::Malformed), never a panic. The messages are for logs;
/// callers map variants to what they tell a client.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebauthnError {
    /// Input that does not parse, or exceeds a size bound. The tag says which
    /// part.
    #[error("malformed WebAuthn input: {0}")]
    Malformed(&'static str),
    /// `clientDataJSON.type` is not the one this ceremony expects.
    #[error("clientDataJSON.type is not the ceremony's type")]
    InvalidClientDataType,
    /// `clientDataJSON.challenge` is not the challenge this ceremony issued.
    #[error("challenge does not match the ceremony's")]
    MismatchedChallenge,
    /// `clientDataJSON.origin` (or `topOrigin`) is not the relying party's.
    #[error("origin is not the relying party's")]
    InvalidRPOrigin,
    /// `clientDataJSON.crossOrigin` is true: the ceremony ran in a
    /// cross-origin frame, which this relying party never embeds.
    #[error("ceremony ran in a cross-origin context")]
    CredentialCrossOrigin,
    /// `authenticatorData.rpIdHash` is not SHA-256 of the RP ID.
    #[error("rpIdHash does not match the RP ID")]
    InvalidRPIDHash,
    /// The UP flag is not set.
    #[error("user not present")]
    UserNotPresent,
    /// The UV flag is not set and this ceremony requires user verification.
    #[error("user not verified")]
    UserNotVerified,
    /// BS set without BE (WebAuthn L3 §6.1.3: a credential that is not
    /// backup eligible cannot be backed up).
    #[error("backup state set on a credential that is not backup eligible")]
    InconsistentBackupFlags,
    /// A credential registered as backup eligible asserted that it is not
    /// (WebAuthn L3 §6.1.3: BE never changes for a credential).
    #[error("backup eligibility of the credential changed")]
    BackupEligibilityChanged,
    /// A registration whose authenticator data carries no credential.
    #[error("attested credential data missing")]
    MissingAttestedCredentialData,
    /// The credential id is empty or longer than 1023 bytes, or `id`,
    /// `rawId` and the attested credential id disagree.
    #[error("credential id invalid: {0}")]
    InvalidCredentialId(&'static str),
    /// The new credential is in the ceremony's `excludeCredentials`.
    #[error("credential is excluded from this registration")]
    CredentialExcluded,
    /// The credential's key uses an algorithm this crate does not support.
    #[error("unsupported credential algorithm")]
    UnsupportedAlgorithm,
    /// The credential's algorithm is supported but was not offered in this
    /// ceremony's `pubKeyCredParams`.
    #[error("credential algorithm not offered by this ceremony")]
    AlgorithmNotAllowed,
    /// The credential public key is not a valid `COSE_Key` for its algorithm.
    #[error("invalid credential public key: {0}")]
    InvalidCoseKey(&'static str),
    /// An attestation statement format this relying party does not accept.
    #[error("attestation format not supported")]
    AttestationNotSupported,
    /// An attestation statement that is accepted in form but does not verify.
    #[error("attestation statement invalid: {0}")]
    AttestationStatementInvalid(&'static str),
    /// The asserted credential is not one this ceremony allowed.
    #[error("credential not allowed by this ceremony")]
    CredentialNotFound,
    /// More than one allowed credential has the presented id (WebAuthn L3
    /// §7.1 step 26 was not enforced where they were registered).
    #[error("more than one allowed credential has this id")]
    AmbiguousCredential,
    /// The signature counter did not advance (WebAuthn L3 §6.1.1): the
    /// authenticator may have been cloned.
    #[error("signature counter did not advance; credential may be cloned")]
    CredentialPossibleCompromise,
    /// The assertion signature does not verify.
    #[error("signature verification failed")]
    AuthenticationFailure,
    /// The ceremony record holds no authentication state: the ceremony
    /// offered no passkey gesture.
    #[error("the ceremony offered no passkey gesture")]
    NoAuthenticationState,
    /// The system random number generator failed.
    #[error("random number generator failed")]
    Random,
}
