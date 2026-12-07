//! A WebAuthn relying party: passkey registration and authentication
//! ceremonies (WebAuthn L3 §7.1, §7.2), with the credential record they
//! produce and check.
//!
//! ```text
//! start_passkey_registration   → CreationChallengeResponse (to the browser) + PasskeyRegistration (parked)
//! ceremony::take               ← the host's store                          → Taken<record>
//! finish_registration          ← Taken + RegisterPublicKeyCredential       → Passkey (stored)
//! start_passkey_authentication → RequestChallengeResponse  (to the browser) + PasskeyAuthentication (parked)
//! ceremony::take               ← the host's store                          → Taken<record>
//! finish_authentication        ← Taken + PublicKeyCredential               → AuthenticationResult
//! ```
//!
//! Credential algorithms: EdDSA over Ed25519 (COSE -8), ES256 (-7), RS256
//! (-257), verified with aws-lc-rs. RS256 is verified for credentials
//! already registered but offered to none: [`DEFAULT_ALGORITHMS`] are ES256
//! and EdDSA, and a registration finishes only with an algorithm its
//! ceremony offered. Every ceremony requires user
//! verification by default. Attestation is asked for as
//! [`AttestationConveyance`] says (`"none"` unless a host asks otherwise),
//! checked, and recorded — never required: see [Attestation](#attestation).
//!
//! ## What a finish checks
//!
//! Registration (§7.1): `type` is `public-key`; `clientDataJSON` `type` is
//! `webauthn.create`, its challenge is the state's (constant time), its
//! origin is the relying party's, it is not cross-origin; the attestation
//! object parses within bounds; `rpIdHash` is SHA-256 of the RP ID; UP is set;
//! UV is set; BS is not set without BE; attested credential data is present,
//! its id is 1–1023 bytes and equals `rawId` (and `id`); the key is a valid
//! `COSE_Key` (an Ed25519 point canonically encoded and not of small order,
//! a P-256 point on the curve, an RSA modulus of 2048–8192 bits) of an
//! algorithm the ceremony offered; the credential is not in
//! `excludeCredentials`; the attestation statement meets the policy.
//!
//! Authentication (§7.2): `type` is `public-key`; `id` equals `rawId`; the
//! credential is one the ceremony allowed, and exactly one allowed
//! credential has that id; `clientDataJSON` as above with
//! `webauthn.get`; the authenticator data parses strictly and carries no
//! attested credential; `rpIdHash`; UP; UV; BE/BS consistent, and BE not
//! withdrawn from a credential registered eligible; the signature verifies
//! over `authenticatorData ‖ SHA-256(clientDataJSON)`; the signature
//! counter advanced (unless the authenticator keeps none: both zero).
//!
//! ## Attestation
//!
//! Every statement is checked per WebAuthn L3 §8 and what it established is
//! recorded on the credential as an [`AttestationInfo`]
//! ([`Passkey::attestation_info`]): the trust reached, the format and
//! attestation type, the AAGUID, and — when the chain reaches a trusted
//! root — the authenticator's description and FIDO certification status.
//!
//! Failures come in two kinds, and only one refuses the registration:
//!
//! - **(a) invalid** — the statement is cryptographically wrong or
//!   inconsistent with the authenticator data (bad signature, a certificate
//!   key that is not the credential's, a certificate AAGUID that is not the
//!   authenticator data's, a TPM `certInfo` that does not hash what it
//!   must, a wrong nonce or challenge, a malformed member):
//!   [`WebauthnError::AttestationStatementInvalid`], refused. ECDAA is
//!   refused as [`WebauthnError::AttestationNotSupported`].
//! - **(b) unestablished** — the statement is valid but its chain reaches no
//!   trusted root, there is no or no current FIDO metadata, its certificate
//!   departs from the format's profile (a missing or extra subject
//!   attribute, not version 3, a CA leaf, a critical AAGUID extension, a TPM
//!   AIK without its TCG names), the statement algorithm is one not verified
//!   here (TPM's SHA-1 `RS1`; an unrecognised `alg` skips the signature
//!   check), or the format is deprecated (`android-safetynet`) or unknown
//!   (`compound`): registered, recorded [`AttestationTrust::Unverified`]
//!   with an [`UnverifiedReason`]. FIDO metadata reporting the authenticator
//!   revoked or compromised records it [`AttestationTrust::Untrusted`] and
//!   logs it — whichever root the chain reached — and it is still
//!   registered.
//!
//! The per-format checks are tabled in `attestation/mod.rs`. Trust anchors
//! come from an [`AttestationTrustStore`]
//! ([`RelyingParty::with_attestation_trust`]): the FIDO Metadata Service
//! BLOB ([`mds`], verified to the FIDO MDS3 root embedded as
//! [`mds::FIDO_MDS_ROOT_DER`]) and operator-configured roots. Only the roots
//! of the metadata entry for the authenticator's own AAGUID (or U2F key
//! identifier) vouch for its chain.
//!
//! The legacy `attestation` member records keep (`{"data":"None",…}` or
//! `"Self_"`) is written as before, so a record still loads in a release
//! that predates [`AttestationInfo`]; the new information is a separate
//! `fido_attestation` member, which such a release ignores on load (and drops
//! if it writes the record back).
//!
//! Nothing here decides who may register. A host that wants to reads the
//! same record: [`check_requirement`] tests it against an
//! [`AttestationRequirement`] (`attested`, `configured`, `certified`),
//! re-checking the AAGUID against the metadata held now
//! ([`AttestationTrustStore::recheck`]), so a model revoked since
//! registration stops qualifying.
//!
//! ## Single use, enforced
//!
//! A finish takes its state only as a [`ceremony::Taken`], which only
//! [`ceremony::take`] produces: an atomic read-and-delete from the host's
//! [`ceremony::CeremonyStore`], then the expiry check. A ceremony cannot be
//! finished from a copy still stored, and of two concurrent finishes exactly
//! one gets the state. The one exception is
//! [`RelyingParty::verify_assertion_over_external_challenge`], for a
//! challenge a protocol fixes and whose record the caller consumes.
//!
//! ## What the caller must do
//!
//! - **Credential-id uniqueness (§7.1 step 26)**: before storing a
//!   registered credential, refuse it if its id is already registered —
//!   with any user, in any store holding credentials of this relying party.
//!   The relying party holds no storage and cannot check it; credential ids
//!   are public (they are listed in `allowCredentials`), so without the
//!   check a second registrant can take over the id. An authentication
//!   whose allowed credentials share the presented id is refused
//!   ([`WebauthnError::AmbiguousCredential`]).
//! - **`userHandle` (§7.2 step 6)** is not checked: the stored credential
//!   record (kept in the shape earlier releases wrote) carries no user
//!   handle to check it against. The credential is identified by its id
//!   among the ones the caller allowed, which are the user's own when the
//!   user is known; for a discoverable sign-in the caller maps the id to its
//!   user, which the uniqueness rule above keeps unambiguous.

mod attestation;
mod authenticator_data;
mod base64url;
mod cbor;
pub mod ceremony;
mod client_data;
mod cose;
mod credential;
pub mod crl;
mod error;
pub mod mds;
mod origin;
mod state;
mod trust;
mod wire;

use std::sync::Arc;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

pub use attestation::MAX_ATTESTATION_OBJECT_LEN;
pub use attestation::info::{
    AttestationInfo, AttestationTrust, AttestationType, CertificationLevel, TrustSource,
    UnverifiedReason,
};
pub use attestation::requirement::{
    AttestationRequirement, CertificationFloor, Unmet, check_requirement,
};
pub use authenticator_data::{
    FLAG_AT, FLAG_BE, FLAG_BS, FLAG_ED, FLAG_UP, FLAG_UV, MAX_AUTHENTICATOR_DATA_LEN,
    MAX_CREDENTIAL_ID_LEN,
};
pub use base64url::Base64UrlData;
pub use client_data::MAX_CLIENT_DATA_JSON_LEN;
pub use cose::{CoseAlgorithm, CoseKey};
pub use credential::{AuthenticationResult, CredentialId, Passkey};
pub use error::WebauthnError;
pub use origin::RpOrigin;
pub use state::{PasskeyAuthentication, PasskeyRegistration, UserVerificationPolicy};
pub use trust::{
    AttestationTrustStore, ConfiguredRoot, MdsStatus, MetadataRecheck, TrustRootError,
    VerifiedMdsBlob,
};
pub use wire::{
    AuthenticatorAssertionResponseRaw, AuthenticatorAttestationResponseRaw,
    AuthenticatorSelectionCriteria, CreationChallengeResponse, PUBLIC_KEY, PubKeyCredParams,
    PublicKeyCredential, PublicKeyCredentialCreationOptions, PublicKeyCredentialDescriptor,
    PublicKeyCredentialRequestOptions, RegisterPublicKeyCredential, RelyingPartyEntity,
    RequestChallengeResponse, RequestRegistrationExtensions, UserEntity,
};

use authenticator_data::AuthenticatorData;

/// Advisory timeout sent to the browser, milliseconds.
pub const CEREMONY_TIMEOUT_MS: u32 = 300_000;

/// Challenge length in bytes (WebAuthn L3 §13.4.3: at least 16).
pub const CHALLENGE_LEN: usize = 32;

/// The algorithms [`RelyingParty::start_passkey_registration`] offers:
/// ES256, then EdDSA. RS256 is not offered to new credentials; a stored
/// RS256 credential still authenticates.
pub const DEFAULT_ALGORITHMS: [CoseAlgorithm; 2] = [CoseAlgorithm::Es256, CoseAlgorithm::EdDsa];

/// The largest assertion signature accepted (RSA-8192 is 1024 bytes).
pub const MAX_SIGNATURE_LEN: usize = 1024;

/// A relying-party configuration that cannot work.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid relying party: {0}")]
pub struct RelyingPartyConfigError(
    /// What is wrong.
    pub &'static str,
);

/// A WebAuthn relying party: an RP ID, the one origin ceremonies come from,
/// and the name authenticators show.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    rp_id: String,
    rp_id_hash: [u8; 32],
    rp_name: String,
    origin: RpOrigin,
    attestation_trust: Option<Arc<AttestationTrustStore>>,
}

/// The attestation conveyance a registration asks for (WebAuthn L3 §5.4.7).
///
/// `Direct` asks the authenticator for its attestation statement as made.
/// A browser then shows the user a consent prompt for a **roaming**
/// authenticator (a security key) — Chrome's "see the make and model of your
/// security key" — and may still anonymise or strip it if the user
/// declines. **Platform passkeys** (iCloud Keychain, Google Password Manager,
/// Windows Hello synced passkeys) almost always return `none` whatever is
/// asked. `None` asks for nothing and shows no prompt.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum AttestationConveyance {
    /// No attestation (the browser replaces any with `none`).
    #[default]
    None,
    /// The client may anonymise the statement.
    Indirect,
    /// The authenticator's statement, as made.
    Direct,
}

impl AttestationConveyance {
    /// The WebAuthn `attestation` value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Indirect => "indirect",
            Self::Direct => "direct",
        }
    }
}

impl RelyingParty {
    /// A relying party for `rp_id` serving ceremonies from `origin`.
    ///
    /// `origin`'s host must be `rp_id` or a subdomain of it (WebAuthn L3
    /// §5.1.3: the RP ID is a registrable domain suffix of the origin's
    /// effective domain).
    pub fn new(rp_id: &str, origin: &Url, rp_name: &str) -> Result<Self, RelyingPartyConfigError> {
        if rp_id.is_empty() {
            return Err(RelyingPartyConfigError("empty RP ID"));
        }
        let rp_origin =
            RpOrigin::from_url(origin).ok_or(RelyingPartyConfigError("origin is opaque"))?;
        let host = origin
            .host_str()
            .ok_or(RelyingPartyConfigError("origin has no host"))?
            .to_ascii_lowercase();
        let rp = rp_id.to_ascii_lowercase();
        if host != rp && !host.ends_with(&format!(".{rp}")) {
            return Err(RelyingPartyConfigError(
                "RP ID is not the origin's host or a suffix of it",
            ));
        }
        Ok(Self {
            rp_id_hash: Sha256::digest(rp.as_bytes()).into(),
            rp_id: rp,
            rp_name: rp_name.to_string(),
            origin: rp_origin,
            attestation_trust: None,
        })
    }

    /// Verify attestation chains against `trust` (FIDO metadata and
    /// configured roots). Without it every chain is recorded unverified
    /// ([`UnverifiedReason::TrustNotConfigured`]); statements are checked
    /// (and invalid ones refused) either way.
    pub fn with_attestation_trust(mut self, trust: Arc<AttestationTrustStore>) -> Self {
        self.attestation_trust = Some(trust);
        self
    }

    /// The attestation trust this relying party verifies against.
    pub fn attestation_trust(&self) -> Option<&Arc<AttestationTrustStore>> {
        self.attestation_trust.as_ref()
    }

    /// The RP ID.
    pub fn rp_id(&self) -> &str {
        &self.rp_id
    }

    /// The relying party's display name.
    pub fn rp_name(&self) -> &str {
        &self.rp_name
    }

    /// The origin ceremonies must come from.
    pub fn origin(&self) -> &RpOrigin {
        &self.origin
    }

    // ── Registration ────────────────────────────────────────────────────

    /// Start registering a passkey for `user_id`, offering the
    /// [`DEFAULT_ALGORITHMS`].
    pub fn start_passkey_registration(
        &self,
        user_id: Uuid,
        name: &str,
        display_name: &str,
        exclude_credentials: Option<Vec<CredentialId>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), WebauthnError> {
        self.start_registration(
            user_id,
            name,
            display_name,
            &DEFAULT_ALGORITHMS,
            exclude_credentials,
        )
    }

    /// Start registering a passkey for `user_id`, offering `algorithms` in
    /// that order. Only a credential of one of them can finish. Asks for no
    /// attestation; see [`Self::start_registration_with_attestation`].
    pub fn start_registration(
        &self,
        user_id: Uuid,
        name: &str,
        display_name: &str,
        algorithms: &[CoseAlgorithm],
        exclude_credentials: Option<Vec<CredentialId>>,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), WebauthnError> {
        self.start_registration_with_attestation(
            user_id,
            name,
            display_name,
            algorithms,
            exclude_credentials,
            AttestationConveyance::None,
        )
    }

    /// [`Self::start_registration`], asking for attestation `conveyance`.
    /// What is asked changes nothing at finish: any statement that arrives
    /// is checked and recorded the same way.
    pub fn start_registration_with_attestation(
        &self,
        user_id: Uuid,
        name: &str,
        display_name: &str,
        algorithms: &[CoseAlgorithm],
        exclude_credentials: Option<Vec<CredentialId>>,
        conveyance: AttestationConveyance,
    ) -> Result<(CreationChallengeResponse, PasskeyRegistration), WebauthnError> {
        let challenge = fresh_challenge()?;
        let policy = UserVerificationPolicy::Required;
        let options = PublicKeyCredentialCreationOptions {
            rp: RelyingPartyEntity {
                name: self.rp_name.clone(),
                id: self.rp_id.clone(),
            },
            user: UserEntity {
                id: user_id.as_bytes().to_vec().into(),
                name: name.to_string(),
                display_name: display_name.to_string(),
            },
            challenge: challenge.clone(),
            pub_key_cred_params: algorithms
                .iter()
                .map(|a| PubKeyCredParams {
                    type_: PUBLIC_KEY.to_string(),
                    alg: a.id(),
                })
                .collect(),
            timeout: Some(CEREMONY_TIMEOUT_MS),
            exclude_credentials: exclude_credentials.as_ref().map(|ids| {
                ids.iter()
                    .map(|id| PublicKeyCredentialDescriptor {
                        type_: PUBLIC_KEY.to_string(),
                        id: id.clone(),
                        transports: None,
                    })
                    .collect()
            }),
            authenticator_selection: Some(AuthenticatorSelectionCriteria {
                authenticator_attachment: None,
                resident_key: Some("discouraged".to_string()),
                require_resident_key: false,
                user_verification: Some(policy.as_str().to_string()),
            }),
            attestation: Some(conveyance.as_str().to_string()),
            extensions: Some(RequestRegistrationExtensions {
                credential_protection_policy: Some("userVerificationRequired".to_string()),
                enforce_credential_protection_policy: Some(false),
                uvm: Some(true),
                cred_props: Some(true),
            }),
        };
        let state = PasskeyRegistration {
            challenge,
            algorithms: algorithms.iter().map(|a| a.id()).collect(),
            exclude_credentials: exclude_credentials.unwrap_or_default(),
            user_verification: policy,
        };
        Ok((
            CreationChallengeResponse {
                public_key: options,
            },
            state,
        ))
    }

    /// Finish the registration taken from its store (WebAuthn L3 §7.1): the
    /// new credential's record to store. The ceremony is spent whatever the
    /// outcome.
    pub fn finish_registration<C: ceremony::RegistrationCeremony>(
        &self,
        taken: ceremony::Taken<C>,
        reg: &RegisterPublicKeyCredential,
    ) -> ceremony::Finished<C, Passkey> {
        let record = taken.into_record();
        let result = self.finish_passkey_registration(reg, record.registration());
        ceremony::Finished { record, result }
    }

    pub(crate) fn finish_passkey_registration(
        &self,
        reg: &RegisterPublicKeyCredential,
        state: &PasskeyRegistration,
    ) -> Result<Passkey, WebauthnError> {
        if reg.type_ != PUBLIC_KEY {
            return Err(WebauthnError::Malformed(
                "credential type is not public-key",
            ));
        }
        let cdj = reg.response.client_data_json.as_slice();
        client_data::verify(cdj, "webauthn.create", &state.challenge, &self.origin)?;
        let client_data_hash = Sha256::digest(cdj);

        let att = attestation::AttestationObject::parse(&reg.response.attestation_object)?;
        let auth_data = AuthenticatorData::parse(&att.auth_data_bytes)?;
        self.check_rp_and_flags(&auth_data, state.user_verification)?;

        let cred = auth_data
            .attested
            .as_ref()
            .ok_or(WebauthnError::MissingAttestedCredentialData)?;
        if reg.raw_id.as_slice() != cred.credential_id.as_slice() {
            return Err(WebauthnError::InvalidCredentialId(
                "rawId is not the attested credential id",
            ));
        }
        check_id_matches_raw(&reg.id, &reg.raw_id)?;
        if !state.algorithms.contains(&cred.algorithm.id()) {
            return Err(WebauthnError::AlgorithmNotAllowed);
        }
        if state
            .exclude_credentials
            .iter()
            .any(|x| x.as_slice() == cred.credential_id.as_slice())
        {
            return Err(WebauthnError::CredentialExcluded);
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let (attestation, info) = attestation::verify(
            &att,
            &auth_data,
            &client_data_hash,
            self.attestation_trust.as_deref(),
            now,
        )?;
        Ok(Passkey::new(
            cred.credential_id.clone(),
            cred.key.clone(),
            auth_data.sign_count,
            auth_data.user_verified(),
            auth_data.backup_eligible(),
            auth_data.backup_state(),
            recorded_extensions(auth_data.extensions.as_ref()),
            attestation,
            &att.fmt,
            &info,
        ))
    }

    // ── Authentication ──────────────────────────────────────────────────

    /// Start an authentication any of `credentials` may answer.
    pub fn start_passkey_authentication(
        &self,
        credentials: &[Passkey],
    ) -> Result<(RequestChallengeResponse, PasskeyAuthentication), WebauthnError> {
        let challenge = fresh_challenge()?;
        Ok(self.authentication_over(credentials, challenge))
    }

    /// Start an authentication over a `challenge` the caller chose — one
    /// handed out before the credentials were known. Park the state like
    /// any other; [`Self::finish_authentication`] takes it.
    pub fn start_passkey_authentication_with_challenge(
        &self,
        credentials: &[Passkey],
        challenge: &[u8],
    ) -> (RequestChallengeResponse, PasskeyAuthentication) {
        self.authentication_over(credentials, challenge.to_vec().into())
    }

    /// Finish the authentication taken from its store (WebAuthn L3 §7.2).
    /// On success, apply the result to the stored record with
    /// [`Passkey::update_credential`] and write it back when
    /// [`AuthenticationResult::needs_update`]. The ceremony is spent
    /// whatever the outcome; a record holding no authentication state
    /// ([`ceremony::AuthenticationCeremony::authentication`] is `None`) is
    /// refused ([`WebauthnError::NoAuthenticationState`]).
    pub fn finish_authentication<C: ceremony::AuthenticationCeremony>(
        &self,
        taken: ceremony::Taken<C>,
        cred: &PublicKeyCredential,
    ) -> ceremony::Finished<C, AuthenticationResult> {
        let record = taken.into_record();
        let result = match record.authentication() {
            Some(state) => self.finish_passkey_authentication(cred, state),
            None => Err(WebauthnError::NoAuthenticationState),
        };
        ceremony::Finished { record, result }
    }

    /// Finish an authentication whose challenge was taken from its store
    /// and whose credentials are known only now — a challenge handed out
    /// before the user was. Any of `credentials` may answer; user
    /// verification is required.
    pub fn finish_authentication_over_challenge<C: ceremony::ChallengeCeremony>(
        &self,
        taken: ceremony::Taken<C>,
        credentials: &[Passkey],
        cred: &PublicKeyCredential,
    ) -> ceremony::Finished<C, AuthenticationResult> {
        let record = taken.into_record();
        let (_, state) = self.authentication_over(credentials, record.challenge().to_vec().into());
        let result = self.finish_passkey_authentication(cred, &state);
        ceremony::Finished { record, result }
    }

    /// Verify an assertion over a `challenge` this relying party did not
    /// mint and keeps no state for: one a protocol fixes to bytes of its own
    /// record (task-consent decision 0.2's `webauthn` evidence signs the
    /// decision's challenge). Any of `credentials` may answer; user
    /// verification is required.
    ///
    /// **Single use is the caller's**: nothing here spends the challenge.
    /// Use it only where the record the challenge belongs to is itself
    /// consumed by the answer (a decision slot decided once); for a
    /// challenge the host minted and stores, park it and use
    /// [`Self::finish_authentication_over_challenge`].
    pub fn verify_assertion_over_external_challenge(
        &self,
        credentials: &[Passkey],
        challenge: &[u8],
        cred: &PublicKeyCredential,
    ) -> Result<AuthenticationResult, WebauthnError> {
        let (_, state) = self.authentication_over(credentials, challenge.to_vec().into());
        self.finish_passkey_authentication(cred, &state)
    }

    fn authentication_over(
        &self,
        credentials: &[Passkey],
        challenge: Base64UrlData,
    ) -> (RequestChallengeResponse, PasskeyAuthentication) {
        let policy = UserVerificationPolicy::Required;
        let options = PublicKeyCredentialRequestOptions {
            challenge: challenge.clone(),
            timeout: Some(CEREMONY_TIMEOUT_MS),
            rp_id: self.rp_id.clone(),
            allow_credentials: credentials
                .iter()
                .map(|c| PublicKeyCredentialDescriptor {
                    type_: PUBLIC_KEY.to_string(),
                    id: c.cred_id().clone(),
                    transports: None,
                })
                .collect(),
            user_verification: Some(policy.as_str().to_string()),
        };
        let state = PasskeyAuthentication {
            challenge,
            credentials: credentials.to_vec(),
            user_verification: policy,
            allow_backup_eligible_upgrade: true,
        };
        (
            RequestChallengeResponse {
                public_key: options,
            },
            state,
        )
    }

    pub(crate) fn finish_passkey_authentication(
        &self,
        cred: &PublicKeyCredential,
        state: &PasskeyAuthentication,
    ) -> Result<AuthenticationResult, WebauthnError> {
        if cred.type_ != PUBLIC_KEY {
            return Err(WebauthnError::Malformed(
                "credential type is not public-key",
            ));
        }
        if cred.raw_id.is_empty() || cred.raw_id.len() > MAX_CREDENTIAL_ID_LEN {
            return Err(WebauthnError::InvalidCredentialId("length out of range"));
        }
        check_id_matches_raw(&cred.id, &cred.raw_id)?;
        let mut matching = state
            .credentials
            .iter()
            .filter(|c| c.cred_id().as_slice() == cred.raw_id.as_slice());
        let stored = matching.next().ok_or(WebauthnError::CredentialNotFound)?;
        // Two allowed credentials under one id: which one answered — and so
        // whose key, counter and user — is undecidable. The registration
        // sites' uniqueness check (§7.1 step 26) should make this
        // unreachable; refusing keeps it so if one is missed.
        if matching.next().is_some() {
            return Err(WebauthnError::AmbiguousCredential);
        }

        let r = &cred.response;
        client_data::verify(
            &r.client_data_json,
            "webauthn.get",
            &state.challenge,
            &self.origin,
        )?;
        let auth_data = AuthenticatorData::parse(&r.authenticator_data)?;
        if auth_data.attested.is_some() {
            return Err(WebauthnError::Malformed(
                "attested credential data in an assertion",
            ));
        }
        self.check_rp_and_flags(&auth_data, state.user_verification)?;
        if stored.backup_eligible() && !auth_data.backup_eligible() {
            return Err(WebauthnError::BackupEligibilityChanged);
        }
        if !stored.backup_eligible()
            && auth_data.backup_eligible()
            && !state.allow_backup_eligible_upgrade
        {
            return Err(WebauthnError::BackupEligibilityChanged);
        }

        if r.signature.len() > MAX_SIGNATURE_LEN {
            return Err(WebauthnError::Malformed("signature too large"));
        }
        let key = stored
            .public_key()
            .ok_or(WebauthnError::UnsupportedAlgorithm)?;
        key.validate()?;
        let signed = [
            r.authenticator_data.as_slice(),
            &Sha256::digest(r.client_data_json.as_slice())[..],
        ]
        .concat();
        key.verify(&signed, &r.signature)?;

        // §7.2 / §6.1.1: a counter that does not advance means a
        // possible clone, unless the authenticator keeps none (both zero).
        let (new, old) = (auth_data.sign_count, stored.counter());
        if (new != 0 || old != 0) && new <= old {
            return Err(WebauthnError::CredentialPossibleCompromise);
        }

        let be = auth_data.backup_eligible();
        let bs = auth_data.backup_state();
        Ok(AuthenticationResult {
            cred_id: stored.cred_id().clone(),
            needs_update: new > old
                || bs != stored.backup_state()
                || (be && !stored.backup_eligible()),
            user_verified: auth_data.user_verified(),
            backup_state: bs,
            backup_eligible: be,
            counter: new,
        })
    }

    fn check_rp_and_flags(
        &self,
        auth_data: &AuthenticatorData,
        policy: UserVerificationPolicy,
    ) -> Result<(), WebauthnError> {
        if aws_lc_rs::constant_time::verify_slices_are_equal(
            &auth_data.rp_id_hash,
            &self.rp_id_hash,
        )
        .is_err()
        {
            return Err(WebauthnError::InvalidRPIDHash);
        }
        if !auth_data.user_present() {
            return Err(WebauthnError::UserNotPresent);
        }
        if policy.requires_uv() && !auth_data.user_verified() {
            return Err(WebauthnError::UserNotVerified);
        }
        if auth_data.backup_state() && !auth_data.backup_eligible() {
            return Err(WebauthnError::InconsistentBackupFlags);
        }
        Ok(())
    }
}

fn fresh_challenge() -> Result<Base64UrlData, WebauthnError> {
    let mut c = vec![0u8; CHALLENGE_LEN];
    aws_lc_rs::rand::fill(&mut c).map_err(|_| WebauthnError::Random)?;
    Ok(c.into())
}

/// `id` is `rawId` in base64url (WebAuthn L3 §5.1: `id` is
/// `base64url(rawId)`). Compared as bytes, so a padded or standard-alphabet
/// encoding of the same id passes.
fn check_id_matches_raw(id: &str, raw_id: &Base64UrlData) -> Result<(), WebauthnError> {
    match base64url::decode_lenient(id) {
        Some(b) if b == raw_id.as_slice() => Ok(()),
        _ => Err(WebauthnError::InvalidCredentialId("id is not rawId")),
    }
}

/// The `extensions` member recorded on a new credential: whether the
/// authenticator reported `credProtect`, in the form stored records
/// already carry.
fn recorded_extensions(ext: Option<&ciborium::Value>) -> Value {
    let cred_protect = ext
        .and_then(cbor::map_entries)
        .and_then(|m| cbor::get_text(m, "credProtect"))
        .and_then(cbor::as_i64)
        .and_then(|level| match level {
            1 => Some("userVerificationOptional"),
            2 => Some("userVerificationOptionalWithCredentialIDList"),
            3 => Some("userVerificationRequired"),
            _ => None,
        })
        .map_or(json!("Ignored"), |p| json!({ "Set": p }));
    json!({
        "cred_protect": cred_protect,
        "hmac_create_secret": "NotRequested",
        "appid": "NotRequested",
        "cred_props": "Ignored",
    })
}
