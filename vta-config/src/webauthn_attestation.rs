//! `[webauthn.attestation]` on a VTA: what a passkey verification method's
//! enrolment asks the authenticator for, and the roots its attestation is
//! verified against.
//!
//! Kept in its own module, apart from the rest of `[webauthn]`, so each
//! ceremony's conveyance setting is one field here and the trust half stays
//! the struct the VTC shares ([`vti_passkey::attestation`]).

use serde::{Deserialize, Serialize};
use vti_passkey::attestation::{
    AttestationConfigError, AttestationTrustConfig, MdsConfig, TrustRootConfig,
};
use vti_passkey::{AttestationConveyance, AttestationTrustStore};

/// `[webauthn.attestation]`.
///
/// Attestation is **recorded, never required**: a passkey verification
/// method whose authenticator sent no attestation, or whose chain reaches no
/// trusted root, still enrols. A statement that is cryptographically invalid
/// is refused whatever is configured here. The conveyance settings say what
/// the VTA *asks* for; they never change what it accepts.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct WebauthnAttestationConfig {
    /// The attestation conveyance a passkey verification-method enrolment
    /// asks for: `"none"`, `"indirect"` or `"direct"`. Default `"direct"`.
    ///
    /// Sent as `attestation` in the `vta/passkey-vms/enroll-challenge/0.2`
    /// response (and the REST challenge route), for the wallet to pass to
    /// `navigator.credentials.create`. A 0.1 response carries none — that
    /// version has no member for it — and its wallet chooses. With
    /// `"direct"`, a browser registering a **security key** asks the user's
    /// consent to share its make and model; **platform passkeys** almost
    /// always return no attestation whatever is asked. `"none"` asks for
    /// nothing and shows no prompt.
    pub passkey_vm: AttestationConveyance,
    /// `[webauthn.attestation.mds]`: the FIDO Metadata Service. Unset,
    /// `enabled` is on, except in an enclave (TEE) VTA build, which has no
    /// general egress: there it is off unless `blob_file` (a BLOB the
    /// operator supplies) is set. Set `enabled = false` to trust only
    /// `trust_roots`.
    pub mds: MdsConfig,
    /// `[[webauthn.attestation.trust_roots]]`: further roots, for private or
    /// enterprise authenticators.
    pub trust_roots: Vec<TrustRootConfig>,
}

impl Default for WebauthnAttestationConfig {
    fn default() -> Self {
        Self {
            passkey_vm: AttestationConveyance::Direct,
            mds: MdsConfig::default(),
            trust_roots: Vec::new(),
        }
    }
}

impl WebauthnAttestationConfig {
    /// The trust half, as `vti_passkey` builds a store from it.
    pub fn trust(&self) -> AttestationTrustConfig {
        AttestationTrustConfig::new(self.mds.clone(), self.trust_roots.clone())
    }

    /// The trust store this configuration describes (no BLOB loaded yet),
    /// metadata on when `enabled` is unset. A configured root that cannot be
    /// read is an error. The VTA itself builds it with its build's default
    /// (off in an enclave build) through
    /// [`AttestationTrustConfig::build_store_with_mds_default`].
    pub fn build_store(&self) -> Result<AttestationTrustStore, AttestationConfigError> {
        self.trust().build_store()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(toml_src: &str) -> WebauthnAttestationConfig {
        toml::from_str(toml_src).expect("parses")
    }

    #[test]
    fn passkey_vm_conveyance_defaults_to_direct() {
        assert_eq!(
            WebauthnAttestationConfig::default().passkey_vm,
            AttestationConveyance::Direct
        );
        assert_eq!(parse("").passkey_vm, AttestationConveyance::Direct);
        // A section holding only the trust settings keeps the default.
        let cfg = parse("[mds]\nenabled = false\n");
        assert_eq!(cfg.passkey_vm, AttestationConveyance::Direct);
        assert_eq!(cfg.mds.enabled, Some(false));
    }

    #[test]
    fn passkey_vm_conveyance_can_be_none_or_indirect() {
        assert_eq!(
            parse("passkey_vm = \"none\"").passkey_vm,
            AttestationConveyance::None
        );
        assert_eq!(
            parse("passkey_vm = \"indirect\"").passkey_vm,
            AttestationConveyance::Indirect
        );
    }

    #[test]
    fn an_unknown_conveyance_or_key_is_refused() {
        // `enterprise` is a WebAuthn value the VTA does not ask for: an
        // operator who writes it gets an error, not a silent `none`.
        assert!(
            toml::from_str::<WebauthnAttestationConfig>("passkey_vm = \"enterprise\"").is_err()
        );
        assert!(toml::from_str::<WebauthnAttestationConfig>("passkey_vm = \"Direct\"").is_err());
        assert!(toml::from_str::<WebauthnAttestationConfig>("passkey_vms = \"none\"").is_err());
    }

    #[test]
    fn the_trust_half_is_carried_unchanged() {
        let cfg = parse("passkey_vm = \"none\"\n[mds]\nenabled = false\nrefresh_hours = 6\n");
        let trust = cfg.trust();
        assert_eq!(trust.mds.enabled, Some(false));
        assert_eq!(trust.mds.refresh_hours, 6);
        assert!(trust.trust_roots.is_empty());
        cfg.build_store()
            .expect("no roots, metadata off: a store builds");
    }
}
