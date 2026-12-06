//! The Data Integrity cryptosuites VTI accepts when it verifies a proof.
//!
//! Every VTI verifier checks a proof and then applies its policy to the
//! document the proof is attached to. It accepts only the cryptosuites VTI
//! verifies policy for: the JCS suites, listed in [`ACCEPTED_CRYPTOSUITES`].
//! A proof in any other suite is refused, even one the underlying library
//! implements.
//!
//! `affinidi_data_integrity::VerifyOptions::new()` places no restriction on
//! the suite, so a verifier passes [`verify_options`] instead. A verifier that
//! hands the proof to another library's verifier (one that builds its own
//! options) checks [`is_accepted`] on the proof's suite first.
//!
//! `slhdsa128-jcs-2024` is a JCS suite too, but this workspace builds
//! `affinidi-data-integrity` without SLH-DSA, so it is not listed; a proof in
//! it is set aside as unimplemented, the same as before.

use affinidi_data_integrity::{VerifyOptions, crypto_suites::CryptoSuite};

/// The cryptosuites VTI verifies policy for. A Data Integrity proof in any
/// other suite does not verify.
pub const ACCEPTED_CRYPTOSUITES: &[CryptoSuite] = &[
    CryptoSuite::EddsaJcs2022,
    CryptoSuite::EcdsaJcs2019,
    CryptoSuite::MlDsa44Jcs2024,
];

/// `VerifyOptions` restricted to [`ACCEPTED_CRYPTOSUITES`] — the options
/// every VTI Data Integrity verification starts from.
#[must_use]
pub fn verify_options() -> VerifyOptions {
    VerifyOptions::new().with_allowed_suites(ACCEPTED_CRYPTOSUITES.to_vec())
}

/// Whether `suite` is one of [`ACCEPTED_CRYPTOSUITES`].
#[must_use]
pub fn is_accepted(suite: &CryptoSuite) -> bool {
    ACCEPTED_CRYPTOSUITES.contains(suite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_jcs_suites_are_accepted() {
        for suite in ACCEPTED_CRYPTOSUITES {
            assert!(!suite.is_rdfc(), "{suite} is listed");
        }
        for suite in [CryptoSuite::EddsaRdfc2022, CryptoSuite::MlDsa44Rdfc2024] {
            assert!(!is_accepted(&suite), "{suite} is accepted");
        }
        assert_eq!(verify_options().allowed_suites, ACCEPTED_CRYPTOSUITES);
    }
}
