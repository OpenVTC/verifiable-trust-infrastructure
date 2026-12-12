//! The Data Integrity cryptosuites VTI accepts when it verifies a proof.
//!
//! Every VTI verifier checks a proof and then applies its policy to the
//! document the proof is attached to. It accepts only the cryptosuites VTI
//! verifies policy for: the JCS suites, listed in [`ACCEPTED_CRYPTOSUITES`].
//! A proof in any other suite is refused, even one the underlying library
//! implements — the RDFC suites (`eddsa-rdfc-2022`, `mldsa44-rdfc-2024`,
//! `mldsa65-rdfc-2024`) among them: their signature covers the RDF dataset the
//! JSON expands to, not the JSON every VTI policy reads, so array order and
//! repeated values a policy may act on are not signed.
//!
//! The post-quantum suites are those of W3C Quantum-Resistant Cryptosuites
//! v1.0 (`mldsa44-jcs-2024`, SHA-256 hash data, and `mldsa65-jcs-2024`,
//! SHA-384; both base64url `proofValue`, which a VTA makes for
//! `keys/sign-document/0.4`) and `mldsa87-jcs-2024` (ML-DSA-87 over SHA-512
//! hash data, base58btc `proofValue`), which `affinidi-data-integrity` 0.10.1
//! defines and a VTA makes for `keys/sign-document/0.3`. Each signs with one parameter set, and the
//! verifier refuses a proof whose resolved key is of another
//! (`affinidi_data_integrity`'s key-type check), so the key fixes the suite.
//!
//! `affinidi_data_integrity::VerifyOptions::new()` places no restriction on
//! the suite, so a verifier passes [`verify_options`] instead. A verifier that
//! hands the proof to another library's verifier (one that builds its own
//! options) checks [`is_accepted`] on the proof's suite first.
//!
//! **Retiring a suite without a software change** (VTI-KEY-013): a node
//! names the suites it no longer accepts in configuration and calls
//! [`retire`] once at boot. [`verify_options`] and [`is_accepted`] then leave
//! them out, so every verifier that goes through this module refuses a proof
//! in a retired suite — the moment the operator decides, not when a release
//! ships.
//!
//! `slhdsa128-jcs-2024` is a JCS suite too, but this workspace builds
//! `affinidi-data-integrity` without SLH-DSA, so it is not listed; a proof in
//! it is set aside as unimplemented, the same as before.

use std::sync::RwLock;

use affinidi_data_integrity::{VerifyOptions, crypto_suites::CryptoSuite};

/// The cryptosuites VTI verifies policy for. A Data Integrity proof in any
/// other suite does not verify.
pub const ACCEPTED_CRYPTOSUITES: &[CryptoSuite] = &[
    CryptoSuite::EddsaJcs2022,
    CryptoSuite::EcdsaJcs2019,
    CryptoSuite::MlDsa44Jcs2024,
    CryptoSuite::MlDsa65Jcs2024,
    CryptoSuite::MlDsa87Jcs2024,
];

/// The suites this process has retired ([`retire`]). Empty until a node's
/// configuration names one.
static RETIRED: RwLock<Vec<CryptoSuite>> = RwLock::new(Vec::new());

/// Retire the named suites for this process (VTI-KEY-013): from here on no
/// verifier that goes through this module accepts a proof in one of them.
///
/// Names are the suites' Data Integrity names (`ecdsa-jcs-2019`). Refused,
/// leaving the set unchanged: a name that is not one of
/// [`ACCEPTED_CRYPTOSUITES`] (retiring what is not accepted is a typo that
/// would otherwise look like a retirement), or a list that retires every
/// accepted suite (nothing would verify). Replaces any earlier retirement, so
/// a configuration reload is applied as written.
pub fn retire(names: &[String]) -> Result<(), String> {
    let mut suites = Vec::with_capacity(names.len());
    for name in names {
        let suite = CryptoSuite::try_from(name.as_str())
            .ok()
            .filter(|s| ACCEPTED_CRYPTOSUITES.contains(s))
            .ok_or_else(|| {
                format!(
                    "cannot retire cryptosuite '{name}': it is not one this build accepts ({})",
                    ACCEPTED_CRYPTOSUITES
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?;
        if !suites.contains(&suite) {
            suites.push(suite);
        }
    }
    if ACCEPTED_CRYPTOSUITES.iter().all(|s| suites.contains(s)) {
        return Err("retiring every accepted cryptosuite would leave nothing that verifies".into());
    }
    *RETIRED.write().unwrap_or_else(|e| e.into_inner()) = suites;
    Ok(())
}

/// The suites accepted now: [`ACCEPTED_CRYPTOSUITES`] less any [`retire`]d.
#[must_use]
pub fn accepted() -> Vec<CryptoSuite> {
    let retired = RETIRED.read().unwrap_or_else(|e| e.into_inner());
    ACCEPTED_CRYPTOSUITES
        .iter()
        .filter(|s| !retired.contains(s))
        .copied()
        .collect()
}

/// `VerifyOptions` restricted to the suites [`accepted`] now — the options
/// every VTI Data Integrity verification starts from.
#[must_use]
pub fn verify_options() -> VerifyOptions {
    VerifyOptions::new().with_allowed_suites(accepted())
}

/// Whether `suite` is accepted now: one of [`ACCEPTED_CRYPTOSUITES`] and not
/// [`retire`]d.
#[must_use]
pub fn is_accepted(suite: &CryptoSuite) -> bool {
    ACCEPTED_CRYPTOSUITES.contains(suite)
        && !RETIRED
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(suite)
}

/// Serialises this crate's unit tests that retire a suite or depend on none
/// being retired: retirement is process-wide.
#[cfg(test)]
pub(crate) static TEST_SUITE_POLICY: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_jcs_suites_are_accepted() {
        for suite in ACCEPTED_CRYPTOSUITES {
            assert!(!suite.is_rdfc(), "{suite} is listed");
        }
        for suite in [
            CryptoSuite::EddsaRdfc2022,
            CryptoSuite::MlDsa44Rdfc2024,
            CryptoSuite::MlDsa65Rdfc2024,
        ] {
            assert!(!ACCEPTED_CRYPTOSUITES.contains(&suite), "{suite} is listed");
        }
    }

    /// Every ML-DSA parameter set has its JCS suite listed, so an identity
    /// may bind an `attestation` key of any of them (VTI-KEY-223: a node binds
    /// no key whose cryptosuite it cannot itself use).
    #[test]
    fn every_ml_dsa_parameter_set_has_an_accepted_suite() {
        use affinidi_secrets_resolver::secrets::KeyType;
        for (key_type, suite) in [
            (KeyType::MlDsa44, CryptoSuite::MlDsa44Jcs2024),
            (KeyType::MlDsa65, CryptoSuite::MlDsa65Jcs2024),
            (KeyType::MlDsa87, CryptoSuite::MlDsa87Jcs2024),
        ] {
            assert!(ACCEPTED_CRYPTOSUITES.contains(&suite), "{suite}");
            assert_eq!(suite.compatible_key_types(), [key_type], "{suite}");
        }
    }

    /// One test, holding [`TEST_SUITE_POLICY`], because retirement is
    /// process-wide.
    #[test]
    fn vti_key_013_a_suite_is_retired_by_configuration() {
        let _policy = TEST_SUITE_POLICY.blocking_lock();
        assert_eq!(verify_options().allowed_suites, ACCEPTED_CRYPTOSUITES);

        retire(&["ecdsa-jcs-2019".into()]).unwrap();
        assert!(!is_accepted(&CryptoSuite::EcdsaJcs2019));
        assert!(is_accepted(&CryptoSuite::EddsaJcs2022));
        assert!(
            !verify_options()
                .allowed_suites
                .contains(&CryptoSuite::EcdsaJcs2019)
        );

        // Refused, and the earlier retirement stands.
        assert!(retire(&["eddsa-rdfc-2022".into()]).is_err());
        assert!(retire(&["no-such-suite".into()]).is_err());
        let all: Vec<String> = ACCEPTED_CRYPTOSUITES
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(retire(&all).is_err());
        assert!(!is_accepted(&CryptoSuite::EcdsaJcs2019));

        // A reload with none retired restores the full set.
        retire(&[]).unwrap();
        assert_eq!(verify_options().allowed_suites, ACCEPTED_CRYPTOSUITES);
    }
}
