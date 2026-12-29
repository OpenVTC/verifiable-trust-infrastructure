//! Register the rustls `aws-lc-rs` `CryptoProvider` as the process-wide
//! default.
//!
//! `tonic 0.12.x` (pulled in transitively via
//! `affinidi-did-resolver-cache-sdk`) hardcodes `features = ["ring"]` on
//! `tokio-rustls`, which propagates the `ring` cargo feature to `rustls
//! 0.23`. When a binary *also* links the `aws_lc_rs` backend — the
//! workspace default, dragged in via `kube`, `jsonwebtoken`,
//! reqwest-rustls, … — `rustls 0.23` ends up with two backends compiled in
//! and cannot auto-select one. The first call to `ClientConfig::builder()`
//! then panics with `no process-level CryptoProvider available`, which
//! happens *before any network connection is made* (e.g. when
//! `kube-client` initialises its HTTP client for the k8s-secrets backend).
//!
//! Every binary must call [`install_default_crypto_provider`] once at the
//! very top of `main()`, before any async runtime or TLS object is created.
//! This mirrors [`crate::keyring_init::install_default_store`].
//!
//! Note this is distinct from `jsonwebtoken`'s own `CryptoProvider`
//! (`jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER`), which governs JWT
//! signing — pinning that one does nothing for the rustls TLS panic.

/// The key-exchange groups every outbound TLS connection offers, in order of
/// preference: the hybrid X25519MLKEM768 (RFC 10024) first, so a server that
/// supports it negotiates a post-quantum key exchange and a recorded session
/// cannot be decrypted later by a quantum-capable adversary; then the
/// classical groups, for servers that have not moved.
///
/// Set explicitly rather than inherited: whether rustls puts the hybrid
/// first depends on its `prefer-post-quantum` feature, which this workspace
/// only receives through feature unification with whatever else depends on
/// rustls (post-quantum-vta design note, §5.5).
pub fn preferred_kx_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519, X25519MLKEM768};
    vec![X25519MLKEM768, X25519, SECP256R1, SECP384R1]
}

/// The `aws-lc-rs` provider with [`preferred_kx_groups`].
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::CryptoProvider {
        kx_groups: preferred_kx_groups(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    }
}

/// Install the `aws-lc-rs` rustls `CryptoProvider` as the process default,
/// with the post-quantum hybrid key exchange preferred ([`provider`]).
/// `reqwest` and every other client built through `ClientConfig::builder()`
/// takes its groups from here.
///
/// Idempotent: if a default provider is already installed (by a dependency
/// or a previous call) the redundant install is ignored, so this is safe to
/// call unconditionally for every build configuration. Returns `true` if
/// this call installed the provider, `false` if one was already present.
pub fn install_default_crypto_provider() -> bool {
    provider().install_default().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn the_hybrid_post_quantum_group_is_offered_first() {
        let groups: Vec<NamedGroup> = provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    /// Clients that build their own provider (the AWS SDK's
    /// `aws-smithy-http-client`) call `aws_lc_rs::default_provider()`, whose
    /// order follows rustls's `prefer-post-quantum` feature. The workspace
    /// declares that feature, so they prefer the hybrid too.
    #[test]
    fn the_library_default_provider_also_prefers_the_hybrid() {
        let first = rustls::crypto::aws_lc_rs::default_provider().kx_groups[0].name();
        assert_eq!(first, NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn the_provider_is_otherwise_aws_lc_rs() {
        let ours = provider();
        let base = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(ours.cipher_suites.len(), base.cipher_suites.len());
        assert!(ours.fips() == base.fips());
    }
}
