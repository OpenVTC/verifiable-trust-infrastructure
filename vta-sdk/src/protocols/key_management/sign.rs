use serde::{Deserialize, Serialize};

/// Signing algorithms supported by the VTA sign-request protocol.
/// Signing algorithms, spelled as the IANA JOSE registry spells them —
/// which is what the canonical `keys/_shared/0.1/sign-algorithm` enumeration
/// publishes. The pre-fold lowercase forms are accepted on intake so a producer
/// written against them keeps working while it migrates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[non_exhaustive]
pub enum SignAlgorithm {
    /// Ed25519 / EdDSA signing.
    #[serde(rename = "EdDSA", alias = "eddsa")]
    EdDSA,
    /// ECDSA with P-256 / ES256 signing.
    #[serde(rename = "ES256", alias = "es256")]
    ES256,
    /// ML-DSA-44 (FIPS 204), pure, empty context (RFC 9964), by an ML-DSA-44
    /// key.
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// ML-DSA-65 (FIPS 204), pure, empty context (RFC 9964), by an ML-DSA-65
    /// key.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), pure, empty context (RFC 9964), by an ML-DSA-87
    /// key. Listed from `keys/_shared/0.3` on, so only `keys/sign/0.3` and
    /// `keys/sign-jws/0.3` carry it; the earlier versions' schemas do not.
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

impl SignAlgorithm {
    /// The algorithm a key of `key_type` signs with, if the VTA signs with
    /// keys of that type. The key alone decides it (RFC 8725 §2.1).
    ///
    /// `ML-DSA-87` is listed only from `keys/_shared/0.3` on: a door at an
    /// earlier version refuses an ML-DSA-87 key rather than answer with it
    /// ([`Self::listed_before_keys_shared_0_3`]).
    #[must_use]
    pub fn for_key_type(key_type: &crate::keys::KeyType) -> Option<Self> {
        use crate::keys::KeyType;
        match key_type {
            KeyType::Ed25519 => Some(Self::EdDSA),
            KeyType::P256 => Some(Self::ES256),
            KeyType::MlDsa44 => Some(Self::MlDsa44),
            KeyType::MlDsa65 => Some(Self::MlDsa65),
            KeyType::MlDsa87 => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Whether the `sign-algorithm` enumeration of `keys/_shared/0.1` and
    /// `0.2` lists this algorithm — what `keys/sign` and `keys/sign-jws` before
    /// `0.3` may carry. `ML-DSA-87` arrived with `keys/_shared/0.3`.
    #[must_use]
    pub fn listed_before_keys_shared_0_3(&self) -> bool {
        !matches!(self, Self::MlDsa87)
    }

    /// The signing core's name for this algorithm.
    #[must_use]
    pub fn core(&self) -> vta_signing::Algorithm {
        match self {
            Self::EdDSA => vta_signing::Algorithm::EdDsa,
            Self::ES256 => vta_signing::Algorithm::Es256,
            Self::MlDsa44 => vta_signing::Algorithm::MlDsa44,
            Self::MlDsa65 => vta_signing::Algorithm::MlDsa65,
            Self::MlDsa87 => vta_signing::Algorithm::MlDsa87,
        }
    }
}

// The framing a signature over bytes the VTA cannot inspect carries, and the
// domain a signing request states, are the signing core's: one definition for
// the VTA and for a service that signs with its own keys.
pub use vta_signing::framing::{OPAQUE_SIGNING_DOMAIN_V1, SigningDomain, opaque_signing_input};

/// Body of a sign-request message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct SignRequestBody {
    /// Key ID to sign with. Must be **active**, and the consumer enforces the
    /// caller's authority over it — this is not merely a caller-side
    /// precondition.
    ///
    /// Because the VTA signs the bytes it is given without inspecting them,
    /// *which keys a caller may name* is the whole of the authorization story,
    /// so callers reasoning about identity separation depend on it. The
    /// guarantee, in order: the caller must be authorized in the key's context;
    /// the context's `signable_keys` policy must permit the key (binding even a
    /// super-admin); and a key with no context is super-admin-only.
    ///
    /// **Scoped per context, not per key id** — holding a context authorizes
    /// every key in it, so a signer acting for several identities needs a
    /// context each. See `docs/02-vta/integration-guide.md` §"What authorizes a
    /// sign request".
    #[serde(rename = "keyId", alias = "key_id")]
    pub key_id: String,
    /// `keys/*` 0.2: the owner whose namespace `keyId` is looked up in, where
    /// that is not the caller's own (`keys/_shared/0.2` CONVENTIONS §6.3).
    /// Absent, a name that is not a DID URL resolves in the caller's own
    /// namespace and nowhere else. Grants nothing. Never sent on 0.1.
    #[serde(default, rename = "keyOwner", skip_serializing_if = "Option::is_none")]
    pub key_owner: Option<String>,
    /// Base64url-encoded payload bytes to sign.
    pub payload: String,
    /// Signing algorithm to use (must match the key type).
    pub algorithm: SignAlgorithm,
}

/// Body of a sign-result message.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "camelCase")]
pub struct SignResultBody {
    /// Key ID that was used.
    #[serde(rename = "keyId", alias = "key_id")]
    pub key_id: String,
    /// Base64url-encoded signature bytes.
    pub signature: String,
    /// Algorithm used.
    pub algorithm: SignAlgorithm,
}

impl std::fmt::Display for SignAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignAlgorithm::EdDSA => write!(f, "eddsa"),
            SignAlgorithm::ES256 => write!(f, "es256"),
            SignAlgorithm::MlDsa44 => write!(f, "ml-dsa-44"),
            SignAlgorithm::MlDsa65 => write!(f, "ml-dsa-65"),
            SignAlgorithm::MlDsa87 => write!(f, "ml-dsa-87"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyType;

    /// Every algorithm serialises to a value the pinned `keys/sign` schemas
    /// list (`keys/_shared` `sign-algorithm`), so the VTA never answers with
    /// one its own response schema refuses.
    #[test]
    fn every_algorithm_is_in_the_pinned_sign_schema_enum() {
        for bundle in [
            include_str!("../../../../vti-specs-core/trust-tasks/keys/sign/0.1.bundle.json"),
            include_str!("../../../../vti-specs-core/trust-tasks/keys/sign/0.2.bundle.json"),
            include_str!("../../../../vti-specs-core/trust-tasks/keys/sign-jws/0.2.bundle.json"),
        ] {
            for algorithm in [
                SignAlgorithm::EdDSA,
                SignAlgorithm::ES256,
                SignAlgorithm::MlDsa44,
                SignAlgorithm::MlDsa65,
            ] {
                let wire = serde_json::to_string(&algorithm).unwrap();
                assert!(bundle.contains(&wire), "{wire} is not in a pinned schema");
                assert_eq!(
                    serde_json::from_str::<SignAlgorithm>(&wire).unwrap(),
                    algorithm
                );
                assert_eq!(algorithm.core().jose_name(), wire.trim_matches('"'));
            }
            // ML-DSA-87 arrived with `keys/_shared/0.3`: no earlier version
            // lists it, so an earlier door refuses it rather than answer with it.
            assert!(!bundle.contains("ML-DSA-87"));
            assert!(!SignAlgorithm::MlDsa87.listed_before_keys_shared_0_3());
        }
    }

    /// `keys/sign/0.3` and `keys/sign-jws/0.3` list every algorithm, ML-DSA-87
    /// included (`keys/_shared/0.3`).
    #[test]
    fn every_algorithm_is_in_the_0_3_sign_schema_enums() {
        for bundle in [
            include_str!("../../../../vti-specs-core/trust-tasks/keys/sign/0.3.bundle.json"),
            include_str!("../../../../vti-specs-core/trust-tasks/keys/sign-jws/0.3.bundle.json"),
        ] {
            for algorithm in [
                SignAlgorithm::EdDSA,
                SignAlgorithm::ES256,
                SignAlgorithm::MlDsa44,
                SignAlgorithm::MlDsa65,
                SignAlgorithm::MlDsa87,
            ] {
                let wire = serde_json::to_string(&algorithm).unwrap();
                assert!(bundle.contains(&wire), "{wire} is not in a 0.3 schema");
                assert_eq!(algorithm.core().jose_name(), wire.trim_matches('"'));
            }
        }
    }

    #[test]
    fn the_key_decides_the_algorithm() {
        assert_eq!(
            SignAlgorithm::for_key_type(&KeyType::MlDsa44),
            Some(SignAlgorithm::MlDsa44)
        );
        assert_eq!(
            SignAlgorithm::for_key_type(&KeyType::MlDsa65),
            Some(SignAlgorithm::MlDsa65)
        );
        assert_eq!(
            SignAlgorithm::for_key_type(&KeyType::P256),
            Some(SignAlgorithm::ES256)
        );
        assert_eq!(
            SignAlgorithm::for_key_type(&KeyType::MlDsa87),
            Some(SignAlgorithm::MlDsa87)
        );
        assert_eq!(SignAlgorithm::for_key_type(&KeyType::X25519), None);
    }
}
