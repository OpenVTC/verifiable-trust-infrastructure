//! ML-DSA (FIPS 204) for the three parameter sets, over RustCrypto `ml-dsa`.
//!
//! A private key is its 32-byte seed `ξ` (FIPS 204 `ML-DSA.KeyGen_internal`),
//! which is what the VTA derives and what a JOSE `AKP` key's `priv` carries
//! (RFC 9964). The expanded signing key is built from it for each signature
//! and dropped (zeroized) after.
//!
//! Signatures are pure ML-DSA with an empty context string, the deterministic
//! variant (FIPS 204 §3.4): what RFC 9964 specifies for a JWS, and what an
//! opaque `keys/sign` signature is. Nothing here hashes first (no HashML-DSA).

use ml_dsa::signature::{Keypair, Signer as _, Verifier as _};
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey};
use ml_dsa::{Signature, VerifyingKey};

use crate::{Algorithm, VerifyError};

/// The ML-DSA parameter sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl ParameterSet {
    /// The parameter set an algorithm names, if it is an ML-DSA one.
    pub(crate) fn of(algorithm: Algorithm) -> Option<Self> {
        match algorithm {
            Algorithm::MlDsa44 => Some(Self::MlDsa44),
            Algorithm::MlDsa65 => Some(Self::MlDsa65),
            Algorithm::MlDsa87 => Some(Self::MlDsa87),
            Algorithm::EdDsa | Algorithm::Es256 => None,
        }
    }

    pub(crate) fn algorithm(self) -> Algorithm {
        match self {
            Self::MlDsa44 => Algorithm::MlDsa44,
            Self::MlDsa65 => Algorithm::MlDsa65,
            Self::MlDsa87 => Algorithm::MlDsa87,
        }
    }

    /// The length of an encoded public key (FIPS 204 Table 2).
    pub(crate) fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// The length of a signature (FIPS 204 Table 2).
    #[cfg(test)]
    pub(crate) fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// The multicodec varint of the public key (`mldsa-44-pub` 0x1210,
    /// `mldsa-65-pub` 0x1211, `mldsa-87-pub` 0x1212).
    pub(crate) fn public_codec(self) -> [u8; 2] {
        match self {
            Self::MlDsa44 => [0x90, 0x24],
            Self::MlDsa65 => [0x91, 0x24],
            Self::MlDsa87 => [0x92, 0x24],
        }
    }

    /// The parameter set a public-key multicodec varint names.
    pub(crate) fn from_public_codec(prefix: &[u8]) -> Option<Self> {
        [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
            .into_iter()
            .find(|set| set.public_codec() == prefix)
    }

    /// The encoded public key of the key pair `seed` generates.
    pub(crate) fn public_key(self, seed: &[u8; 32]) -> Vec<u8> {
        match self {
            Self::MlDsa44 => public_key::<MlDsa44>(seed),
            Self::MlDsa65 => public_key::<MlDsa65>(seed),
            Self::MlDsa87 => public_key::<MlDsa87>(seed),
        }
    }

    /// The signature of exactly `message` by the key `seed` generates.
    pub(crate) fn sign(self, seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        match self {
            Self::MlDsa44 => sign::<MlDsa44>(seed, message),
            Self::MlDsa65 => sign::<MlDsa65>(seed, message),
            Self::MlDsa87 => sign::<MlDsa87>(seed, message),
        }
    }

    /// Whether `signature` is `public_key`'s signature over exactly `message`.
    pub(crate) fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), VerifyError> {
        match self {
            Self::MlDsa44 => verify::<MlDsa44>(public_key, message, signature),
            Self::MlDsa65 => verify::<MlDsa65>(public_key, message, signature),
            Self::MlDsa87 => verify::<MlDsa87>(public_key, message, signature),
        }
    }
}

fn signing_key<P: MlDsaParams>(seed: &[u8; 32]) -> SigningKey<P> {
    // Copied straight into the `Seed`, which zeroizes on drop (the crate's
    // `zeroize` feature), as does the expanded key built from it: no plain
    // copy of the seed is left on the stack.
    let mut xi = Seed::default();
    xi.copy_from_slice(seed);
    SigningKey::<P>::from_seed(&xi)
}

fn public_key<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    signing_key::<P>(seed).verifying_key().encode().to_vec()
}

fn sign<P: MlDsaParams>(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    // The deterministic variant with an empty context. `ml-dsa` fails it only
    // for a context longer than 255 bytes, and this one is empty, so `sign`
    // (which panics where `try_sign` would return that error) cannot panic.
    let signature: Signature<P> = signing_key::<P>(seed).sign(message);
    signature.encode().to_vec()
}

fn verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), VerifyError> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| VerifyError::Malformed("public key: wrong length".into()))?;
    let key = VerifyingKey::<P>::decode(&encoded);
    let signature = Signature::<P>::try_from(signature).map_err(|_| VerifyError::Signature)?;
    key.verify(message, &signature)
        .map_err(|_| VerifyError::Signature)
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    const SETS: [ParameterSet; 3] = [
        ParameterSet::MlDsa44,
        ParameterSet::MlDsa65,
        ParameterSet::MlDsa87,
    ];

    /// SHA-256 of the public key `[7; 32]` generates and of its signature over
    /// `MESSAGE`, per parameter set.
    ///
    /// Pinned because a key the VTA derives is a pure function of its seed: a
    /// dependency upgrade that changed key generation would silently change
    /// every derived ML-DSA key. `vta-sdk`'s tests check the same public keys
    /// against the TDK's `affinidi-crypto`.
    const PINS: [(ParameterSet, &str, &str); 3] = [
        (
            ParameterSet::MlDsa44,
            "86c769d3b468de487eb9a09f242f7fa0b997a07ef4ded49627e7bf9539f28b62",
            "90044b7bed182337c19cf8a475744a36d3315d58e4f56ebfa8de784f40050622",
        ),
        (
            ParameterSet::MlDsa65,
            "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa",
            "e5c03ec80ee2ed8c661f274f94008d8281f8f38c49a75e3bba115b3f46ebcdf2",
        ),
        (
            ParameterSet::MlDsa87,
            "9e1e860361994891b3165e611dc5aefcdd37dfbf5f247943daaeb57141fe7b6e",
            "5025070412286d7216bf1d336162d2d9700042d862dd5b6a8f062aa7b9a3d2b9",
        ),
    ];
    const MESSAGE: &[u8] = b"vta-signing ml-dsa";

    #[test]
    fn a_seed_generates_the_pinned_key_and_signature() {
        for (set, public, signature) in PINS {
            let pk = set.public_key(&[7; 32]);
            let sig = set.sign(&[7; 32], MESSAGE);
            assert_eq!(hex::encode(Sha256::digest(&pk)), public, "{set:?} key");
            assert_eq!(
                hex::encode(Sha256::digest(&sig)),
                signature,
                "{set:?} signature"
            );
        }
    }

    #[test]
    fn keys_and_signatures_have_their_fips_204_lengths() {
        for set in SETS {
            assert_eq!(
                set.public_key(&[1; 32]).len(),
                set.public_key_len(),
                "{set:?}"
            );
            assert_eq!(
                set.sign(&[1; 32], MESSAGE).len(),
                set.signature_len(),
                "{set:?}"
            );
        }
    }

    #[test]
    fn a_signature_verifies_under_its_key_and_nothing_else() {
        for set in SETS {
            let pk = set.public_key(&[2; 32]);
            let sig = set.sign(&[2; 32], MESSAGE);
            assert_eq!(set.verify(&pk, MESSAGE, &sig), Ok(()), "{set:?}");
            assert_eq!(
                set.verify(&pk, b"another message", &sig),
                Err(VerifyError::Signature),
                "{set:?}: another message"
            );
            let other = set.public_key(&[3; 32]);
            assert_eq!(
                set.verify(&other, MESSAGE, &sig),
                Err(VerifyError::Signature),
                "{set:?}: another key"
            );
            let mut tampered = sig.clone();
            tampered[10] ^= 1;
            assert_eq!(
                set.verify(&pk, MESSAGE, &tampered),
                Err(VerifyError::Signature),
                "{set:?}: a flipped bit"
            );
            assert_eq!(
                set.verify(&pk, MESSAGE, &sig[..sig.len() - 1]),
                Err(VerifyError::Signature),
                "{set:?}: a truncated signature"
            );
            assert!(
                matches!(
                    set.verify(&pk[..pk.len() - 1], MESSAGE, &sig),
                    Err(VerifyError::Malformed(_))
                ),
                "{set:?}: a truncated key"
            );
        }
    }

    #[test]
    fn a_signature_of_one_parameter_set_does_not_verify_as_another() {
        let sig = ParameterSet::MlDsa44.sign(&[4; 32], MESSAGE);
        let pk65 = ParameterSet::MlDsa65.public_key(&[4; 32]);
        assert_eq!(
            ParameterSet::MlDsa65.verify(&pk65, MESSAGE, &sig),
            Err(VerifyError::Signature)
        );
    }

    #[test]
    fn signing_is_deterministic_and_the_sets_derive_different_keys() {
        for set in SETS {
            assert_eq!(set.sign(&[5; 32], MESSAGE), set.sign(&[5; 32], MESSAGE));
        }
        assert_ne!(
            ParameterSet::MlDsa44.public_key(&[5; 32]),
            ParameterSet::MlDsa65.public_key(&[5; 32])[..1312].to_vec()
        );
    }

    #[test]
    fn each_codec_names_its_parameter_set() {
        for set in SETS {
            assert_eq!(
                ParameterSet::from_public_codec(&set.public_codec()),
                Some(set)
            );
            assert_eq!(ParameterSet::of(set.algorithm()), Some(set));
        }
        assert_eq!(ParameterSet::from_public_codec(&[0xed, 0x01]), None);
        assert_eq!(ParameterSet::of(Algorithm::EdDsa), None);
    }
}
