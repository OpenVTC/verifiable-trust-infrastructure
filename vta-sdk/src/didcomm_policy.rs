//! The DIDComm wrappings a VTI node accepts on receipt.
//!
//! The messaging SDK's default unpack policy accepts the three wrappings
//! authcrypt authenticates: `authcrypt(plaintext)`, `authcrypt(sign(plaintext))`
//! and `anoncrypt(authcrypt(plaintext))`. [`unpack_policy`] adds one:
//! `anoncrypt(sign(plaintext))`, DIDComm v2.1's confidential, non-repudiable
//! form.
//!
//! # Why (VTI-KEY-152)
//!
//! No post-quantum key-encapsulation mechanism authenticates a sender: neither
//! ML-KEM nor the hybrid KEMs built on it define an authenticated
//! encapsulation (RFC 9180 §5; draft-ietf-hpke-pq §7.2). So a sender whose
//! authentication has to resist a quantum adversary signs the plaintext with a
//! post-quantum key and then encrypts it anonymously. A node that refused that
//! wrapping would refuse the only quantum-resistant way to authenticate to it.
//!
//! # What the SDK checks (affinidi-messaging-sdk 0.60.2)
//!
//! The delivery layer reports such a message as from its `from` DID only when
//! a **verified** signature is by a key the `from` DID lists under
//! `authentication`, and a DID the message was decrypted for is named in the
//! plaintext `to` (so a recipient re-encrypting a signed message to a third
//! party authenticates no one there). Otherwise the message has no
//! authenticated sender, and every VTI receiver refuses it as it refuses
//! anoncrypt. Paths that bind an authcrypt sender from the raw envelope
//! (`vti_common::auth::didcomm::bind_authcrypt_sender`) still accept only
//! authcrypt.

use affinidi_tdk::messaging::config::{MessageWrappingType, UnpackPolicy};

/// The SDK's default policy plus `anoncrypt(sign(plaintext))` (VTI-KEY-152).
pub fn unpack_policy() -> UnpackPolicy {
    let mut policy = UnpackPolicy::default();
    if !policy.accepts(MessageWrappingType::AnoncryptSignPlaintext) {
        policy
            .expected
            .push(MessageWrappingType::AnoncryptSignPlaintext);
    }
    policy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_key_152_signed_anoncrypt_is_accepted_beside_the_default() {
        let policy = unpack_policy();
        let default = UnpackPolicy::default();
        assert!(policy.accepts(MessageWrappingType::AnoncryptSignPlaintext));
        for wrapping in &default.expected {
            assert!(policy.accepts(*wrapping), "{wrapping:?}");
        }
        assert_eq!(policy.expected.len(), default.expected.len() + 1);
        assert!(policy.validate_addressing_consistency);
        // Unauthenticated wrappings stay refused.
        for refused in [
            MessageWrappingType::AnoncryptPlaintext,
            MessageWrappingType::SignedPlaintext,
            MessageWrappingType::Plaintext,
        ] {
            assert!(!policy.accepts(refused), "{refused:?}");
        }
    }
}
